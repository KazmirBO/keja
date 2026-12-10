//! Pobieranie plików i katalogów z sesji SSH (SFTP) na dysk lokalny.
//!
//! `download_prepare` przegląda wskazaną ścieżkę na serwerze (`ssh::Sftp::scan`, z limitami)
//! i proponuje wolną ścieżkę w katalogu pobranych plików. `download_start` sprawdza ścieżkę
//! docelową i od razu wraca, a kopiowanie (`ssh::fetch_to`: bez nadpisywania, przez pliki
//! tymczasowe, z oczyszczaniem nazw) biegnie w tle; postęp i wynik idą kanałem `on_event`. Dane nie
//! przechodzą przez interfejs. Do dziennika diagnostycznego trafia host, liczba plików i rozmiar,
//! bez nazw i ścieżek.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde::Serialize;
use tauri::ipc::Channel;
use tauri::{Manager, State};
use uuid::Uuid;

use crate::state::AppState;
use crate::upload::{live, message, sftp};

/// Przygotowane albo trwające pobieranie.
pub struct Job {
    session: Uuid,
    host: String,
    /// Wynik przeglądu; zabierany przez `download_start`.
    tree: Mutex<Option<ssh::Tree>>,
    cancel: AtomicBool,
}

pub type Downloads = Mutex<HashMap<Uuid, Arc<Job>>>;

/// Ścieżka docelowa z pola formularza: bezwzględna, w istniejącym katalogu, jeszcze niezajęta.
fn target_path(raw: &str) -> Result<PathBuf, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(lang::pick("Enter the save path.", "Podaj ścieżkę zapisu.").into());
    }
    if raw.len() > 4096 || raw.chars().any(char::is_control) {
        return Err(lang::pick(
            "The save path contains characters that are not allowed.",
            "Ścieżka zapisu zawiera niedozwolone znaki.",
        )
        .into());
    }
    let path = PathBuf::from(raw.trim_end_matches(['/', '\\']));
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(lang::pick(
            "The save path must be a full path with a file or folder name.",
            "Ścieżka zapisu musi być pełną ścieżką z nazwą pliku albo katalogu.",
        )
        .into());
    }
    match path.parent() {
        Some(p) if p.is_dir() => {}
        _ => {
            return Err(lang::pick(
                "The folder in which the file is to be created does not exist.",
                "Katalog, w którym ma powstać plik, nie istnieje.",
            )
            .into());
        }
    }
    if ssh::path_taken(&path) {
        return Err(lang::tr!(
            "{} already exists. Enter a different name; the program does not overwrite anything.",
            "{} już istnieje. Podaj inną nazwę; program niczego nie nadpisuje.",
            path.display()
        ));
    }
    Ok(path)
}

#[derive(Serialize)]
pub struct PrepareView {
    token: Uuid,
    name: String,
    /// `file` albo `dir`.
    kind: &'static str,
    files: usize,
    dirs: usize,
    size: u64,
    skipped_links: usize,
    skipped_other: usize,
    unreadable: usize,
    /// Propozycja ścieżki zapisu (wolna nazwa w katalogu pobranych plików).
    default_path: String,
}

/// Zdarzenia pobierania dla interfejsu.
#[derive(Serialize, Clone)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Event {
    Progress {
        bytes: u64,
        files: usize,
    },
    Done {
        path: String,
        files: usize,
        /// Nazwy zmienione przez `local_name` albo dla uniknięcia kolizji.
        renamed: usize,
        /// Pliki pominięte, bo nie dało się ich otworzyć (np. brak uprawnień).
        unreadable: usize,
        cancelled: bool,
    },
    Error {
        message: String,
        files: usize,
        path: String,
    },
}

fn job(state: &AppState, token: Uuid) -> Result<Arc<Job>, String> {
    state
        .downloads
        .lock()
        .expect("downloads")
        .get(&token)
        .cloned()
        .ok_or_else(|| {
            lang::pick(
                "The download was interrupted.",
                "Pobieranie zostało przerwane.",
            )
            .to_string()
        })
}

/// Przerywa pobierania zamykanej sesji (kopiowanie kończy się przy następnej porcji).
pub fn drop_session_downloads(state: &AppState, id: Uuid) {
    state.downloads.lock().expect("downloads").retain(|_, j| {
        if j.session == id {
            j.cancel.store(true, Ordering::SeqCst);
            false
        } else {
            true
        }
    });
}

/// Przerywa wszystkie pobierania (blokada pliku, przeładowanie interfejsu).
pub fn cancel_all(state: &AppState) {
    let mut map = state.downloads.lock().expect("downloads");
    for j in map.values() {
        j.cancel.store(true, Ordering::SeqCst);
    }
    map.clear();
}

/// Przegląda plik albo katalog na serwerze przed pobraniem.
#[tauri::command]
pub async fn download_prepare(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    id: Uuid,
    path: String,
) -> Result<PrepareView, String> {
    let host = live(&state, id)?.name.clone();
    let tree = sftp(&state, id)
        .await?
        .scan(&path)
        .await
        .map_err(|e| message(&e))?;
    let dir = app
        .path()
        .download_dir()
        .or_else(|_| app.path().home_dir())
        .unwrap_or_default();
    let is_dir = tree.kind == ssh::TreeKind::Dir;
    let name = ssh::local_name(&tree.name, cfg!(windows)).unwrap_or_else(|| "pobrane".into());
    let default_path = ssh::unique_path(&dir.join(&name), is_dir)
        .unwrap_or_else(|| dir.join(&name))
        .to_string_lossy()
        .into_owned();
    let view = PrepareView {
        token: Uuid::new_v4(),
        name: tree.name.clone(),
        kind: if is_dir { "dir" } else { "file" },
        files: tree.files,
        dirs: tree.dirs,
        size: tree.size,
        skipped_links: tree.skipped_links,
        skipped_other: tree.skipped_other,
        unreadable: tree.unreadable,
        default_path,
    };
    let job = Arc::new(Job {
        session: id,
        host,
        tree: Mutex::new(Some(tree)),
        cancel: AtomicBool::new(false),
    });
    state
        .downloads
        .lock()
        .expect("downloads")
        .insert(view.token, job);
    // Sesja zamknięta w trakcie przeglądu nie sprzątnęła tego wpisu.
    if live(&state, id).is_err() {
        state
            .downloads
            .lock()
            .expect("downloads")
            .remove(&view.token);
        return Err(lang::pick("The session no longer exists.", "Sesja już nie istnieje.").into());
    }
    Ok(view)
}

/// Sprawdza ścieżkę docelową i zaczyna kopiowanie w tle. Błąd oznacza, że nic nie zostało
/// utworzone (np. ścieżka zajęta); dalszy przebieg przychodzi zdarzeniami `on_event`.
#[tauri::command]
pub async fn download_start(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    token: Uuid,
    target: String,
    on_event: Channel<Event>,
) -> Result<(), String> {
    let job = job(&state, token)?;
    let target = target_path(&target)?;
    let sftp = sftp(&state, job.session).await?;
    let tree = job.tree.lock().expect("tree").take().ok_or(lang::pick(
        "The download is already running.",
        "Pobieranie już trwa.",
    ))?;
    tauri::async_runtime::spawn(async move {
        let started = Instant::now();
        let events = on_event.clone();
        let progress = move |bytes: u64, files: usize| {
            let _ = events.send(Event::Progress { bytes, files });
        };
        let res = ssh::fetch_to(&sftp, &tree, &target, &job.cancel, &progress, cfg!(windows)).await;
        let state = app.state::<AppState>();
        state.downloads.lock().expect("downloads").remove(&token);
        let path = target.to_string_lossy().into_owned();
        let event = match res {
            Ok(done) => {
                state.log(format!(
                    "SFTP: {}: {} files ({} B) in {:.1} s{}",
                    job.host,
                    done.files,
                    done.bytes,
                    started.elapsed().as_secs_f64(),
                    if done.cancelled {
                        ", download interrupted"
                    } else {
                        ", downloaded"
                    }
                ));
                Event::Done {
                    path,
                    files: done.files,
                    renamed: done.renamed,
                    unreadable: done.unreadable,
                    cancelled: done.cancelled,
                }
            }
            Err(e) => {
                // Do dziennika tylko etap i rodzaj błędu: komunikat zawiera ścieżki i nazwy.
                state.log(format!(
                    "SFTP: {}: download failed ({} files): {}",
                    job.host, e.done.files, e.log
                ));
                Event::Error {
                    message: e.message,
                    files: e.done.files,
                    path,
                }
            }
        };
        let _ = on_event.send(event);
    });
    Ok(())
}

/// Przerywa pobieranie (także przygotowane, ale nierozpoczęte). Nieznany identyfikator nie jest
/// błędem: pobieranie mogło się już skończyć.
#[tauri::command]
pub fn download_cancel(state: State<'_, AppState>, token: Uuid) {
    let job = state
        .downloads
        .lock()
        .expect("downloads")
        .get(&token)
        .cloned();
    if let Some(job) = job {
        job.cancel.store(true, Ordering::SeqCst);
        // Nierozpoczęte pobieranie nie ma zadania, które by je sprzątnęło.
        if job.tree.lock().expect("tree").is_some() {
            state.downloads.lock().expect("downloads").remove(&token);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_paths() {
        let dir = std::env::temp_dir().join(format!("keja-dl-{}", Uuid::new_v4().simple()));
        std::fs::create_dir(&dir).unwrap();
        let f = dir.join("plik.txt");
        std::fs::write(&f, b"").unwrap();
        assert!(
            target_path(&f.display().to_string())
                .unwrap_err()
                .contains("already exists")
        );
        assert!(target_path("wzgledna").is_err());
        assert!(target_path("").is_err());
        assert!(target_path(&dir.join("brak/x").display().to_string()).is_err());
        let ok = dir.join("nowy");
        assert_eq!(target_path(&format!("{}/", ok.display())).unwrap(), ok);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
