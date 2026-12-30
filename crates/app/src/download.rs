//! Downloading files and directories from an SSH session (SFTP) or an FTP session to the local disk.
//!
//! `download_prepare` scans the given path on the server (`ssh::Sftp::scan` or `ftp::Client::scan`,
//! with limits) and
//! proposes a free path in the downloads directory. `download_start` checks the target path and
//! returns right away, and the copying (`ssh::fetch_to`: no overwriting, through temporary files,
//! with name cleaning) runs in the background; progress and the result go through the `on_event`
//! channel. The data does not pass through the interface. The diagnostic log gets the host, the
//! number of files and the size, without names and paths.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde::Serialize;
use tauri::ipc::Channel;
use tauri::{Manager, State};
use uuid::Uuid;

use crate::files::{files, files_alive};
use crate::remote_files::Scan;
use crate::state::AppState;

/// A prepared or running download.
pub struct Job {
    session: Uuid,
    host: String,
    /// Result of the scan; taken by `download_start`.
    tree: Mutex<Option<ssh::Tree>>,
    cancel: AtomicBool,
}

pub type Downloads = Mutex<HashMap<Uuid, Arc<Job>>>;

/// Target path from the form field: absolute, in an existing directory, not taken yet.
fn target_path(raw: &str) -> Result<PathBuf, String> {
    let path = target_text(raw)?;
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

/// The checks of `target_path` that do not touch the disk.
fn target_text(raw: &str) -> Result<PathBuf, String> {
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
    Ok(path)
}

#[derive(Serialize)]
pub struct PrepareView {
    token: Uuid,
    name: String,
    /// `file` or `dir`.
    kind: &'static str,
    files: usize,
    dirs: usize,
    size: u64,
    /// Files whose size the server did not say (not counted in `size`).
    unsized_files: usize,
    skipped_links: usize,
    skipped_other: usize,
    unreadable: usize,
    /// Proposed save path (a free name in the downloads directory).
    default_path: String,
}

/// Download events for the interface.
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
        /// Names changed by `local_name` or to avoid a collision.
        renamed: usize,
        /// Files skipped because they could not be opened (e.g. no permissions).
        unreadable: usize,
        /// Items skipped because their names cannot be used on this computer.
        unnamed: usize,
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

/// Cancels the downloads of a session being closed (copying ends at the next chunk).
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

/// Cancels all downloads (file lock, interface reload).
pub fn cancel_all(state: &AppState) {
    let mut map = state.downloads.lock().expect("downloads");
    for j in map.values() {
        j.cancel.store(true, Ordering::SeqCst);
    }
    map.clear();
}

/// Scans a file or directory on the server before a download. `scan` names the walk for
/// `scan_cancel`.
#[tauri::command]
pub async fn download_prepare(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    id: Uuid,
    path: String,
    scan: Option<Uuid>,
) -> Result<PrepareView, String> {
    let scan = Scan::begin(&state, scan);
    let (files, host) = files(&state, id).await?;
    let tree = files
        .scan(&path, &scan.cancel)
        .await
        .map_err(|e| e.message)?;
    let dir = crate::picker::default_dir(&app).unwrap_or_default();
    let is_dir = tree.kind == ssh::TreeKind::Dir;
    let name = ssh::local_name(&tree.name, cfg!(windows)).unwrap_or_else(|| "download".into());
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
        unsized_files: tree.unsized_files,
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
    // A session closed during the scan did not clean up this entry.
    if files_alive(&state, id).is_err() {
        state
            .downloads
            .lock()
            .expect("downloads")
            .remove(&view.token);
        return Err(lang::pick("The session no longer exists.", "Sesja już nie istnieje.").into());
    }
    Ok(view)
}

/// Checks the target path and starts copying in the background. An error means that nothing was
/// created (e.g. the path is taken); the rest comes through `on_event` events.
#[tauri::command]
pub async fn download_start(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    token: Uuid,
    target: String,
    on_event: Channel<Event>,
) -> Result<(), String> {
    let job = job(&state, token)?;
    crate::picker::confirm_new_file(&window, &state, &target_text(&target)?).await?;
    let target = target_path(&target)?;
    let (files, _) = files(&state, job.session).await?;
    let proto = files.proto();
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
        let res = files.fetch_to(&tree, &target, &job.cancel, &progress).await;
        let state = app.state::<AppState>();
        state.downloads.lock().expect("downloads").remove(&token);
        let path = target.to_string_lossy().into_owned();
        let event = match res {
            Ok(done) => {
                state.log(format!(
                    "{proto}: {}: {} files ({} B) in {:.1} s{}",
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
                    unnamed: done.unnamed,
                    cancelled: done.cancelled,
                }
            }
            Err(e) => {
                // Only the stage and kind of the error go to the log: the message contains paths
                // and names.
                state.log(format!(
                    "{proto}: {}: download failed ({} files): {}",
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

/// Cancels a download (also one prepared but not started). An unknown identifier is not an error:
/// the download may have finished already.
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
        // A download that has not started has no task that would clean it up.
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
        let f = dir.join("file.txt");
        std::fs::write(&f, b"").unwrap();
        assert!(
            target_path(&f.display().to_string())
                .unwrap_err()
                .contains("already exists")
        );
        assert!(target_path("relative").is_err());
        assert!(target_path("").is_err());
        assert!(target_path(&dir.join("missing/x").display().to_string()).is_err());
        let ok = dir.join("new");
        assert_eq!(target_path(&format!("{}/", ok.display())).unwrap(), ok);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
