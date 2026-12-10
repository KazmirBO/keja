//! Wysyłanie plików do sesji SSH przez SFTP (`ssh::Sftp`). Kanał SFTP otwiera się przy pierwszej
//! wysyłce w danej sesji i działa w tym samym połączeniu co terminal.
//!
//! Interfejs czyta plik porcjami i przesyła je surowymi bajtami (`upload_chunk`, nagłówek
//! `x-upload`), czekając na każdą porcję, zanim wyśle następną; nie ma więc potrzeby osobnej kontroli
//! przepływu. Wysyłka trwa od `upload_start` do `upload_finish` albo `upload_cancel`; koniec sesji,
//! blokada pliku i przeładowanie interfejsu przerywają rozpoczęte wysyłki przed rozłączeniem
//! (`take_session_uploads`, `abort_pending`), żeby na serwerze nie zostały pliki tymczasowe.
//!
//! Nazwy plików i ścieżki nie trafiają do dziennika diagnostycznego, tylko host i rozmiar.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tauri::State;
use tauri::ipc::{InvokeBody, Request};
use uuid::Uuid;

use crate::state::{AppState, Live};

/// Przedrostek błędu `upload_start`, gdy plik o tej nazwie już istnieje (interfejs pyta wtedy,
/// czy go zastąpić).
pub const EXISTS: &str = "EXISTS:";

/// Rozpoczęta wysyłka jednego pliku.
pub struct Pending {
    session: Uuid,
    host: String,
    size: u64,
    started: Instant,
    /// `None` po zakończeniu albo przerwaniu (komenda, która przyjdzie później, dostaje błąd).
    upload: tokio::sync::Mutex<Option<ssh::Upload>>,
}

pub type Uploads = Mutex<HashMap<Uuid, Arc<Pending>>>;

pub(crate) fn live(state: &AppState, id: Uuid) -> Result<Arc<Live>, String> {
    state
        .sessions
        .lock()
        .expect("sessions")
        .get(&id)
        .cloned()
        .ok_or_else(|| {
            lang::pick("The session no longer exists.", "Sesja już nie istnieje.").to_string()
        })
}

/// Kanał SFTP sesji: otwierany przy pierwszym użyciu i zapamiętywany w `Live`.
pub(crate) async fn sftp(state: &AppState, id: Uuid) -> Result<Arc<ssh::Sftp>, String> {
    let live = live(state, id)?;
    live.sftp
        .get_or_try_init(|| async { live.session.open_sftp().await.map(Arc::new) })
        .await
        .cloned()
        .map_err(|e| {
            state.log(format!("SFTP: {}: channel not opened: {e}", live.name));
            message(&e)
        })
}

/// Komunikat błędu dla interfejsu (zdanie zaczyna się wielką literą).
pub(crate) fn message(e: &ssh::Error) -> String {
    match e {
        ssh::Error::FileExists(name) => format!("{EXISTS}{name}"),
        e => {
            let text = e.to_string();
            let mut chars = text.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().chain(chars).collect(),
                None => text,
            }
        }
    }
}

/// Opis błędu do dziennika diagnostycznego, bez nazw plików, ścieżek i tekstów serwera.
fn log_text(e: &ssh::Error) -> &'static str {
    match e {
        ssh::Error::FileExists(_) => "file already exists",
        ssh::Error::InvalidFileName => "invalid file name",
        ssh::Error::NotADirectory(_) => "target directory does not exist",
        ssh::Error::SftpUnavailable => "the server does not offer SFTP",
        ssh::Error::Timeout(_) => "timed out",
        ssh::Error::Protocol(_) => "SSH protocol error",
        _ => "SFTP error",
    }
}

fn pending(state: &AppState, upload: Uuid) -> Result<Arc<Pending>, String> {
    state
        .uploads
        .lock()
        .expect("uploads")
        .get(&upload)
        .cloned()
        .ok_or_else(|| {
            lang::pick("The upload was interrupted.", "Wysyłka została przerwana.").to_string()
        })
}

/// Przerywa wysyłkę i usuwa ją z mapy (plik tymczasowy znika z serwera, jeśli połączenie żyje).
/// Wpis zostaje w mapie do końca przerywania: zamykanie sesji (`take_session_uploads`) czeka wtedy
/// na blokadę wysyłki i nie rozłącza połączenia, zanim plik tymczasowy zostanie usunięty
/// (zamknięcie karty wysyła `upload_cancel` i `ssh_close` naraz).
async fn abort(state: &AppState, upload: Uuid) {
    let p = state.uploads.lock().expect("uploads").get(&upload).cloned();
    if let Some(p) = p {
        let mut guard = p.upload.lock().await;
        if let Some(up) = guard.take() {
            up.abort().await;
        }
        drop(guard);
        state.uploads.lock().expect("uploads").remove(&upload);
    }
}

/// Wyjmuje z mapy wysyłki zamykanej sesji (`None`: wszystkie); przerywa je `abort_pending`.
pub fn take_session_uploads(state: &AppState, id: Option<Uuid>) -> Vec<Arc<Pending>> {
    let mut map = state.uploads.lock().expect("uploads");
    let keys: Vec<Uuid> = map
        .iter()
        .filter(|(_, p)| id.is_none_or(|id| p.session == id))
        .map(|(k, _)| *k)
        .collect();
    keys.into_iter().filter_map(|k| map.remove(&k)).collect()
}

impl Pending {
    /// Sesja, do której należy wysyłka.
    pub fn session(&self) -> Uuid {
        self.session
    }
}

/// Najdłuższe przerywanie wysyłek zamykanej sesji. Serwer, który przestał odpowiadać, nie może
/// zatrzymać blokady pliku ani zamknięcia karty; plik tymczasowy zostaje wtedy na serwerze.
const ABORT_TIMEOUT: Duration = Duration::from_secs(3);

/// Przerywa wyjęte wysyłki, zanim sesja zostanie rozłączona, żeby pliki tymczasowe zniknęły
/// z serwera. Wysyłka przerywana równolegle przez `upload_cancel` trzyma swoją blokadę, więc
/// czekamy tu na jej koniec.
pub async fn abort_pending(uploads: Vec<Arc<Pending>>) {
    if uploads.is_empty() {
        return;
    }
    let _ = tokio::time::timeout(ABORT_TIMEOUT, async {
        for p in uploads {
            let up = p.upload.lock().await.take();
            if let Some(up) = up {
                up.abort().await;
            }
        }
    })
    .await;
}

/// Pełna ścieżka katalogu domowego na serwerze (domyślny katalog docelowy).
#[tauri::command]
pub async fn sftp_home(state: State<'_, AppState>, id: Uuid) -> Result<String, String> {
    sftp(&state, id)
        .await?
        .home()
        .await
        .map_err(|e| message(&e))
}

/// Zaczyna wysyłanie pliku `name` o rozmiarze `size` do katalogu `dir`. Gdy plik już istnieje,
/// a `overwrite` jest fałszywe, zwraca błąd z przedrostkiem `EXISTS:`.
#[tauri::command]
pub async fn upload_start(
    state: State<'_, AppState>,
    id: Uuid,
    dir: String,
    name: String,
    size: u64,
    overwrite: bool,
) -> Result<Uuid, String> {
    let sftp = sftp(&state, id).await?;
    let host = live(&state, id)?.name.clone();
    let upload = sftp
        .begin_upload(&dir, &name, overwrite)
        .await
        .map_err(|e| message(&e))?;
    let key = Uuid::new_v4();
    let p = Arc::new(Pending {
        session: id,
        host,
        size,
        started: Instant::now(),
        upload: tokio::sync::Mutex::new(Some(upload)),
    });
    state.uploads.lock().expect("uploads").insert(key, p);
    // Sesja zamknięta w trakcie `begin_upload` (karta, blokada pliku) nie sprzątnęła tej wysyłki.
    if live(&state, id).is_err() {
        abort(&state, key).await;
        return Err(lang::pick("The session no longer exists.", "Sesja już nie istnieje.").into());
    }
    Ok(key)
}

/// Kolejna porcja danych jako surowe bajty; identyfikator wysyłki w nagłówku `x-upload`.
/// Błąd przerywa wysyłkę (plik tymczasowy jest usuwany).
#[tauri::command]
pub async fn upload_chunk(state: State<'_, AppState>, request: Request<'_>) -> Result<(), String> {
    let InvokeBody::Raw(data) = request.body() else {
        return Err(lang::pick("Raw data expected.", "Oczekiwano surowych danych.").into());
    };
    let key = request
        .headers()
        .get("x-upload")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or(lang::pick(
            "Upload identifier is missing.",
            "Brak identyfikatora wysyłki.",
        ))?;
    let p = pending(&state, key)?;
    let res = {
        let mut guard = p.upload.lock().await;
        let up = guard.as_mut().ok_or(lang::pick(
            "The upload was interrupted.",
            "Wysyłka została przerwana.",
        ))?;
        if up.written() + data.len() as u64 > p.size {
            Err((
                lang::pick("The file changed while it was being uploaded (it is longer than at the start).", "Plik zmienił się w trakcie wysyłania (jest dłuższy niż na początku).").to_string(),
                "file longer than at the start",
            ))
        } else {
            up.write(data)
                .await
                .map_err(|e| (message(&e), log_text(&e)))
        }
    };
    if let Err((_, log)) = &res {
        state.log(format!("SFTP: {}: upload interrupted: {log}", p.host));
        abort(&state, key).await;
    }
    res.map_err(|(m, _)| m)
}

/// Kończy wysyłkę: czeka na zapis wszystkich danych i nadaje plikowi właściwą nazwę.
#[tauri::command]
pub async fn upload_finish(state: State<'_, AppState>, upload: Uuid) -> Result<(), String> {
    let p = state
        .uploads
        .lock()
        .expect("uploads")
        .remove(&upload)
        .ok_or(lang::pick(
            "The upload was interrupted.",
            "Wysyłka została przerwana.",
        ))?;
    let up = p.upload.lock().await.take().ok_or(lang::pick(
        "The upload was interrupted.",
        "Wysyłka została przerwana.",
    ))?;
    if up.written() != p.size {
        up.abort().await;
        return Err(lang::pick(
            "The file changed while it was being uploaded (it is shorter than at the start).",
            "Plik zmienił się w trakcie wysyłania (jest krótszy niż na początku).",
        )
        .into());
    }
    match up.finish().await {
        Ok(()) => {
            state.log(format!(
                "SFTP: {}: file uploaded ({} B in {:.1} s)",
                p.host,
                p.size,
                p.started.elapsed().as_secs_f64()
            ));
            Ok(())
        }
        Err(e) => {
            state.log(format!("SFTP: {}: upload failed: {}", p.host, log_text(&e)));
            Err(message(&e))
        }
    }
}

/// Przerywa wysyłkę na prośbę interfejsu (anulowanie, zamknięcie karty). Nieznana wysyłka nie jest
/// błędem: mogła się już zakończyć.
#[tauri::command]
pub async fn upload_cancel(state: State<'_, AppState>, upload: Uuid) -> Result<(), String> {
    abort(&state, upload).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_for_the_interface() {
        assert_eq!(
            message(&ssh::Error::FileExists("a b.txt".into())),
            "EXISTS:a b.txt"
        );
        assert_eq!(
            message(&ssh::Error::SftpUnavailable),
            "The server does not offer SFTP (no sftp subsystem)"
        );
        assert_eq!(
            message(&ssh::Error::Sftp("zapis: x".into())),
            "SFTP: zapis: x"
        );
    }
}
