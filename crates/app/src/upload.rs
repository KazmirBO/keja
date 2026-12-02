//! Wysyłanie plików do sesji SSH przez SFTP (`ssh::Sftp`). Kanał SFTP otwiera się przy pierwszej
//! wysyłce w danej sesji i działa w tym samym połączeniu co terminal.
//!
//! Interfejs czyta plik porcjami i przesyła je surowymi bajtami (`upload_chunk`, nagłówek
//! `x-upload`), czekając na każdą porcję, zanim wyśle następną; nie ma więc potrzeby osobnej kontroli
//! przepływu. Wysyłka trwa od `upload_start` do `upload_finish` albo `upload_cancel`; koniec sesji,
//! blokada pliku i przeładowanie interfejsu porzucają rozpoczęte wysyłki (`drop_session_uploads`,
//! `close_all_sessions`).
//!
//! Nazwy plików i ścieżki nie trafiają do dziennika diagnostycznego, tylko host i rozmiar.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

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
        .ok_or_else(|| "Sesja już nie istnieje.".to_string())
}

/// Kanał SFTP sesji: otwierany przy pierwszym użyciu i zapamiętywany w `Live`.
pub(crate) async fn sftp(state: &AppState, id: Uuid) -> Result<Arc<ssh::Sftp>, String> {
    let live = live(state, id)?;
    live.sftp
        .get_or_try_init(|| async { live.session.open_sftp().await.map(Arc::new) })
        .await
        .cloned()
        .map_err(|e| {
            state.log(format!("SFTP: {}: nie otwarto kanału: {e}", live.name));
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

fn pending(state: &AppState, upload: Uuid) -> Result<Arc<Pending>, String> {
    state
        .uploads
        .lock()
        .expect("uploads")
        .get(&upload)
        .cloned()
        .ok_or_else(|| "Wysyłka została przerwana.".to_string())
}

/// Usuwa wysyłkę z mapy i przerywa ją (plik tymczasowy znika z serwera, jeśli połączenie żyje).
async fn abort(state: &AppState, upload: Uuid) {
    let p = state.uploads.lock().expect("uploads").remove(&upload);
    if let Some(p) = p
        && let Some(up) = p.upload.lock().await.take()
    {
        up.abort().await;
    }
}

/// Porzuca wysyłki zamykanej sesji. Pliki tymczasowe zostają na serwerze tylko wtedy, gdy połączenie
/// zniknęło, zanim zdążyły zostać usunięte.
pub fn drop_session_uploads(state: &AppState, id: Uuid) {
    state
        .uploads
        .lock()
        .expect("uploads")
        .retain(|_, p| p.session != id);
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
        return Err("Sesja już nie istnieje.".into());
    }
    Ok(key)
}

/// Kolejna porcja danych jako surowe bajty; identyfikator wysyłki w nagłówku `x-upload`.
/// Błąd przerywa wysyłkę (plik tymczasowy jest usuwany).
#[tauri::command]
pub async fn upload_chunk(state: State<'_, AppState>, request: Request<'_>) -> Result<(), String> {
    let InvokeBody::Raw(data) = request.body() else {
        return Err("Oczekiwano surowych danych.".into());
    };
    let key = request
        .headers()
        .get("x-upload")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or("Brak identyfikatora wysyłki.")?;
    let p = pending(&state, key)?;
    let res = {
        let mut guard = p.upload.lock().await;
        let up = guard.as_mut().ok_or("Wysyłka została przerwana.")?;
        if up.written() + data.len() as u64 > p.size {
            Err("Plik zmienił się w trakcie wysyłania (jest dłuższy niż na początku).".to_string())
        } else {
            up.write(data).await.map_err(|e| message(&e))
        }
    };
    if let Err(e) = &res {
        state.log(format!("SFTP: {}: wysyłka przerwana: {e}", p.host));
        abort(&state, key).await;
    }
    res
}

/// Kończy wysyłkę: czeka na zapis wszystkich danych i nadaje plikowi właściwą nazwę.
#[tauri::command]
pub async fn upload_finish(state: State<'_, AppState>, upload: Uuid) -> Result<(), String> {
    let p = state
        .uploads
        .lock()
        .expect("uploads")
        .remove(&upload)
        .ok_or("Wysyłka została przerwana.")?;
    let up = p
        .upload
        .lock()
        .await
        .take()
        .ok_or("Wysyłka została przerwana.")?;
    if up.written() != p.size {
        up.abort().await;
        return Err("Plik zmienił się w trakcie wysyłania (jest krótszy niż na początku).".into());
    }
    match up.finish().await {
        Ok(()) => {
            state.log(format!(
                "SFTP: {}: wysłano plik ({} B w {:.1} s)",
                p.host,
                p.size,
                p.started.elapsed().as_secs_f64()
            ));
            Ok(())
        }
        Err(e) => {
            state.log(format!("SFTP: {}: wysyłka nieudana: {e}", p.host));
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
            "Serwer nie udostępnia SFTP (brak podsystemu sftp)"
        );
        assert_eq!(
            message(&ssh::Error::Sftp("zapis: x".into())),
            "SFTP: zapis: x"
        );
    }
}
