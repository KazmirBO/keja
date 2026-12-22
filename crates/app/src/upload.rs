//! Uploading files to an SSH session over SFTP (`ssh::Sftp`) or to an FTP session (`files.rs`). The
//! SFTP channel opens with the first upload in a given session and works in the same connection as
//! the terminal.
//!
//! The interface reads the file in chunks and sends them as raw bytes (`upload_chunk`, header
//! `x-upload`), waiting for every chunk before it sends the next one; so there is no need for
//! separate flow control. An upload lasts from `upload_start` to `upload_finish` or
//! `upload_cancel`; the end of the session, a file lock and an interface reload abort the started
//! uploads before disconnecting (`take_session_uploads`, `abort_pending`), so that no temporary
//! files stay on the server.
//!
//! File names and paths do not go to the diagnostic log, only the host and the size.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tauri::State;
use tauri::ipc::{InvokeBody, Request};
use uuid::Uuid;

use crate::state::{AppState, Live};

/// Prefix of the `upload_start` error when a file with this name already exists (the interface then
/// asks whether to replace it).
pub const EXISTS: &str = "EXISTS:";

/// A started upload of one file.
pub struct Pending {
    session: Uuid,
    host: String,
    /// Prefix of the log entries (`SFTP`, `FTP`).
    proto: &'static str,
    size: u64,
    started: Instant,
    /// `None` after finishing or aborting (a command that comes later gets an error).
    upload: tokio::sync::Mutex<Option<crate::files::Upload>>,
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

/// SFTP channel of the session: opened on first use and remembered in `Live`. A channel the server
/// closed while the connection works is replaced with a new one.
pub(crate) async fn sftp(state: &AppState, id: Uuid) -> Result<Arc<ssh::Sftp>, String> {
    let live = live(state, id)?;
    let mut kept = live.sftp.lock().await;
    if let Some(sftp) = kept.as_ref() {
        if !sftp.is_closed() || live.session.is_closed() {
            return Ok(sftp.clone());
        }
        state.log(format!(
            "SFTP: {}: the server closed the channel, opening a new one",
            live.name
        ));
        *kept = None;
    }
    let sftp = live.session.open_sftp().await.map(Arc::new).map_err(|e| {
        state.log(format!("SFTP: {}: channel not opened: {e}", live.name));
        message(&e)
    })?;
    Ok(kept.insert(sftp).clone())
}

/// Error message for the interface (the sentence starts with a capital letter).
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

/// Error description for the diagnostic log, without file names, paths and server texts.
pub(crate) fn log_text(e: &ssh::Error) -> &'static str {
    match e {
        ssh::Error::FileExists(_) => "file already exists",
        ssh::Error::NameTaken(_) => "name already taken",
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

/// Aborts the upload and removes it from the map (the temporary file disappears from the server if
/// the connection is alive). The entry stays in the map until the abort ends: closing the session
/// (`take_session_uploads`) then waits for the upload's lock and does not disconnect before the
/// temporary file is removed (closing a tab sends `upload_cancel` and `ssh_close` at once).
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

/// Takes the uploads of a session being closed out of the map (`None`: all of them);
/// `abort_pending` aborts them.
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
    /// The session the upload belongs to.
    pub fn session(&self) -> Uuid {
        self.session
    }
}

/// The longest abort of the uploads of a session being closed. A server that stopped answering must
/// not hold up the file lock or the closing of a tab; the temporary file then stays on the server.
const ABORT_TIMEOUT: Duration = Duration::from_secs(3);

/// Aborts the uploads taken out before the session is disconnected, so that the temporary files
/// disappear from the server. An upload being aborted in parallel by `upload_cancel` holds its
/// lock, so here we wait for it to end.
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

/// Full path of the home directory on the server (the default target directory).
#[tauri::command]
pub async fn sftp_home(state: State<'_, AppState>, id: Uuid) -> Result<String, String> {
    let (files, _) = crate::files::files(&state, id).await?;
    files.home().await.map_err(|e| e.message)
}

/// Starts uploading the file `name` of size `size` to the directory `dir`. When the file already
/// exists and `overwrite` is false, returns an error with the `EXISTS:` prefix.
#[tauri::command]
pub async fn upload_start(
    state: State<'_, AppState>,
    id: Uuid,
    dir: String,
    name: String,
    size: u64,
    overwrite: bool,
) -> Result<Uuid, String> {
    let (files, host) = crate::files::files(&state, id).await?;
    let upload = files
        .begin_upload(&dir, &name, overwrite)
        .await
        .map_err(|e| e.message)?;
    let key = Uuid::new_v4();
    let p = Arc::new(Pending {
        session: id,
        host,
        proto: files.proto(),
        size,
        started: Instant::now(),
        upload: tokio::sync::Mutex::new(Some(upload)),
    });
    state.uploads.lock().expect("uploads").insert(key, p);
    // A session closed during `begin_upload` (tab, file lock) did not clean up this upload.
    if crate::files::files_alive(&state, id).is_err() {
        abort(&state, key).await;
        return Err(lang::pick("The session no longer exists.", "Sesja już nie istnieje.").into());
    }
    Ok(key)
}

/// The next chunk of data as raw bytes; the upload identifier in the `x-upload` header. An error
/// aborts the upload (the temporary file is removed).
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
            up.write(data).await.map_err(|e| (e.message, e.log))
        }
    };
    if let Err((_, log)) = &res {
        state.log(format!(
            "{}: {}: upload interrupted: {log}",
            p.proto, p.host
        ));
        abort(&state, key).await;
    }
    res.map_err(|(m, _)| m)
}

/// Finishes the upload: waits until all data is written and gives the file its real name.
#[tauri::command]
pub async fn upload_finish(state: State<'_, AppState>, upload: Uuid) -> Result<(), String> {
    let p = pending(&state, upload)?;
    // The lock of the upload is held until the end of `finish`, and the entry stays in the map, so
    // closing the session (`take_session_uploads`, `abort_pending`) waits for the naming and does
    // not disconnect in the middle of it.
    let mut guard = p.upload.lock().await;
    let res = finish_locked(&p, guard.take()).await;
    drop(guard);
    state.uploads.lock().expect("uploads").remove(&upload);
    match res {
        Ok(()) => {
            state.log(format!(
                "{}: {}: file uploaded ({} B in {:.1} s)",
                p.proto,
                p.host,
                p.size,
                p.started.elapsed().as_secs_f64()
            ));
            Ok(())
        }
        Err((message, Some(log))) => {
            state.log(format!("{}: {}: upload failed: {log}", p.proto, p.host));
            Err(message)
        }
        Err((message, None)) => Err(message),
    }
}

/// The checks and the naming of `upload_finish` under the lock of the upload. The error has the
/// message and, for a server error, the text for the log.
async fn finish_locked(
    p: &Pending,
    up: Option<crate::files::Upload>,
) -> Result<(), (String, Option<&'static str>)> {
    let up = up.ok_or_else(|| {
        (
            lang::pick("The upload was interrupted.", "Wysyłka została przerwana.").to_string(),
            None,
        )
    })?;
    if up.written() != p.size {
        up.abort().await;
        return Err((
            lang::pick(
                "The file changed while it was being uploaded (it is shorter than at the start).",
                "Plik zmienił się w trakcie wysyłania (jest krótszy niż na początku).",
            )
            .to_string(),
            None,
        ));
    }
    up.finish().await.map_err(|e| (e.message, Some(e.log)))
}

/// Aborts the upload at the interface's request (cancel, closing a tab). An unknown upload is not
/// an error: it may have finished already.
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
            message(&ssh::Error::Sftp("write: x".into())),
            "SFTP: write: x"
        );
    }
}
