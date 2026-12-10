//! Panel plików na serwerze sesji SSH: bieżący katalog powłoki i zawartość katalogów (SFTP, kanał
//! wspólny z wysyłaniem plików, patrz `upload.rs`). Tylko odczyt; ścieżki i nazwy nie trafiają do
//! dziennika diagnostycznego.

use serde::Serialize;
use tauri::State;
use uuid::Uuid;

use crate::state::AppState;
use crate::upload::{live, message, sftp};

#[derive(Serialize)]
pub struct EntryView {
    name: String,
    /// `dir`, `file`, `link_dir`, `link` albo `other`.
    kind: &'static str,
    size: Option<u64>,
}

#[derive(Serialize)]
pub struct ListView {
    path: String,
    entries: Vec<EntryView>,
    /// Liczba pozycji pominiętych ponad limit `ssh::MAX_ENTRIES`.
    more: usize,
}

fn kind(k: ssh::EntryKind) -> &'static str {
    match k {
        ssh::EntryKind::Dir => "dir",
        ssh::EntryKind::File => "file",
        ssh::EntryKind::LinkDir => "link_dir",
        ssh::EntryKind::Link => "link",
        ssh::EntryKind::Other => "other",
    }
}

/// Bieżący katalog powłoki sesji; `null`, gdy serwer go nie zdradza (np. nie Linux).
#[tauri::command]
pub async fn remote_cwd(state: State<'_, AppState>, id: Uuid) -> Result<Option<String>, String> {
    let live = live(&state, id)?;
    match live.session.shell_cwd().await {
        Ok(cwd) => Ok(cwd),
        Err(e) => {
            state.log(format!(
                "SFTP: {}: shell directory not determined: {e}",
                live.name
            ));
            Ok(None)
        }
    }
}

/// Zawartość katalogu na serwerze (najwyżej `ssh::MAX_ENTRIES` pozycji).
#[tauri::command]
pub async fn remote_list(
    state: State<'_, AppState>,
    id: Uuid,
    path: String,
) -> Result<ListView, String> {
    let listing = sftp(&state, id)
        .await?
        .list(&path)
        .await
        .map_err(|e| message(&e))?;
    Ok(ListView {
        path: listing.path,
        entries: listing
            .entries
            .into_iter()
            .map(|e| EntryView {
                name: e.name,
                kind: kind(e.kind),
                size: e.size,
            })
            .collect(),
        more: listing.more,
    })
}
