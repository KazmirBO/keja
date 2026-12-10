//! Panel of files on the server of an SSH session: the current directory of the shell and the
//! contents of directories (SFTP, a channel shared with file uploads, see `upload.rs`). Read only;
//! paths and names do not go to the diagnostic log.

use serde::Serialize;
use tauri::State;
use uuid::Uuid;

use crate::state::AppState;
use crate::upload::{live, message, sftp};

#[derive(Serialize)]
pub struct EntryView {
    name: String,
    /// `dir`, `file`, `link_dir`, `link` or `other`.
    kind: &'static str,
    size: Option<u64>,
}

#[derive(Serialize)]
pub struct ListView {
    path: String,
    entries: Vec<EntryView>,
    /// Number of entries skipped over the `ssh::MAX_ENTRIES` limit.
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

/// Current directory of the session's shell; `null` when the server does not reveal it (e.g. not
/// Linux).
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

/// Contents of a directory on the server (at most `ssh::MAX_ENTRIES` entries).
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
