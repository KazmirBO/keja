//! Panel of files on the server of an SSH or FTP session: the current directory of the shell, the
//! contents of directories and changes made from the panel (a new folder, a new name, removal),
//! over SFTP in a channel shared with file uploads (see `upload.rs`) or over FTP (`files.rs`).
//! Paths and names do not go to the diagnostic log, only the host, the kind of change and the
//! numbers.

use serde::Serialize;
use tauri::State;
use uuid::Uuid;

use crate::files::{Removal, files};
use crate::state::AppState;
use crate::upload::live;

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
    let (files, _) = files(&state, id).await?;
    let listing = files.list(&path).await.map_err(|e| e.message)?;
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

/// Creates the folder `name` in the directory `dir` on the server; returns its path.
#[tauri::command]
pub async fn remote_mkdir(
    state: State<'_, AppState>,
    id: Uuid,
    dir: String,
    name: String,
) -> Result<String, String> {
    let (files, host) = files(&state, id).await?;
    let p = files.proto();
    let res = files.make_dir(&dir, &name).await;
    match &res {
        Ok(_) => state.log(format!("{p}: {host}: folder created")),
        Err(e) => state.log(format!("{p}: {host}: folder not created: {}", e.log)),
    }
    res.map_err(|e| e.message)
}

/// Gives the entry `path` on the server the name `name` in the same directory; returns the new
/// path.
#[tauri::command]
pub async fn remote_rename(
    state: State<'_, AppState>,
    id: Uuid,
    path: String,
    name: String,
) -> Result<String, String> {
    let (files, host) = files(&state, id).await?;
    let p = files.proto();
    let res = files.rename_entry(&path, &name).await;
    match &res {
        Ok(_) => state.log(format!("{p}: {host}: entry renamed")),
        Err(e) => state.log(format!("{p}: {host}: entry not renamed: {}", e.log)),
    }
    res.map_err(|e| e.message)
}

#[derive(Serialize)]
pub struct RemovalView {
    name: String,
    /// `file`, `dir`, `link` or `other`.
    kind: &'static str,
    /// Items other than directories, the entry itself included.
    files: usize,
    /// Directories, the entry itself included.
    dirs: usize,
}

fn removal_view(plan: Removal) -> RemovalView {
    RemovalView {
        name: plan.name,
        kind: plan.kind,
        files: plan.files,
        dirs: plan.dirs,
    }
}

/// Counts what removing `path` would remove (the numbers for the question to the user).
#[tauri::command]
pub async fn remote_remove_scan(
    state: State<'_, AppState>,
    id: Uuid,
    path: String,
) -> Result<RemovalView, String> {
    let (files, _) = files(&state, id).await?;
    let plan = files.plan_removal(&path).await.map_err(|e| e.message)?;
    Ok(removal_view(plan))
}

/// Removes `path` when it still has the numbers of items the user confirmed (`remote_remove_scan`).
#[tauri::command]
pub async fn remote_remove(
    state: State<'_, AppState>,
    id: Uuid,
    path: String,
    files: usize,
    dirs: usize,
) -> Result<(), String> {
    let (session, host) = crate::files::files(&state, id).await?;
    let p = session.proto();
    let res = session.remove(&path, files, dirs).await;
    match &res {
        Ok(r) => state.log(format!(
            "{p}: {host}: removed {} files and {} folders",
            r.files, r.dirs
        )),
        Err(e) => state.log(format!("{p}: {host}: removal failed: {}", e.log)),
    }
    res.map(|_| ()).map_err(|e| e.message)
}
