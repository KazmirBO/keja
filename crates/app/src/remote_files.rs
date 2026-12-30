//! Panel of files on the server of an SSH or FTP session: the current directory of the shell, the
//! contents of directories and changes made from the panel (a new folder, a new name, removal),
//! over SFTP in a channel shared with file uploads (see `upload.rs`) or over FTP (`files.rs`).
//! Paths and names do not go to the diagnostic log, only the host, the kind of change and the
//! numbers.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::Serialize;
use tauri::State;
use uuid::Uuid;

use crate::files::{Removal, files};
use crate::state::AppState;
use crate::upload::live;

/// Walks in progress by the identifier from the interface.
pub type Scans = Mutex<HashMap<Uuid, Arc<AtomicBool>>>;

/// One walk over a directory (`remote_remove_scan`, `download_prepare`), in `AppState::scans` for as
/// long as its command runs. Over FTP a walk holds the only connection of the panel, so closing its
/// window ends it (`scan_cancel`).
pub(crate) struct Scan<'a> {
    state: &'a AppState,
    id: Option<Uuid>,
    pub cancel: Arc<AtomicBool>,
}

impl<'a> Scan<'a> {
    /// Must be called before the first `await` of the command.
    pub fn begin(state: &'a AppState, id: Option<Uuid>) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        if let Some(id) = id {
            let mut scans = state.scans.lock().expect("scans");
            scans.insert(id, cancel.clone());
        }
        Scan { state, id, cancel }
    }
}

impl Drop for Scan<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            self.state.scans.lock().expect("scans").remove(&id);
        }
    }
}

/// The window that waited for the walk was closed. An unknown identifier is not an error: the walk
/// may have ended already.
#[tauri::command]
pub fn scan_cancel(state: State<'_, AppState>, scan: Uuid) {
    if let Some(cancel) = state.scans.lock().expect("scans").get(&scan) {
        cancel.store(true, Ordering::Relaxed);
    }
}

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

/// Counts what removing `path` would remove (the numbers for the question to the user). `scan`
/// names the walk for `scan_cancel`.
#[tauri::command]
pub async fn remote_remove_scan(
    state: State<'_, AppState>,
    id: Uuid,
    path: String,
    scan: Option<Uuid>,
) -> Result<RemovalView, String> {
    let scan = Scan::begin(&state, scan);
    let (files, _) = files(&state, id).await?;
    let plan = files
        .plan_removal(&path, &scan.cancel)
        .await
        .map_err(|e| e.message)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_walk_can_be_cancelled_only_while_it_runs() {
        let dir = std::env::temp_dir().join(format!("keja-scan-{}", Uuid::new_v4()));
        let state = AppState::new(dir.clone());
        let id = Uuid::new_v4();
        let scan = Scan::begin(&state, Some(id));
        let shared = state.scans.lock().unwrap().get(&id).cloned().unwrap();
        shared.store(true, Ordering::Relaxed);
        assert!(scan.cancel.load(Ordering::Relaxed));
        drop(scan);
        assert!(state.scans.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}
