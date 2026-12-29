//! Copies of the hosts file that still open with an earlier master password, with an earlier recovery
//! code or without the current list of security keys: backups, daily copies and the copies left by sync conflicts, on this
//! computer and in the sync folder. After the password or the keys change the interface lists them
//! and offers to remove them, because whoever knows the old password can still open them.

use std::path::{Path, PathBuf};

use serde::Serialize;
use tauri::State;

use crate::state::{AppState, FOLDER_TIMEOUT, Unlocked};

/// Endings of the names of the copies, after `<file>.`.
const KINDS: [&str; 7] = [
    "bak",
    "before-pull",
    "conflict-",
    "damaged-",
    "day-",
    "rejected-",
    "sync-base",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OldCopy {
    name: String,
    /// In the sync folder, not on this computer.
    remote: bool,
}

/// Files next to `path` whose names say that they are copies of it.
fn copies_of(path: &Path) -> Vec<PathBuf> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Vec::new();
    };
    let prefix = format!("{}.", name.to_string_lossy());
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter(|e| {
            let name = e.file_name();
            name.to_str()
                .and_then(|n| n.strip_prefix(&prefix))
                .is_some_and(|rest| KINDS.iter().any(|k| rest.starts_with(k)))
        })
        .map(|e| e.path())
        .collect();
    found.sort();
    found
}

/// The copies that open with something else than the unlocked file. A file that is not a readable
/// hosts file is left out: nobody can open it.
fn outdated(u: &Unlocked, files: Vec<PathBuf>) -> Vec<PathBuf> {
    files
        .into_iter()
        .filter(|f| u.vault.protected_alike(f).is_ok_and(|same| !same))
        .collect()
}

/// Outdated copies on this computer and in the sync folder. A folder that does not answer is an
/// error, so that the list does not look complete.
async fn find(state: &AppState) -> Result<(Vec<PathBuf>, Vec<PathBuf>), String> {
    let folder = state.config.lock().expect("config").sync_folder.clone();
    let remote = match folder {
        Some(dir) => {
            state
                .folder_io(FOLDER_TIMEOUT, move || copies_of(&sync::remote_path(&dir)))
                .await?
        }
        None => Vec::new(),
    };
    let guard = state.inner.lock().await;
    let u = guard.as_ref().ok_or(lang::pick(
        "The hosts file is locked",
        "Plik z hostami jest zablokowany",
    ))?;
    Ok(tokio::task::block_in_place(|| {
        (outdated(u, copies_of(&state.path)), outdated(u, remote))
    }))
}

/// Lists the outdated copies.
#[tauri::command]
pub async fn old_copies(state: State<'_, AppState>) -> Result<Vec<OldCopy>, String> {
    list(&state).await
}

async fn list(state: &AppState) -> Result<Vec<OldCopy>, String> {
    let (local, remote) = find(state).await?;
    let view = |files: Vec<PathBuf>, remote| {
        files.into_iter().filter_map(move |f| {
            Some(OldCopy {
                name: f.file_name()?.to_string_lossy().into_owned(),
                remote,
            })
        })
    };
    Ok(view(local, false).chain(view(remote, true)).collect())
}

/// Removes the outdated copies and returns how many. The backend finds them again, so the window
/// cannot name a file to remove.
#[tauri::command]
pub async fn delete_old_copies(state: State<'_, AppState>) -> Result<usize, String> {
    delete(&state).await
}

async fn delete(state: &AppState) -> Result<usize, String> {
    let (local, remote) = find(state).await?;
    let all = local.len() + remote.len();
    let remove = |files: Vec<PathBuf>| {
        files
            .iter()
            .filter(|f| std::fs::remove_file(f).is_ok())
            .count()
    };
    let mut removed = remove(local);
    if !remote.is_empty() {
        removed += state
            .folder_io(FOLDER_TIMEOUT, move || remove(remote))
            .await?;
    }
    state.log(format!(
        "removed copies with an earlier password or key list: {removed} of {all}"
    ));
    if removed < all {
        return Err(lang::tr!(
            "Removed {removed} of {all} copies. The rest could not be removed.",
            "Usunięto {removed} z {all} kopii. Reszty nie udało się usunąć."
        ));
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::Document;
    use vault::{KdfParams, Vault};

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_copies_with_the_earlier_password_are_offered_and_removed() {
        let dir = std::env::temp_dir().join(format!("mrm-old-copies-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let remote = dir.join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        let path = dir.join("hosts.mrm");
        let doc = Document::default();
        let mut vault =
            Vault::create(&path, "hidden-pass", KdfParams::FAST_FOR_TESTS, &doc).unwrap();
        vault.save(&doc).unwrap();
        std::fs::copy(&path, dir.join("hosts.mrm.before-pull")).unwrap();
        let conflict = |n: u32| {
            let mut p = sync::remote_path(&remote).into_os_string();
            p.push(format!(".conflict-{n}"));
            PathBuf::from(p)
        };
        std::fs::copy(&path, conflict(1)).unwrap();
        let state = AppState::new(path.clone());
        state.config.lock().unwrap().sync_folder = Some(remote.clone());
        vault.change_password("another-pass", &doc).unwrap();
        vault.save(&doc).unwrap();
        // Copies with the new password, damaged ones and other files stay.
        std::fs::copy(&path, conflict(2)).unwrap();
        std::fs::write(dir.join("hosts.mrm.damaged-1"), b"broken").unwrap();
        std::fs::write(dir.join("hosts.mrm.notes"), b"mine").unwrap();
        assert!(list(&state).await.is_err(), "the file is locked");
        *state.inner.lock().await = Some(Unlocked { vault, doc });

        let names: Vec<(String, bool)> = list(&state)
            .await
            .unwrap()
            .into_iter()
            .map(|c| (c.name, c.remote))
            .collect();
        // `.bak1` is the first version with the new password.
        assert!(
            names.contains(&("hosts.mrm.bak2".into(), false)),
            "{names:?}"
        );
        assert!(!names.iter().any(|(n, _)| n == "hosts.mrm.bak1"));
        assert!(names.contains(&("hosts.mrm.before-pull".into(), false)));
        assert_eq!(names.iter().filter(|(_, remote)| *remote).count(), 1);

        assert_eq!(delete(&state).await.unwrap(), names.len());
        assert!(list(&state).await.unwrap().is_empty());
        assert!(path.exists() && conflict(2).exists() && !conflict(1).exists());
        assert!(dir.join("hosts.mrm.bak1").exists());
        assert!(dir.join("hosts.mrm.damaged-1").exists() && dir.join("hosts.mrm.notes").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
