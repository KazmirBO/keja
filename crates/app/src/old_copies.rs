//! Copies of the hosts file that still open with an earlier master password, with a removed security
//! key or recovery code, or without the keys at all: backups, daily copies, the copies left by sync
//! conflicts and the temporary files of interrupted saves, on this computer and in the sync folder.
//! After the password or the keys change the interface lists them and offers to remove them, because
//! whoever knows the old password can still open them. The list is also in the backups window, for
//! another computer, which only downloaded the changed file, and for a folder that did not answer at
//! the time of the change.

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

/// Found copies.
#[derive(Debug, Serialize)]
pub struct OldCopies {
    copies: Vec<OldCopy>,
    /// Why the sync folder was not checked: the list has only the copies on this computer.
    folder_error: Option<String>,
}

/// Age from which a temporary file belongs to no save in progress.
pub(crate) const STALE_TMP: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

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
        .chain(vault::stale_tmp(path, STALE_TMP))
        .collect();
    found.sort();
    found
}

/// The copies of `path` with their headers: enough to tell what opens them, read before the document
/// is locked. The files in the folder may be on a slow share or only online. A file that cannot be
/// read is left out.
fn heads_of(path: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    copies_of(path)
        .into_iter()
        .filter_map(|f| {
            let head = vault::read_head(&f).ok()?;
            Some((f, head))
        })
        .collect()
}

/// The copies that open with something else than the unlocked file. A file that is not a readable
/// hosts file is left out: nobody can open it.
fn outdated(u: &Unlocked, files: Vec<(PathBuf, Vec<u8>)>) -> Vec<PathBuf> {
    files
        .into_iter()
        .filter(|(_, head)| u.vault.protected_alike_bytes(head).is_ok_and(|same| !same))
        .map(|(f, _)| f)
        .collect()
}

struct Found {
    local: Vec<PathBuf>,
    remote: Vec<PathBuf>,
    folder_error: Option<String>,
}

/// Outdated copies on this computer and in the sync folder. A folder that does not answer does not
/// hide the copies on this computer; `folder_error` then says that the list is not complete.
async fn find(state: &AppState) -> Result<Found, String> {
    let folder = state.config.lock().expect("config").sync_folder.clone();
    let remote = match folder {
        Some(dir) => {
            state
                .folder_io(FOLDER_TIMEOUT, move || {
                    if !dir.is_dir() {
                        return Err(sync::Error::NoFolder(dir).to_string());
                    }
                    Ok(heads_of(&sync::remote_path(&dir)))
                })
                .await
        }
        None => Ok(Ok(Vec::new())),
    };
    let (remote, folder_error) = match remote.and_then(|r| r) {
        Ok(files) => (files, None),
        Err(e) => (Vec::new(), Some(e)),
    };
    let path = state.path.clone();
    let local = tokio::task::spawn_blocking(move || heads_of(&path))
        .await
        .map_err(|e| e.to_string())?;
    let guard = state.inner.lock().await;
    let u = guard.as_ref().ok_or(lang::pick(
        "The hosts file is locked",
        "Plik z hostami jest zablokowany",
    ))?;
    Ok(Found {
        local: outdated(u, local),
        remote: outdated(u, remote),
        folder_error,
    })
}

/// Lists the outdated copies.
#[tauri::command]
pub async fn old_copies(state: State<'_, AppState>) -> Result<OldCopies, String> {
    list(&state).await
}

async fn list(state: &AppState) -> Result<OldCopies, String> {
    let found = find(state).await?;
    let view = |files: Vec<PathBuf>, remote| {
        files.into_iter().filter_map(move |f| {
            Some(OldCopy {
                name: f.file_name()?.to_string_lossy().into_owned(),
                remote,
            })
        })
    };
    Ok(OldCopies {
        copies: view(found.local, false)
            .chain(view(found.remote, true))
            .collect(),
        folder_error: found.folder_error,
    })
}

/// Removes the outdated copies and returns how many. The backend finds them again, so the window
/// cannot name a file to remove.
#[tauri::command]
pub async fn delete_old_copies(state: State<'_, AppState>) -> Result<usize, String> {
    delete(&state).await
}

/// Removes the files and returns how many are left. One that is already gone (a sync tool or
/// another computer removed it) does not count as left.
fn remove(files: &[PathBuf]) -> usize {
    files
        .iter()
        .filter(|f| {
            std::fs::remove_file(f).is_err_and(|e| e.kind() != std::io::ErrorKind::NotFound)
        })
        .count()
}

async fn delete(state: &AppState) -> Result<usize, String> {
    let found = find(state).await?;
    let all = found.local.len() + found.remote.len();
    let mut left = remove(&found.local);
    let mut folder_error = found.folder_error;
    if !found.remote.is_empty() {
        let count = found.remote.len();
        let files = found.remote;
        match state
            .folder_io(FOLDER_TIMEOUT, move || remove(&files))
            .await
        {
            Ok(n) => left += n,
            Err(e) => {
                left += count;
                folder_error = Some(e);
            }
        }
    }
    let removed = all - left;
    state.log(format!(
        "removed copies with an earlier password or key list: {removed} of {all}{}",
        if folder_error.is_some() {
            ", the sync folder was not checked"
        } else {
            ""
        }
    ));
    if let Some(e) = folder_error {
        return Err(lang::tr!(
            "Removed {removed} of {all} copies. The copies in the sync folder may still be there: {e}",
            "Usunięto {removed} z {all} kopii. Kopie w folderze synchronizacji mogły zostać: {e}"
        ));
    }
    if left > 0 {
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
            .copies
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
        assert!(list(&state).await.unwrap().copies.is_empty());
        assert!(path.exists() && conflict(2).exists() && !conflict(1).exists());
        assert!(dir.join("hosts.mrm.bak1").exists());
        assert!(dir.join("hosts.mrm.damaged-1").exists() && dir.join("hosts.mrm.notes").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_folder_that_does_not_answer_hides_neither_itself_nor_the_local_copies() {
        let dir = std::env::temp_dir().join(format!("mrm-old-hung-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let folder = dir.join("remote");
        std::fs::create_dir_all(&folder).unwrap();
        let path = dir.join("hosts.mrm");
        let doc = Document::default();
        let mut vault =
            Vault::create(&path, "hidden-pass", KdfParams::FAST_FOR_TESTS, &doc).unwrap();
        vault.change_password("another-pass", &doc).unwrap();
        let state = AppState::new(path.clone());
        state.config.lock().unwrap().sync_folder = Some(folder);
        *state.inner.lock().await = Some(Unlocked { vault, doc });

        // Held for the whole test, like a hung network share.
        let hung = state.folder_now().hang();
        // The document stays free while the folder is waited for.
        let (found, free) = tokio::join!(list(&state), async {
            tokio::task::yield_now().await;
            state.inner.try_lock().is_ok()
        });
        let found = found.unwrap();
        assert!(free);
        assert!(found.folder_error.unwrap().contains("does not respond"));
        assert!(found.copies.iter().all(|c| !c.remote));
        assert!(found.copies.iter().any(|c| c.name == "hosts.mrm.bak1"));
        // The local copies go, and the answer does not claim more.
        let e = delete(&state).await.unwrap_err();
        assert!(e.contains("may still be there"), "{e}");
        assert!(!dir.join("hosts.mrm.bak1").exists());
        drop(hung);
        assert_eq!(delete(&state).await.unwrap(), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
