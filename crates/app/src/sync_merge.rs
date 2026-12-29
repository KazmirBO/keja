//! Merging the two versions after a sync conflict (`model::merge`), as an alternative to keeping one
//! whole version.
//!
//! The base is a version from which both sides were made: the newest of the copies of the last
//! synchronized versions (`sync::read_bases`) that is among the earlier files of both documents
//! (`model::lineage`). The very last synchronized version is not enough: with Syncthing the other
//! computer may never have seen it, and against such a base our own last changes would look like
//! removals made there. Without a common version the base is an empty document: everything either
//! side has is kept, and the user chooses the version of every item that differs. All versions are
//! read with the key from memory, so a merge is possible only when the file in the folder has the
//! same master password and the same list of security keys as the unlocked file; otherwise the user
//! keeps one whole version as before. The plan shows the conflicts and the counts without field values; the merge checks
//! that neither file changed since the plan, saves the merged document locally (the replaced local
//! version also stays as a conflict copy, besides the `.bak` rotation) and uploads it to the folder
//! (the replaced file from the folder stays there as a conflict copy, as with keeping the local
//! version). The key does not change, so the file stays unlocked.

use std::collections::HashMap;

use model::merge::{Key, Pick, Plan};
use model::{Document, wipe};
use serde::{Deserialize, Serialize};
use tauri::State;

use crate::maintenance::{SyncRun, compare, keep_base, sync_view};
use crate::state::{AppState, FOLDER_TIMEOUT, Unlocked};

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

/// The plan for the interface, with the hashes of the two files it was made from; the merge is
/// done only when both are still the same.
#[derive(Serialize)]
pub struct MergePlan {
    plan: Plan,
    /// Whether a common earlier version was found; without it every difference is a conflict.
    common: bool,
    local: String,
    remote: String,
}

/// The user's choice for one conflict.
#[derive(Deserialize)]
pub struct Choice {
    key: Key,
    pick: Pick,
}

/// The three versions read with the key from memory.
struct Inputs {
    base: Document,
    common: bool,
    local: Document,
    remote: Document,
    local_hash: String,
    remote_hash: String,
}

fn other_key() -> String {
    lang::pick(
        "The file in the folder has a different master password, a different list of security keys or a recovery code that this file does not have, so it cannot be merged. Keep one whole version instead.",
        "Plik w folderze ma inne hasło główne, inną listę kluczy sprzętowych albo kod odzyskiwania, którego ten plik nie ma, więc nie da się go scalić. Zachowaj zamiast tego jedną całą wersję.",
    )
    .into()
}

/// Whether every key of `raw` (the file as written) is in `known` (the same file read into
/// `Document` and written again), at every level. Folders, hosts and the document keep the keys of a
/// newer version (`model::Unknown`); one inside something that does not (a port forward, a snippet)
/// would be dropped by a merge without a word. A `null` counts as absent.
fn covers(known: &serde_json::Value, raw: &serde_json::Value) -> bool {
    use serde_json::Value;
    match (known, raw) {
        (_, Value::Null) => true,
        (Value::Object(k), Value::Object(r)) => r
            .iter()
            .all(|(name, v)| v.is_null() || k.get(name).is_some_and(|kv| covers(kv, v))),
        (Value::Array(k), Value::Array(r)) => {
            k.len() == r.len() && k.iter().zip(r).all(|(kv, rv)| covers(kv, rv))
        }
        _ => true,
    }
}

/// Whether the file has the security keys of the unlocked vault and no recovery code that the vault
/// does not have. A merged document is saved with the local vault, so a key or a code added on
/// another computer would silently disappear.
fn same_keys(u: &Unlocked, data: &[u8]) -> bool {
    u.vault.protected_alike_bytes(data).unwrap_or(false)
}

fn read_remote_doc(u: &Unlocked, data: &[u8]) -> Result<Document, String> {
    vault::validate_bytes(data).map_err(|e| {
        lang::tr!(
            "The file in the folder does not look like a valid hosts file ({e}).",
            "Plik w folderze nie wygląda na poprawny plik z hostami ({e})."
        )
    })?;
    if !same_keys(u, data) {
        return Err(other_key());
    }
    let mut raw = match u.vault.read_bytes::<serde_json::Value>(data) {
        Ok(Some(raw)) => raw,
        Ok(None) => return Err(other_key()),
        Err(vault::Error::Decrypt) => {
            return Err(lang::pick(
                "The file in the folder is damaged: it does not pass authentication.",
                "Plik w folderze jest uszkodzony: nie przechodzi uwierzytelnienia.",
            )
            .into());
        }
        Err(e) => {
            return Err(lang::tr!(
                "Cannot read the file from the folder: {e}.",
                "Nie można odczytać pliku z folderu: {e}."
            ));
        }
    };
    let newer = || -> String {
        lang::pick(
            "The file in the folder comes from a newer version of the program, so a merge could lose its data. Keep one whole version or update the program.",
            "Plik w folderze pochodzi z nowszej wersji programu, więc scalenie mogłoby zgubić jego dane. Zachowaj jedną całą wersję albo zaktualizuj program.",
        )
        .into()
    };
    let doc = Document::deserialize(&raw).map_err(|_| newer());
    let covered = match &doc {
        Ok(doc) => serde_json::to_value(doc).map(|mut known| {
            let covered = covers(&known, &raw);
            wipe(&mut known);
            covered
        }),
        Err(_) => Ok(true),
    };
    // Both hold every password and key of the file as plain text.
    wipe(&mut raw);
    if !covered.map_err(err)? {
        return Err(newer());
    }
    doc
}

/// Reads and checks the three versions. `local` and `remote` are the bytes of the two files read
/// for this decision, `base` the base hash from the configuration.
fn inputs(
    state: &AppState,
    u: &Unlocked,
    local: Option<&[u8]>,
    remote: Option<&[u8]>,
    base: Option<&str>,
) -> Result<Inputs, String> {
    let local = local.ok_or_else(|| sync::Error::LocalMissing.to_string())?;
    let remote = remote.ok_or_else(|| sync::Error::RemoteMissing.to_string())?;
    let local_hash = sync::hash_bytes(local);
    let remote_hash = sync::hash_bytes(remote);
    if compare(Some(u), Some(local), Some(remote), base).status != sync::Status::Conflict {
        return Err(lang::pick(
            "There is no conflict to merge now; check the sync state again.",
            "Nie ma teraz konfliktu do scalenia; sprawdź ponownie stan synchronizacji.",
        )
        .into());
    }
    let remote_doc = read_remote_doc(u, remote)?;
    // A copy made with another key does not open; it is skipped like one from another history.
    let base_doc = sync::read_bases(&state.path).iter().find_map(|copy| {
        let hash = sync::hash_bytes(copy);
        let in_both = u.doc.lineage.contains(&hash) && remote_doc.lineage.contains(&hash);
        in_both
            .then(|| u.vault.read_bytes::<Document>(copy).ok().flatten())
            .flatten()
    });
    Ok(Inputs {
        common: base_doc.is_some(),
        base: base_doc.unwrap_or_default(),
        local: u.doc.clone(),
        remote: remote_doc,
        local_hash,
        remote_hash,
    })
}

async fn read_remote(
    state: &AppState,
    folder: &std::path::Path,
) -> Result<Option<Vec<u8>>, String> {
    let dir = folder.to_owned();
    state
        .folder_io(FOLDER_TIMEOUT, move || sync::read_remote(&dir))
        .await?
        .map_err(err)
}

fn locked() -> String {
    lang::pick(
        "The hosts file is locked",
        "Plik z hostami jest zablokowany",
    )
    .into()
}

pub(crate) async fn plan_in(
    state: &AppState,
    folder: &std::path::Path,
    base: Option<&str>,
) -> Result<MergePlan, String> {
    let remote = read_remote(state, folder).await?;
    let guard = state.inner.lock().await;
    let u = guard.as_ref().ok_or_else(locked)?;
    let local = sync::read_capped(&state.path).map_err(err)?;
    let i = inputs(state, u, local.as_deref(), remote.as_deref(), base)?;
    let plan = model::merge::plan(&i.base, &i.local, &i.remote).map_err(err)?;
    Ok(MergePlan {
        plan,
        common: i.common,
        local: i.local_hash,
        remote: i.remote_hash,
    })
}

/// Merges with the choices and returns the new base hash. `expected` are the hashes from the plan.
pub(crate) async fn merge_in(
    state: &AppState,
    folder: &std::path::Path,
    base: Option<&str>,
    choices: Vec<Choice>,
    expected: (&str, &str),
) -> Result<String, String> {
    let changed = || -> String {
        lang::pick(
            "The file changed since the merge was prepared; look at the conflicts again.",
            "Plik zmienił się od przygotowania scalenia; przejrzyj konflikty jeszcze raz.",
        )
        .into()
    };
    let remote = read_remote(state, folder).await?;
    let mut guard = state.inner.lock().await;
    let u = guard.as_mut().ok_or_else(locked)?;
    let local = sync::read_capped(&state.path).map_err(err)?;
    let i = inputs(state, u, local.as_deref(), remote.as_deref(), base)?;
    if (i.local_hash.as_str(), i.remote_hash.as_str()) != expected {
        return Err(changed());
    }
    let picks: HashMap<Key, Pick> = choices.into_iter().map(|c| (c.key, c.pick)).collect();
    let mut merged = model::merge::apply(&i.base, &i.local, &i.remote, &picks).map_err(err)?;
    merged.lineage = i.local.lineage.clone();
    merged.lineage.absorb(&i.remote.lineage, &i.remote_hash);
    state.extend_lineage(&mut merged);
    if let Some(data) = &local {
        sync::keep_conflict_copy(&state.path, data).map_err(err)?;
    }
    // As in `AppState::mutate`: a document with an additional factor is saved in version 2.
    let was_protected = u.vault.protected();
    u.vault.set_protected(!merged.mfa.is_empty());
    if let Err(e) = u.vault.save(&merged) {
        u.vault.set_protected(was_protected);
        return Err(e.to_string());
    }
    u.doc = merged;
    let saved = sync::read_capped(&state.path)
        .map_err(err)?
        .ok_or_else(|| sync::Error::LocalMissing.to_string())?;
    drop(guard);
    state.log("sync: versions merged locally");
    let dir = folder.to_owned();
    let data = saved.clone();
    let old_base = base.map(str::to_owned);
    let remote_hash = i.remote_hash;
    let hash = state
        .folder_io(FOLDER_TIMEOUT, move || {
            sync::push_bytes(&data, &dir, old_base.as_deref(), Some(&remote_hash))
        })
        .await?
        .map_err(|e| match e {
            sync::Error::Changed => lang::pick(
                "The merged version is saved on this computer, but the file in the folder changed meanwhile, so it was not uploaded; sync again.",
                "Scalona wersja jest zapisana na tym komputerze, ale plik w folderze zmienił się w międzyczasie, więc jej nie wysłano; zsynchronizuj ponownie.",
            )
            .to_string(),
            other => other.to_string(),
        })?;
    keep_base(state, &saved);
    Ok(hash)
}

fn configured(state: &AppState) -> Result<(std::path::PathBuf, Option<String>), String> {
    let c = state.config.lock().expect("config");
    Ok((
        c.sync_folder.clone().ok_or(lang::pick(
            "Sync is not configured.",
            "Synchronizacja nie jest skonfigurowana.",
        ))?,
        c.sync_base.clone(),
    ))
}

/// What merging the two versions would do: the conflicts to choose and the counts of the other
/// changes. Changes nothing.
#[tauri::command]
pub async fn sync_merge_plan(state: State<'_, AppState>) -> Result<MergePlan, String> {
    let (folder, base) = configured(&state)?;
    plan_in(&state, &folder, base.as_deref()).await
}

/// Merges the two versions with the choices for the conflicts; `local` and `remote` are the hashes
/// from the plan.
#[tauri::command]
pub async fn sync_merge(
    state: State<'_, AppState>,
    choices: Vec<Choice>,
    local: String,
    remote: String,
) -> Result<SyncRun, String> {
    let (folder, base) = configured(&state)?;
    let hash = merge_in(&state, &folder, base.as_deref(), choices, (&local, &remote)).await?;
    let same_folder = {
        let mut c = state.config.lock().expect("config");
        let same = c.sync_folder.as_deref() == Some(folder.as_path());
        if same {
            c.sync_base = Some(hash);
        }
        same
    };
    if same_folder {
        // The save error is already in the log; a lost base gives a cautious conflict at most.
        let _ = state.save_config();
        state.log("sync: merged version uploaded");
    } else {
        state.log("sync: the folder was changed meanwhile, the base was not saved");
    }
    Ok(SyncRun {
        view: sync_view(&state).await,
        locked: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::Protocol;
    use vault::{KdfParams, Vault};

    fn dirs(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let d = std::env::temp_dir().join(format!("mrm-merge-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let remote = d.join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        (d.join("hosts.mrm"), remote)
    }

    /// The vault password, made at run time; it protects only a test file.
    fn secret() -> String {
        format!("merge-{}", std::process::id())
    }

    /// An unlocked file in sync with the folder (base copy kept) and the base hash.
    async fn in_sync(name: &str) -> (AppState, std::path::PathBuf, String) {
        let (path, remote) = dirs(name);
        let doc = Document::default();
        let vault = Vault::create(&path, &secret(), KdfParams::FAST_FOR_TESTS, &doc).unwrap();
        let state = AppState::new(path);
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        let base = upload(&state, &remote, None).await;
        (state, remote, base)
    }

    async fn upload(state: &AppState, remote: &std::path::Path, base: Option<&str>) -> String {
        crate::maintenance::sync_pull_locked(state, remote, base, None)
            .await
            .expect("sync")
            .new_base
            .expect("base")
    }

    async fn add_host(state: &AppState, name: &str) -> model::Id {
        state
            .mutate(|d| {
                d.tree
                    .add_host(name, "10.0.0.1", Protocol::Ssh, None)
                    .map_err(err)
            })
            .await
            .unwrap()
    }

    async fn rename(state: &AppState, id: model::Id, name: &str) {
        let name = name.to_owned();
        state
            .mutate(|d| {
                d.tree.hosts.iter_mut().find(|h| h.id == id).unwrap().name = name;
                Ok(())
            })
            .await
            .unwrap();
    }

    /// Another computer in sync with the folder changes the document and uploads it.
    fn change_elsewhere(remote: &std::path::Path, f: impl FnOnce(&mut Document)) {
        let path = sync::remote_path(remote);
        let (vault, mut doc) = Vault::open::<Document>(&path, &secret()).unwrap();
        f(&mut doc);
        doc.lineage
            .push(&sync::file_hash(&path).unwrap().expect("a file"));
        vault.save(&doc).unwrap();
    }

    fn new_host(d: &mut Document, name: &str) -> model::Id {
        d.tree
            .add_host(name, "10.0.0.1", Protocol::Ssh, None)
            .unwrap()
    }

    /// A second computer with its own copy of the file and of the folder, in sync with the first;
    /// both upload automatically, as with Syncthing.
    async fn second_computer(first: &AppState, remote: &std::path::Path) -> AppState {
        let (path, remote2) = dirs(&format!(
            "second-{}",
            remote
                .parent()
                .unwrap()
                .file_name()
                .unwrap()
                .to_string_lossy()
        ));
        std::fs::copy(&first.path, &path).unwrap();
        std::fs::copy(sync::remote_path(remote), sync::remote_path(&remote2)).unwrap();
        let (vault, doc) = Vault::open::<Document>(&path, &secret()).unwrap();
        let second = AppState::new(path);
        *second.inner.lock().await = Some(Unlocked { vault, doc });
        for (state, folder) in [(first, remote), (&second, remote2.as_path())] {
            state.config.lock().unwrap().sync_folder = Some(folder.to_owned());
            assert_eq!(status(state).await, "in_sync");
            assert!(state.config.lock().unwrap().sync_base.is_some());
        }
        second
    }

    async fn status(state: &AppState) -> String {
        serde_json::to_value(sync_view(state).await).unwrap()["status"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn folder_of(state: &AppState) -> (std::path::PathBuf, Option<String>) {
        let c = state.config.lock().unwrap();
        (c.sync_folder.clone().unwrap(), c.sync_base.clone())
    }

    /// The sync tool keeps the file of `winner` in both folders.
    fn tool_keeps(winner: &AppState, loser: &AppState) {
        std::fs::copy(
            sync::remote_path(&folder_of(winner).0),
            sync::remote_path(&folder_of(loser).0),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn a_version_made_without_our_changes_is_a_conflict_and_merges_with_them() {
        let (a, remote, _) = in_sync("parallel").await;
        let old = add_host(&a, "old").await;
        let base = sync::file_hash(&sync::remote_path(&remote)).unwrap();
        upload(&a, &remote, base.as_deref()).await;
        let b = second_computer(&a, &remote).await;
        // Offline: both change and upload to their own copy of the folder.
        let from_a = add_host(&a, "from-a").await;
        rename(&a, old, "renamed-on-a").await;
        let from_b = add_host(&b, "from-b").await;
        assert_eq!(status(&a).await, "in_sync");
        assert_eq!(status(&b).await, "in_sync");
        tool_keeps(&b, &a);

        // The file is new to A, but it was not made from the version of A.
        assert_eq!(status(&a).await, "conflict");
        let (folder, base) = folder_of(&a);
        let e = crate::maintenance::sync_pull_locked(&a, &folder, base.as_deref(), None)
            .await
            .err()
            .unwrap();
        assert!(e.contains("Conflict"), "{e}");
        let p = plan_in(&a, &folder, base.as_deref()).await.unwrap();
        assert!(p.common, "the version from before both changes");
        assert!(p.plan.conflicts.is_empty());
        assert_eq!((p.plan.from_local, p.plan.from_remote), (2, 1));
        let hashes = (p.local.as_str(), p.remote.as_str());
        let new_base = merge_in(&a, &folder, base.as_deref(), Vec::new(), hashes)
            .await
            .unwrap();
        a.config.lock().unwrap().sync_base = Some(new_base);
        {
            let guard = a.inner.lock().await;
            let tree = &guard.as_ref().unwrap().doc.tree;
            assert!(tree.host(from_a).is_some() && tree.host(from_b).is_some());
            assert_eq!(tree.host(old).unwrap().name, "renamed-on-a");
        }
        assert_eq!(status(&a).await, "in_sync");
        // For B the merged version is an ordinary newer one.
        tool_keeps(&a, &b);
        let view = serde_json::to_value(sync_view(&b).await).unwrap();
        assert_eq!(view["status"], "remote_changes");
        assert_eq!(view["review"], false);
    }

    #[tokio::test]
    async fn keeping_the_local_version_settles_the_choice_for_the_other_computer() {
        let (a, remote, _) = in_sync("keep-local").await;
        let b = second_computer(&a, &remote).await;
        add_host(&a, "from-a").await;
        add_host(&b, "from-b").await;
        tool_keeps(&b, &a);
        let (folder, base) = folder_of(&a);
        let keep = Some(sync::Keep::Local);
        crate::maintenance::sync_pull_locked(&a, &folder, base.as_deref(), keep)
            .await
            .unwrap();
        tool_keeps(&a, &b);
        assert_eq!(status(&b).await, "remote_changes");
    }

    #[tokio::test]
    async fn an_old_version_put_into_the_folder_does_not_undo_changes() {
        let (state, remote, _) = in_sync("replay").await;
        state.config.lock().unwrap().sync_folder = Some(remote.clone());
        assert_eq!(status(&state).await, "in_sync");
        let old = std::fs::read(&state.path).unwrap();
        let id = add_host(&state, "db").await;
        assert_eq!(status(&state).await, "in_sync");
        std::fs::write(sync::remote_path(&remote), &old).unwrap();
        // Not a newer version: the local one goes back to the folder.
        assert_eq!(status(&state).await, "local_changes");
        let (folder, base) = folder_of(&state);
        upload(&state, &folder, base.as_deref()).await;
        assert_ne!(std::fs::read(sync::remote_path(&remote)).unwrap(), old);
        let guard = state.inner.lock().await;
        assert!(guard.as_ref().unwrap().doc.tree.host(id).is_some());
    }

    #[tokio::test]
    async fn a_version_without_a_known_order_needs_an_explicit_choice() {
        let (state, remote, _) = in_sync("unknown").await;
        state.config.lock().unwrap().sync_folder = Some(remote.clone());
        assert_eq!(status(&state).await, "in_sync");
        // An older version of the program saves the file without the list of earlier ones.
        let path = sync::remote_path(&remote);
        let (vault, mut doc) = Vault::open::<Document>(&path, &secret()).unwrap();
        new_host(&mut doc, "theirs");
        vault.save(&doc).unwrap();
        let view = serde_json::to_value(sync_view(&state).await).unwrap();
        assert_eq!(view["status"], "remote_changes");
        assert_eq!(view["review"], true);
        let (folder, base) = folder_of(&state);
        let run =
            |keep| crate::maintenance::sync_pull_locked(&state, &folder, base.as_deref(), keep);
        let e = run(None).await.err().unwrap();
        assert!(e.contains("may not contain your last changes"), "{e}");
        assert!(state.inner.lock().await.is_some());
        run(Some(sync::Keep::Remote)).await.unwrap();
        assert_eq!(
            std::fs::read(&state.path).unwrap(),
            std::fs::read(&path).unwrap()
        );
    }

    /// Contents of the `*.conflict-<time>` copies next to the local file.
    fn conflict_copies(state: &AppState) -> Vec<Vec<u8>> {
        std::fs::read_dir(state.path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap())
            .filter(|e| e.file_name().to_string_lossy().contains(".conflict-"))
            .map(|e| std::fs::read(e.path()).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn a_failed_upload_after_the_merge_keeps_the_merged_file() {
        let (state, remote, base) = in_sync("upload-fails").await;
        let mut added = None;
        change_elsewhere(&remote, |d| added = Some(new_host(d, "theirs")));
        let ours = add_host(&state, "ours").await;
        let before = std::fs::read(&state.path).unwrap();
        let p = plan_in(&state, &remote, Some(&base)).await.unwrap();
        // The merge reads the remote file first and then waits for the document lock; the folder
        // disappears in the meantime.
        let guard = state.inner.lock().await;
        let hashes = (p.local.as_str(), p.remote.as_str());
        let merge = merge_in(&state, &remote, Some(&base), Vec::new(), hashes);
        tokio::pin!(merge);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(500), &mut merge)
                .await
                .is_err(),
            "the merge waits for the document"
        );
        std::fs::remove_dir_all(&remote).unwrap();
        drop(guard);
        merge.await.unwrap_err();

        let guard = state.inner.lock().await;
        let u = guard.as_ref().expect("still unlocked");
        assert!(u.doc.tree.host(ours).is_some());
        assert!(u.doc.tree.host(added.unwrap()).is_some());
        let local = std::fs::read(&state.path).unwrap();
        let from_file: Document = u.vault.read_bytes(&local).unwrap().unwrap();
        assert_eq!(from_file, u.doc);
        assert_eq!(conflict_copies(&state), [before]);
    }

    #[tokio::test]
    async fn changes_on_both_sides_merge_and_upload() {
        let (state, remote, base) = in_sync("both").await;
        let mut added = None;
        change_elsewhere(&remote, |d| added = Some(new_host(d, "theirs")));
        let theirs = added.unwrap();
        let ours = add_host(&state, "ours").await;
        let before = std::fs::read(&state.path).unwrap();

        let p = plan_in(&state, &remote, Some(&base)).await.unwrap();
        assert!(p.plan.conflicts.is_empty());
        assert_eq!((p.plan.from_local, p.plan.from_remote), (1, 1));
        let new_base = merge_in(
            &state,
            &remote,
            Some(&base),
            Vec::new(),
            (&p.local, &p.remote),
        )
        .await
        .unwrap();

        let guard = state.inner.lock().await;
        let u = guard.as_ref().expect("still unlocked");
        assert!(u.doc.tree.host(ours).is_some() && u.doc.tree.host(theirs).is_some());
        // Both sides now hold the merged version, which is also the new base copy.
        let local = std::fs::read(&state.path).unwrap();
        assert_eq!(local, std::fs::read(sync::remote_path(&remote)).unwrap());
        assert_eq!(sync::hash_bytes(&local), new_base);
        assert_eq!(sync::read_bases(&state.path)[0], local);
        let from_file: Document = u.vault.read_bytes(&local).unwrap().unwrap();
        assert_eq!(from_file, u.doc);
        // The version from before the merge stays next to the file.
        assert_eq!(conflict_copies(&state), [before]);
    }

    #[tokio::test]
    async fn a_conflict_needs_a_choice_and_the_plan_must_be_current() {
        let (state, remote, base) = in_sync("choice").await;
        let id = add_host(&state, "db").await;
        let base = upload(&state, &remote, Some(&base)).await;
        change_elsewhere(&remote, |d| {
            d.tree.hosts.iter_mut().find(|h| h.id == id).unwrap().name = "db-there".into();
        });
        rename(&state, id, "db-here").await;

        let p = plan_in(&state, &remote, Some(&base)).await.unwrap();
        assert_eq!(p.plan.conflicts.len(), 1);
        let key = p.plan.conflicts[0].key.clone();
        let hashes = (p.local.as_str(), p.remote.as_str());
        let e = merge_in(&state, &remote, Some(&base), Vec::new(), hashes)
            .await
            .unwrap_err();
        assert!(e.contains("every item changed on both sides"), "{e}");
        let e = merge_in(
            &state,
            &remote,
            Some(&base),
            vec![Choice {
                key: key.clone(),
                pick: Pick::Remote,
            }],
            (hashes.0, "0000"),
        )
        .await
        .unwrap_err();
        assert!(e.contains("changed since the merge was prepared"), "{e}");
        merge_in(
            &state,
            &remote,
            Some(&base),
            vec![Choice {
                key,
                pick: Pick::Remote,
            }],
            hashes,
        )
        .await
        .unwrap();
        let guard = state.inner.lock().await;
        assert_eq!(
            guard.as_ref().unwrap().doc.tree.host(id).unwrap().name,
            "db-there"
        );
    }

    #[tokio::test]
    async fn without_a_common_version_nothing_is_lost_and_every_difference_is_asked() {
        let (state, remote, base) = in_sync("nobase").await;
        let both = add_host(&state, "both").await;
        let base = upload(&state, &remote, Some(&base)).await;
        change_elsewhere(&remote, |d| {
            d.tree.hosts.iter_mut().find(|h| h.id == both).unwrap().name = "both-there".into();
            new_host(d, "theirs");
        });
        add_host(&state, "ours").await;
        sync::forget_base(&state.path).unwrap();
        let p = plan_in(&state, &remote, Some(&base)).await.unwrap();
        assert!(!p.common);
        assert_eq!(p.plan.conflicts.len(), 1, "changed there only, but asked");
        assert_eq!((p.plan.from_local, p.plan.from_remote), (1, 1));
        let choices = vec![Choice {
            key: p.plan.conflicts[0].key.clone(),
            pick: Pick::Remote,
        }];
        merge_in(&state, &remote, Some(&base), choices, (&p.local, &p.remote))
            .await
            .unwrap();
        let guard = state.inner.lock().await;
        let mut names: Vec<&str> = guard
            .as_ref()
            .unwrap()
            .doc
            .tree
            .hosts
            .iter()
            .map(|h| h.name.as_str())
            .collect();
        names.sort_unstable();
        assert_eq!(names, ["both-there", "ours", "theirs"]);
    }

    #[tokio::test]
    async fn with_another_key_there_is_no_merge() {
        // A file in the folder with another master password.
        let (state, remote, base) = in_sync("otherkey").await;
        add_host(&state, "a").await;
        let other = remote.join("other.mrm");
        let secret = format!("other-{}", std::process::id());
        Vault::create(
            &other,
            &secret,
            KdfParams::FAST_FOR_TESTS,
            &Document::default(),
        )
        .unwrap();
        std::fs::copy(&other, sync::remote_path(&remote)).unwrap();
        let e = plan_in(&state, &remote, Some(&base)).await.err().unwrap();
        assert!(e.contains("different master password"), "{e}");
    }

    #[tokio::test]
    async fn a_recovery_code_merges_only_into_the_file_that_has_it() {
        let (state, remote, _) = in_sync("recovery").await;
        let mut guard = state.inner.lock().await;
        let u = guard.as_mut().unwrap();
        let salt = Vault::new_key_salt().unwrap();
        u.vault
            .add_key(&u.doc, "A", b"cred", &salt, &[1; vault::KEY_SECRET_LEN])
            .unwrap();
        let without = std::fs::read(&state.path).unwrap();
        let code = vault::RecoveryCode::generate().unwrap();
        u.vault.add_recovery(&u.doc, &code).unwrap();
        let with = std::fs::read(&state.path).unwrap();
        // The local file has the code: the version from before it merges and the code stays.
        assert!(same_keys(u, &without) && same_keys(u, &with));
        assert!(read_remote_doc(u, &without).is_ok());
        // Only the file in the folder has it: a merge would drop the code.
        let path = remote.join("earlier.mrm");
        std::fs::write(&path, &without).unwrap();
        let vault::Opened::NeedsKey(challenge) =
            Vault::open_step::<Document>(&path, &secret()).unwrap()
        else {
            panic!("the file has a key");
        };
        let (vault, doc) = challenge
            .finish(b"cred", &[1; vault::KEY_SECRET_LEN])
            .unwrap();
        let e = read_remote_doc(&Unlocked { vault, doc }, &with)
            .err()
            .unwrap();
        assert!(e.contains("recovery code"), "{e}");
    }

    #[test]
    fn unknown_keys_from_a_newer_version_are_noticed() {
        let known =
            serde_json::json!({"tree": {"hosts": [{"id": 1, "name": "a"}]}, "settings": {}});
        let same = serde_json::json!({"tree": {"hosts": [{"id": 1, "name": "a", "notes": null}]}});
        assert!(covers(&known, &same));
        let newer =
            serde_json::json!({"tree": {"hosts": [{"id": 1, "name": "a", "color": "red"}]}});
        assert!(!covers(&known, &newer));
        let more = serde_json::json!({"tree": {"hosts": [{"id": 1}, {"id": 2}]}});
        assert!(!covers(&known, &more));
    }
}
