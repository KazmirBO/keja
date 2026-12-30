//! Merging the two versions after a sync conflict (`model::merge`), as an alternative to keeping one
//! whole version.
//!
//! The base is a version from which both sides were made: the newest of the copies of the last
//! synchronized versions (`sync::read_bases`) and of the backups that is among the earlier files of
//! both documents (`model::lineage`). The very last synchronized version is not enough: with Syncthing the other
//! computer may never have seen it, and against such a base our own last changes would look like
//! removals made there. Without a common version the base is an empty document: everything either
//! side has is kept, and the user chooses the version of every item that differs. All versions are
//! read with the key from memory, so a merge is possible only when the file in the folder has the
//! same master password and the same data key as the unlocked file; otherwise the user keeps one whole
//! version as before. A security key or a recovery code added to only one of the versions stays in the
//! merged file (`Vault::save_adopting`). The plan shows the conflicts and the counts without field values; the merge checks
//! that neither file changed since the plan, saves the merged document locally (the replaced local
//! version also stays as a conflict copy, besides the `.bak` rotation) and uploads it to the folder
//! (the replaced file from the folder stays there as a conflict copy, as with keeping the local
//! version). The key does not change, so the file stays unlocked.

use std::collections::HashMap;

use model::merge::{Key, Pick, Plan};
use model::{Document, wipe};
use serde::{Deserialize, Serialize};
use tauri::State;

use crate::maintenance::{SyncRun, compare, keep_base, save_adopting, sync_view};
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
        "The master password was changed, a security key was added for the first time, or a key or the recovery code was removed in only one of the versions, so they cannot be merged. Keep one whole version instead.",
        "Tylko w jednej z wersji zmieniono hasło główne, dodano pierwszy klucz sprzętowy albo usunięto klucz lub kod odzyskiwania, więc nie da się ich scalić. Zachowaj zamiast tego jedną całą wersję.",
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

/// Whether the security keys allow the merge. The merged document is saved with the keys of both
/// versions, which needs one data key. A file without keys, while this one has them, is refused
/// although the key from the password reads it: whoever knows the password and can write to the
/// folder could make such a file, and a merge would take their addresses and trusted keys into the
/// file that the security key protects.
fn check_keys(u: &Unlocked, data: &[u8]) -> Result<(), String> {
    let theirs = vault::header_info(data).map_err(err)?;
    if !theirs.hardware_key && !u.vault.keys().is_empty() {
        return Err(lang::pick(
            "The file in the folder does not require the security key that protects this file, so it is not merged (it could be planted). If you know that it is yours, turn the key off here (Settings), merge and add the key again; otherwise keep the local version.",
            "Plik w folderze nie wymaga klucza sprzętowego, który chroni ten plik, więc nie jest scalany (mógłby być podrzucony). Jeśli wiesz, że jest Twój, wyłącz tu klucz (Ustawienia), scal wersje i dodaj klucz ponownie; w innym razie zachowaj wersję lokalną.",
        )
        .into());
    }
    match u.vault.compare_keys(data) {
        Some(d) if d.too_many => Err(lang::tr!(
            "The two versions have more than {} security keys together, so they cannot be merged. Remove one of the keys or keep one whole version.",
            "Obie wersje mają razem więcej niż {} klucze sprzętowe, więc nie da się ich scalić. Usuń któryś z kluczy albo zachowaj jedną całą wersję.",
            vault::MAX_KEYS
        )),
        Some(_) => Ok(()),
        // Damage is told apart when the file is read.
        None if matches!(u.vault.verify_bytes(data), Err(vault::Error::Decrypt)) => Ok(()),
        None => Err(other_key()),
    }
}

/// Why the version from the folder cannot be merged, as far as it shows before the plan is made.
pub(crate) fn refusal(u: &Unlocked, data: &[u8]) -> Option<String> {
    read_remote_doc(u, data).err()
}

fn read_remote_doc(u: &Unlocked, data: &[u8]) -> Result<Document, String> {
    vault::validate_bytes(data).map_err(|e| {
        lang::tr!(
            "The file in the folder does not look like a valid hosts file ({e}).",
            "Plik w folderze nie wygląda na poprawny plik z hostami ({e})."
        )
    })?;
    check_keys(u, data)?;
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

/// The newest version kept here that is among the earlier files of both documents. An hour of editing
/// makes more uploads than there are base copies, so the backups and the daily copies count too: a
/// version that the other computer started from is often the one from before the first save of the
/// day. A copy made with another key does not open; it is skipped like one from another history.
fn common_version(state: &AppState, u: &Unlocked, remote: &Document) -> Option<Document> {
    let mut found: Vec<(usize, Vec<u8>)> = sync::read_bases(&state.path)
        .into_iter()
        .chain(crate::maintenance::read_backup_files(&state.path))
        .filter_map(|copy| {
            let hash = sync::hash_bytes(&copy);
            let place = u.doc.lineage.place(&hash)?;
            remote.lineage.contains(&hash).then_some((place, copy))
        })
        .collect();
    found.sort_by_key(|(place, _)| std::cmp::Reverse(*place));
    found
        .iter()
        .find_map(|(_, copy)| u.vault.read_bytes::<Document>(copy).ok().flatten())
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
    // A version made from ours is a conflict only because of the keys (`compare`): nothing changed
    // here since.
    let made_from_ours = remote_doc.lineage.contains(&local_hash);
    let base_doc = if made_from_ours {
        Some(u.doc.clone())
    } else {
        common_version(state, u, &remote_doc)
    };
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
    let theirs = remote.as_deref().unwrap_or_default();
    if let Err(e) = save_adopting(state, &mut u.vault, &merged, theirs) {
        u.vault.set_protected(was_protected);
        return Err(e.to_string());
    }
    u.doc = merged;
    // As in `keep_local`: the base of the next merge when the other computer goes on from it.
    keep_base(state, theirs);
    let saved = sync::read_capped(&state.path)
        .map_err(err)?
        .ok_or_else(|| sync::Error::LocalMissing.to_string())?;
    drop(guard);
    state.log("sync: versions merged locally");
    let dir = folder.to_owned();
    let data = saved.clone();
    let remote_hash = i.remote_hash;
    let hash = state
        .folder_io(FOLDER_TIMEOUT, move || {
            // No base: the replaced file stays as a conflict copy, also one synchronized before.
            sync::push_bytes(&data, &dir, None, Some(&remote_hash))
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
        // The first poll of the merge starts the read. On a slow disk it takes longer than any fixed
        // time, and a folder removed before its end would stop the merge itself.
        let read = async {
            while !state.folder_now().idle() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            biased;
            r = &mut merge => panic!("the merge did not wait for the document: {r:?}"),
            () = read => {}
        }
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
        for n in 1..=crate::config::MAX_BACKUPS {
            let _ = std::fs::remove_file(vault::backup_file(&state.path, n));
        }
        for day in vault::day_files(&state.path) {
            std::fs::remove_file(vault::day_file(&state.path, day)).unwrap();
        }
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
        assert!(e.contains("master password was changed"), "{e}");
    }

    const CRED: &[u8] = b"cred";
    const DEVICE: [u8; vault::KEY_SECRET_LEN] = [1; vault::KEY_SECRET_LEN];

    /// Two computers in sync, with one security key in the file.
    async fn keyed_computers(name: &str) -> (AppState, AppState) {
        let (state, remote, _) = in_sync(name).await;
        {
            let mut guard = state.inner.lock().await;
            let u = guard.as_mut().unwrap();
            let salt = Vault::new_key_salt().unwrap();
            state.extend_lineage(&mut u.doc);
            u.vault.add_key(&u.doc, "A", CRED, &salt, &DEVICE).unwrap();
        }
        let base = upload(&state, &remote, None).await;
        {
            let mut c = state.config.lock().unwrap();
            c.sync_folder = Some(remote.clone());
            c.sync_base = Some(base.clone());
        }
        let (path, remote2) = dirs(&format!("{name}-2"));
        std::fs::copy(&state.path, &path).unwrap();
        std::fs::copy(sync::remote_path(&remote), sync::remote_path(&remote2)).unwrap();
        let second = AppState::new(path);
        *second.inner.lock().await = Some(open_keyed(&second.path));
        {
            let mut c = second.config.lock().unwrap();
            c.sync_folder = Some(remote2);
            c.sync_base = Some(base);
        }
        for state in [&state, &second] {
            assert_eq!(status(state).await, "in_sync");
        }
        (state, second)
    }

    fn open_keyed(path: &std::path::Path) -> Unlocked {
        let vault::Opened::NeedsKey(challenge) =
            Vault::open_step::<Document>(path, &secret()).unwrap()
        else {
            panic!("the file has a key");
        };
        let (vault, doc) = challenge.finish(CRED, &DEVICE).unwrap();
        Unlocked { vault, doc }
    }

    fn opens_with_code(path: &std::path::Path, code: &vault::RecoveryCode) -> bool {
        let Ok(vault::Opened::NeedsKey(challenge)) = Vault::open_step::<Document>(path, &secret())
        else {
            panic!("the file has a key");
        };
        challenge.finish_recovery::<Document>(code).is_ok()
    }

    /// Creates a recovery code and uploads the file, as the program does.
    async fn add_code(state: &AppState) -> vault::RecoveryCode {
        let code = vault::RecoveryCode::generate().unwrap();
        let pre = {
            let mut guard = state.inner.lock().await;
            let u = guard.as_mut().unwrap();
            let pre = state.sync_pre(&u.doc).await;
            state.extend_lineage(&mut u.doc);
            u.vault.add_recovery(&u.doc, &code).unwrap();
            pre
        };
        state.upload_saved(pre).await;
        code
    }

    /// One whole version, chosen in the settings.
    async fn keep(state: &AppState, keep: sync::Keep) {
        let (folder, base) = folder_of(state);
        let run = crate::maintenance::sync_pull_locked(state, &folder, base.as_deref(), Some(keep))
            .await
            .unwrap();
        state.config.lock().unwrap().sync_base = run.new_base;
    }

    async fn view(state: &AppState) -> serde_json::Value {
        serde_json::to_value(sync_view(state).await).unwrap()
    }

    #[tokio::test]
    async fn a_recovery_code_created_on_one_computer_survives_a_merge_and_a_choice() {
        for merge in [true, false] {
            let (first, second) = keyed_computers(&format!("code-{merge}")).await;
            // The code is created on one computer while the other one changes a host.
            add_host(&first, "ours").await;
            let code = add_code(&second).await;
            tool_keeps(&second, &first);
            let seen = view(&first).await;
            assert_eq!(seen["status"], "conflict");
            assert_eq!(seen["mergeable"], true, "{}", seen["merge_refused"]);
            assert_eq!(seen["keep_notes"]["local"], serde_json::Value::Null);
            if merge {
                let (folder, base) = folder_of(&first);
                let p = plan_in(&first, &folder, base.as_deref()).await.unwrap();
                assert!(p.common && p.plan.conflicts.is_empty());
                merge_in(
                    &first,
                    &folder,
                    base.as_deref(),
                    Vec::new(),
                    (&p.local, &p.remote),
                )
                .await
                .unwrap();
            } else {
                keep(&first, sync::Keep::Local).await;
            }
            assert!(opens_with_code(&first.path, &code), "merge: {merge}");
            let folder = folder_of(&first).0;
            assert!(opens_with_code(&sync::remote_path(&folder), &code));
            // And after the next save.
            add_host(&first, "later").await;
            assert!(opens_with_code(&first.path, &code));
            assert_eq!(open_keyed(&first.path).doc.tree.hosts.len(), 2);
        }
    }

    #[tokio::test]
    async fn a_newer_version_without_our_recovery_code_does_not_replace_the_file() {
        let (first, second) = keyed_computers("code-lost").await;
        let code = add_code(&first).await;
        // As the released versions did it: the version of the other computer goes up by the user's
        // choice, with ours among its earlier files but without the code.
        {
            let mut guard = second.inner.lock().await;
            let u = guard.as_mut().unwrap();
            new_host(&mut u.doc, "theirs");
            let ours = sync::file_hash(&first.path).unwrap().unwrap();
            u.doc.lineage.push(&ours);
            u.vault.save(&u.doc).unwrap();
        }
        std::fs::copy(&second.path, sync::remote_path(&folder_of(&second).0)).unwrap();
        tool_keeps(&second, &first);
        let seen = view(&first).await;
        assert_eq!(seen["status"], "conflict");
        assert_eq!(seen["mergeable"], true);
        let note = seen["keep_notes"]["remote"].as_str().unwrap();
        assert!(note.contains("recovery code of the local file will stop working"));
        let (folder, base) = folder_of(&first);
        let p = plan_in(&first, &folder, base.as_deref()).await.unwrap();
        // Nothing changed here since, so their changes are taken without a question.
        assert!(p.plan.conflicts.is_empty());
        merge_in(
            &first,
            &folder,
            base.as_deref(),
            Vec::new(),
            (&p.local, &p.remote),
        )
        .await
        .unwrap();
        assert!(opens_with_code(&first.path, &code));
        assert_eq!(open_keyed(&first.path).doc.tree.hosts.len(), 1);
        // The other computer takes the result as an ordinary newer version, with the code.
        tool_keeps(&first, &second);
        assert_eq!(status(&second).await, "remote_changes");
    }

    #[tokio::test]
    async fn a_recovery_code_removed_on_purpose_does_not_come_back() {
        let (first, second) = keyed_computers("code-removed").await;
        let code = add_code(&first).await;
        tool_keeps(&first, &second);
        let (folder, base) = folder_of(&second);
        let run = crate::maintenance::sync_pull_locked(&second, &folder, base.as_deref(), None)
            .await
            .unwrap();
        assert!(second.inner.lock().await.is_none(), "downloaded");
        *second.inner.lock().await = Some(open_keyed(&second.path));
        second.config.lock().unwrap().sync_base = run.new_base;
        assert!(opens_with_code(&second.path, &code));
        // Removed here, while the other computer changes a host in the version with the code.
        {
            let mut guard = first.inner.lock().await;
            let u = guard.as_mut().unwrap();
            let salt = Vault::new_key_salt().unwrap();
            let stays = [(CRED.to_vec(), DEVICE)];
            first.extend_lineage(&mut u.doc);
            u.vault.remove_recovery(&u.doc, &salt, &stays).unwrap();
        }
        add_host(&second, "theirs").await;
        tool_keeps(&second, &first);
        let seen = view(&first).await;
        assert_eq!(seen["status"], "conflict");
        assert_eq!(seen["mergeable"], false);
        let why = seen["merge_refused"].as_str().unwrap();
        assert!(why.contains("recovery code was removed"), "{why}");
        let note = seen["keep_notes"]["local"].as_str().unwrap();
        assert!(note.contains("changed on the other computer"), "{note}");
        let (folder, base) = folder_of(&first);
        let e = plan_in(&first, &folder, base.as_deref()).await.err();
        assert_eq!(e.as_deref(), Some(why), "the plan and the view agree");
        keep(&first, sync::Keep::Local).await;
        assert!(!opens_with_code(&first.path, &code));
        assert!(!opens_with_code(&sync::remote_path(&folder), &code));
    }

    #[tokio::test]
    async fn a_file_without_the_security_key_is_not_merged_into_the_one_with_it() {
        let (first, _) = keyed_computers("no-key").await;
        let (folder, base) = folder_of(&first);
        // The version from before the key, changed by someone who knows the password.
        let old = first.path.with_file_name("hosts.mrm.bak1");
        let (vault, mut doc) = Vault::open::<Document>(&old, &secret()).unwrap();
        new_host(&mut doc, "planted");
        vault.save(&doc).unwrap();
        std::fs::copy(&old, sync::remote_path(&folder)).unwrap();
        add_host(&first, "ours").await;
        let seen = view(&first).await;
        assert_eq!(seen["status"], "conflict");
        assert_eq!(seen["mergeable"], false);
        let e = plan_in(&first, &folder, base.as_deref()).await.err();
        let e = e.expect("refused");
        assert!(e.contains("does not require the security key"), "{e}");
        // Keeping the local version takes nothing from it.
        keep(&first, sync::Keep::Local).await;
        let kept = open_keyed(&first.path);
        assert_eq!(kept.vault.keys().len(), 1);
        assert_eq!(kept.doc.tree.hosts.len(), 1);
    }

    #[tokio::test]
    async fn a_day_of_saves_does_not_push_out_the_version_common_to_both_computers() {
        let (a, remote, _) = in_sync("many-saves").await;
        let old = add_host(&a, "old").await;
        let gone = add_host(&a, "gone").await;
        let base = sync::file_hash(&sync::remote_path(&remote)).unwrap();
        upload(&a, &remote, base.as_deref()).await;
        let b = second_computer(&a, &remote).await;
        // The daily copy is the version from before today's first save, as on the next morning.
        for day in vault::day_files(&a.path) {
            std::fs::remove_file(vault::day_file(&a.path, day)).unwrap();
        }
        // More saves than base copies and backups, each one uploaded.
        a.mutate(|d| d.tree.remove_host(gone).map(|_| ()).map_err(err))
            .await
            .unwrap();
        for n in 0..sync::BASE_COPIES + crate::config::MAX_BACKUPS {
            add_host(&a, &format!("a{n}")).await;
        }
        rename(&b, old, "renamed-on-b").await;
        tool_keeps(&b, &a);
        assert_eq!(status(&a).await, "conflict");
        let (folder, base) = folder_of(&a);
        let p = plan_in(&a, &folder, base.as_deref()).await.unwrap();
        assert!(p.common);
        assert_eq!(p.plan.conflicts, []);
        let hashes = (p.local.as_str(), p.remote.as_str());
        merge_in(&a, &folder, base.as_deref(), Vec::new(), hashes)
            .await
            .unwrap();
        let guard = a.inner.lock().await;
        let tree = &guard.as_ref().unwrap().doc.tree;
        assert_eq!(tree.host(old).unwrap().name, "renamed-on-b");
        assert!(tree.host(gone).is_none(), "removed here, unchanged there");
    }

    /// The other computer goes on from its version before it sees what was chosen here.
    #[tokio::test]
    async fn a_choice_made_here_outlives_the_next_merge() {
        for merge in [false, true] {
            let (a, remote, _) = in_sync(&format!("choice-{merge}")).await;
            let kept = add_host(&a, "kept").await;
            let both = add_host(&a, "both").await;
            let removed_there = add_host(&a, "removed-there").await;
            let base = sync::file_hash(&sync::remote_path(&remote)).unwrap();
            upload(&a, &remote, base.as_deref()).await;
            let b = second_computer(&a, &remote).await;
            rename(&a, kept, "kept-by-a").await;
            rename(&a, both, "both-a").await;
            for id in [kept, removed_there] {
                b.mutate(|d| d.tree.remove_host(id).map(|_| ()).map_err(err))
                    .await
                    .unwrap();
            }
            rename(&b, both, "both-b").await;
            tool_keeps(&b, &a);
            assert_eq!(status(&a).await, "conflict");
            if merge {
                let (folder, base) = folder_of(&a);
                let p = plan_in(&a, &folder, base.as_deref()).await.unwrap();
                let ours = [kept, both].map(|id| Choice {
                    key: Key::Host { id },
                    pick: Pick::Local,
                });
                let hashes = (p.local.as_str(), p.remote.as_str());
                let hash = merge_in(&a, &folder, base.as_deref(), ours.into(), hashes)
                    .await
                    .unwrap();
                a.config.lock().unwrap().sync_base = Some(hash);
            } else {
                keep(&a, sync::Keep::Local).await;
            }
            let next = add_host(&b, "next").await;
            tool_keeps(&b, &a);
            assert_eq!(status(&a).await, "conflict");
            let (folder, base) = folder_of(&a);
            let p = plan_in(&a, &folder, base.as_deref()).await.unwrap();
            assert_eq!(p.plan.conflicts, [], "asks again, merge: {merge}");
            let hashes = (p.local.as_str(), p.remote.as_str());
            merge_in(&a, &folder, base.as_deref(), Vec::new(), hashes)
                .await
                .unwrap();
            let guard = a.inner.lock().await;
            let tree = &guard.as_ref().unwrap().doc.tree;
            assert_eq!(tree.host(both).unwrap().name, "both-a");
            assert_eq!(tree.host(kept).unwrap().name, "kept-by-a");
            assert!(tree.host(next).is_some());
            // The merge took the removal, and keeping the whole local version refused it.
            assert_eq!(tree.host(removed_there).is_none(), merge);
        }
    }

    /// The program closed and started again: the file and the configuration from the disk.
    async fn restarted(state: AppState) -> AppState {
        state.save_config().unwrap();
        let path = state.path.clone();
        drop(state);
        let (vault, doc) = Vault::open::<Document>(&path, &secret()).unwrap();
        let state = AppState::new(path);
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        state
    }

    /// What the owner does before the work: starts the program and downloads a newer version when
    /// the folder has one. Anything that would ask a question fails the test.
    async fn begin(state: AppState, newer: bool) -> AppState {
        let state = restarted(state).await;
        let seen = view(&state).await;
        assert_eq!(seen["review"], false);
        assert_eq!(seen["error"], serde_json::Value::Null);
        let expected = if newer { "remote_changes" } else { "in_sync" };
        assert_eq!(seen["status"], expected);
        if !newer {
            return state;
        }
        let (folder, base) = folder_of(&state);
        let run = crate::maintenance::sync_pull_locked(&state, &folder, base.as_deref(), None)
            .await
            .unwrap();
        assert!(state.inner.lock().await.is_none(), "downloaded");
        state.config.lock().unwrap().sync_base = run.new_base;
        let state = restarted(state).await;
        assert_eq!(status(&state).await, "in_sync");
        state
    }

    #[tokio::test]
    async fn a_week_of_work_on_two_computers_asks_nothing_and_loses_nothing() {
        let (work, remote, _) = in_sync("week").await;
        // An old file: its list of earlier versions is full.
        work.mutate(|d| {
            d.tree
                .add_host("first", "10.0.0.1", Protocol::Ssh, None)
                .map_err(err)
        })
        .await
        .unwrap();
        {
            let mut guard = work.inner.lock().await;
            let u = guard.as_mut().unwrap();
            for n in 0..600 {
                u.doc
                    .lineage
                    .push(&sync::hash_bytes(format!("{n}").as_bytes()));
            }
            work.extend_lineage(&mut u.doc);
            u.vault.save(&u.doc).unwrap();
        }
        std::fs::copy(&work.path, sync::remote_path(&remote)).unwrap();
        let mut home = second_computer(&work, &remote).await;
        let mut work = work;
        let mut expected = vec!["first".to_owned()];
        let mut home_changed = false;
        for day in 0..7 {
            work = begin(work, home_changed).await;
            for n in 0..[3, 1, 0, 14, 2, 0, 5][day] {
                let name = format!("work-{day}-{n}");
                add_host(&work, &name).await;
                expected.push(name);
                assert_eq!(status(&work).await, "in_sync");
                if n % 2 == 0 {
                    // The tool is slow and carries only some of the versions during the day.
                    tool_keeps(&work, &home);
                }
            }
            let work_changed = [true, true, false, true, true, false, true][day];
            if day == 1 {
                // An earlier version restored in the backups window goes on as the newest one.
                crate::maintenance::restore_in(&work, 1, secret().into())
                    .await
                    .unwrap();
                expected.pop();
            }
            if day == 4 {
                // The folder is away for one save; the next one takes both changes.
                let (folder, _) = folder_of(&work);
                let away = folder.with_extension("away");
                std::fs::rename(&folder, &away).unwrap();
                add_host(&work, "without-the-folder").await;
                std::fs::rename(&away, &folder).unwrap();
                assert_eq!(status(&work).await, "local_changes");
                add_host(&work, "with-the-folder").await;
                assert_eq!(status(&work).await, "in_sync");
                expected.extend(["without-the-folder", "with-the-folder"].map(String::from));
            }
            tool_keeps(&work, &home);

            home = begin(home, work_changed).await;
            home_changed = day % 2 == 0;
            for n in 0..if home_changed { 2 } else { 0 } {
                let name = format!("home-{day}-{n}");
                add_host(&home, &name).await;
                expected.push(name);
                assert_eq!(status(&home).await, "in_sync");
            }
            tool_keeps(&home, &work);
        }
        work = begin(work, home_changed).await;
        expected.sort_unstable();
        for state in [&work, &home] {
            let (_, doc) = Vault::open::<Document>(&state.path, &secret()).unwrap();
            let mut names: Vec<String> = doc.tree.hosts.iter().map(|h| h.name.clone()).collect();
            names.sort_unstable();
            assert_eq!(names, expected);
            assert_eq!(conflict_copies(state).len(), 0);
            for file in std::fs::read_dir(folder_of(state).0).unwrap() {
                assert_eq!(file.unwrap().file_name(), "hosts.mrm", "nothing else there");
            }
        }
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

    /// The hosts of a file: they are only ever added, so they tell which changes a version has.
    fn hosts_in(path: &std::path::Path) -> std::collections::BTreeSet<model::Id> {
        let (_, doc) = Vault::open::<Document>(path, &secret()).unwrap();
        doc.tree.hosts.iter().map(|h| h.id).collect()
    }

    /// The user synchronizes: takes what the state says without a question, merges a conflict.
    async fn settle(state: &AppState) {
        let (folder, base) = folder_of(state);
        let (ours, theirs) = (hosts_in(&state.path), hosts_in(&sync::remote_path(&folder)));
        let new_base = match status(state).await.as_str() {
            "in_sync" => {
                assert_eq!(ours, theirs, "in sync");
                return;
            }
            "conflict" => {
                let p = plan_in(state, &folder, base.as_deref()).await.unwrap();
                assert!(p.common && p.plan.conflicts.is_empty(), "only new hosts");
                let hashes = (p.local.as_str(), p.remote.as_str());
                merge_in(state, &folder, base.as_deref(), Vec::new(), hashes)
                    .await
                    .unwrap()
            }
            one_side => {
                match one_side {
                    "local_changes" => assert!(ours.is_superset(&theirs), "the upload loses hosts"),
                    "remote_changes" => assert!(theirs.is_superset(&ours), "the pull loses hosts"),
                    other => panic!("unexpected state {other}"),
                }
                upload(state, &folder, base.as_deref()).await
            }
        };
        state.config.lock().unwrap().sync_base = Some(new_base);
        let mut guard = state.inner.lock().await;
        if guard.is_none() {
            let (vault, doc) = Vault::open::<Document>(&state.path, &secret()).unwrap();
            *guard = Some(Unlocked { vault, doc });
        }
        drop(guard);
        let both: std::collections::BTreeSet<_> = ours.union(&theirs).copied().collect();
        assert_eq!(hosts_in(&state.path), both);
        assert_eq!(hosts_in(&sync::remote_path(&folder)), both);
    }

    /// Random order of changes on two computers, of the sync tool, which keeps the file of one of
    /// them, and of synchronizations: no change is lost and both end with the same file.
    #[tokio::test]
    async fn two_computers_never_lose_a_change_in_any_order() {
        for seed in 1..=12u64 {
            let (a, remote, _) = in_sync(&format!("order-{seed}")).await;
            let pcs = [second_computer(&a, &remote).await, a];
            let mut added = std::collections::BTreeSet::new();
            // xorshift, so that a failure repeats.
            let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            for step in 0..24 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let pc = (x >> 40) as usize % 2;
                let action = (x >> 20) % 7;
                // Shown only when the test fails.
                println!("seed {seed}, step {step}: computer {pc}, action {action}");
                match action {
                    0..3 => {
                        added.insert(add_host(&pcs[pc], &format!("host-{step}")).await);
                    }
                    3..5 => tool_keeps(&pcs[pc], &pcs[1 - pc]),
                    _ => settle(&pcs[pc]).await,
                }
            }
            println!("seed {seed}: the end");
            for from in [0, 1, 0] {
                settle(&pcs[from]).await;
                tool_keeps(&pcs[from], &pcs[1 - from]);
            }
            settle(&pcs[1]).await;
            assert_eq!(hosts_in(&pcs[0].path), added);
            assert_eq!(
                std::fs::read(&pcs[0].path).unwrap(),
                std::fs::read(&pcs[1].path).unwrap()
            );
        }
    }
}
