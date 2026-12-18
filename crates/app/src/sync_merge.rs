//! Merging the two versions after a sync conflict (`model::merge`), as an alternative to keeping one
//! whole version.
//!
//! The base is the copy of the version from the last synchronization (`sync::base_copy`), kept
//! next to the local file. All three versions are read with the key from memory, so a merge is
//! possible only when the file in the folder and the base copy have the same master password and
//! the same list of security keys as the unlocked file; otherwise the user keeps one whole version
//! as before. The plan shows the conflicts and the counts without field values; the merge checks
//! that neither file changed since the plan, saves the merged document locally (the replaced local
//! version also stays as a conflict copy, besides the `.bak` rotation) and uploads it to the folder
//! (the replaced file from the folder stays there as a conflict copy, as with keeping the local
//! version). The key does not change, so the file stays unlocked.

use std::collections::HashMap;

use model::Document;
use model::merge::{Key, Pick, Plan};
use serde::{Deserialize, Serialize};
use tauri::State;

use crate::maintenance::{SyncRun, keep_base, sync_view};
use crate::state::{AppState, FOLDER_TIMEOUT, Unlocked};

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

/// The plan for the interface, with the hashes of the two files it was made from; the merge is
/// done only when both are still the same.
#[derive(Serialize)]
pub struct MergePlan {
    plan: Plan,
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
    local: Document,
    remote: Document,
    local_hash: String,
    remote_hash: String,
}

fn other_key() -> String {
    lang::pick(
        "The file in the folder has a different master password or a different list of security keys, so it cannot be merged. Keep one whole version instead.",
        "Plik w folderze ma inne hasło główne albo inną listę kluczy sprzętowych, więc nie da się go scalić. Zachowaj zamiast tego jedną całą wersję.",
    )
    .into()
}

/// Whether every key of `raw` (the file as written) is in `known` (the same file read into
/// `Document` and written again), at every level. A key that the program does not know comes from
/// a newer version, and a merge would drop it without a word; a `null` counts as absent.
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

/// Whether the file has exactly the security keys of the unlocked vault. A merged document is
/// saved with the local vault, so a key added on another computer would silently disappear.
fn same_keys(u: &Unlocked, data: &[u8]) -> bool {
    let Ok(info) = vault::header_info(data) else {
        return false;
    };
    let mut ours: Vec<Vec<u8>> = u.vault.keys().into_iter().map(|k| k.credential).collect();
    let mut theirs = info.credentials;
    ours.sort();
    theirs.sort();
    info.key_salt == u.vault.key_salt() && ours == theirs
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
    let raw = match u.vault.read_bytes::<serde_json::Value>(data) {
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
    let doc: Document = serde_json::from_value(raw.clone()).map_err(|_| newer())?;
    let known = serde_json::to_value(&doc).map_err(err)?;
    if !covers(&known, &raw) {
        return Err(newer());
    }
    Ok(doc)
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
    if sync::classify(Some(&local_hash), Some(&remote_hash), base) != sync::Status::Conflict {
        return Err(lang::pick(
            "There is no conflict to merge now; check the sync state again.",
            "Nie ma teraz konfliktu do scalenia; sprawdź ponownie stan synchronizacji.",
        )
        .into());
    }
    let no_base = || -> String {
        lang::pick(
            "There is no copy of the version from the last sync, so the versions cannot be merged; keep one whole version. The copy is kept from the next sync on.",
            "Nie ma kopii wersji z ostatniej synchronizacji, więc wersji nie da się scalić; zachowaj jedną całą wersję. Kopia jest zapisywana od następnej synchronizacji.",
        )
        .into()
    };
    let base_bytes = match base {
        Some(b) => sync::read_base(&state.path, b).map_err(err)?,
        None => None,
    }
    .ok_or_else(no_base)?;
    // The base copy with another key (the password or the keys changed since the last sync) or
    // damaged: nothing to merge with.
    let base_doc = match u.vault.read_bytes::<Document>(&base_bytes) {
        Ok(Some(doc)) => doc,
        _ => return Err(no_base()),
    };
    let remote_doc = read_remote_doc(u, remote)?;
    Ok(Inputs {
        base: base_doc,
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
    let merged = model::merge::apply(&i.base, &i.local, &i.remote, &picks).map_err(err)?;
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

    /// An unlocked file in sync with the folder (base copy kept) and the base hash. The vault
    /// password is made at run time, it protects only a test file.
    async fn in_sync(name: &str) -> (AppState, std::path::PathBuf, String) {
        let (path, remote) = dirs(name);
        let doc = Document::default();
        let secret = format!("merge-{}", std::process::id());
        let vault = Vault::create(&path, &secret, KdfParams::FAST_FOR_TESTS, &doc).unwrap();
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

    async fn remove_host(state: &AppState, id: model::Id) {
        state
            .mutate(|d| d.tree.remove_host(id).map(|_| ()).map_err(err))
            .await
            .unwrap();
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

    /// Makes the file in the folder the current local version (as if another computer saved it),
    /// so that the next local changes give a conflict.
    fn publish_local(state: &AppState, remote: &std::path::Path) {
        std::fs::copy(&state.path, sync::remote_path(remote)).unwrap();
    }

    #[tokio::test]
    async fn changes_on_both_sides_merge_and_upload() {
        let (state, remote, base) = in_sync("both").await;
        // "The other computer" adds a host; this one adds another.
        let theirs = add_host(&state, "theirs").await;
        publish_local(&state, &remote);
        remove_host(&state, theirs).await;
        let ours = add_host(&state, "ours").await;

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
        assert!(sync::read_base(&state.path, &new_base).unwrap().is_some());
        let from_file: Document = u.vault.read_bytes(&local).unwrap().unwrap();
        assert_eq!(from_file, u.doc);
    }

    #[tokio::test]
    async fn a_conflict_needs_a_choice_and_the_plan_must_be_current() {
        let (state, remote, base) = in_sync("choice").await;
        let id = add_host(&state, "db").await;
        let base = upload(&state, &remote, Some(&base)).await;
        rename(&state, id, "db-there").await;
        publish_local(&state, &remote);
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
    async fn without_a_base_copy_or_with_another_key_there_is_no_merge() {
        let (state, remote, base) = in_sync("nobase").await;
        add_host(&state, "a").await;
        publish_local(&state, &remote);
        add_host(&state, "b").await;
        sync::forget_base(&state.path).unwrap();
        let e = plan_in(&state, &remote, Some(&base)).await.err().unwrap();
        assert!(
            e.contains("no copy of the version from the last sync"),
            "{e}"
        );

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
