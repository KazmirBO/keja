//! Sync, backups, the diagnostic log, local configuration and links.

use std::path::PathBuf;

use model::lineage::{Lineage, Relation, relation};
use model::link::{Link, parse_link};
use model::{Document, Id, Secret};
use serde::Serialize;
use tauri::State;

use crate::config::MAX_BACKUPS;
use crate::state::{AppState, FOLDER_TIMEOUT, Unlocked, folder_not_responding};

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

// ---------- sync ----------

#[derive(Serialize)]
pub struct SyncView {
    folder: Option<String>,
    /// "no_file", "in_sync", "local_changes", "remote_changes" or "conflict".
    status: Option<&'static str>,
    /// In a conflict: whether the two versions can be merged (otherwise only keeping one whole
    /// version remains, `merge_refused` says why).
    mergeable: bool,
    merge_refused: Option<String>,
    /// What keeping one whole version, to be chosen now, does to the keys and to the recovery code
    /// that open the file (`key_notes`).
    keep_notes: KeepNotes,
    /// With "remote_changes": the program cannot tell that the version in the folder was made from
    /// the local one, so a download may undo local changes and needs an explicit choice.
    review: bool,
    error: Option<String>,
}

impl SyncView {
    fn empty(folder: Option<String>, error: Option<String>) -> Self {
        Self {
            folder,
            status: None,
            mergeable: false,
            merge_refused: None,
            keep_notes: KeepNotes::default(),
            review: false,
            error,
        }
    }
}

/// Warnings next to the choice of one whole version; `None` when nothing stops opening the file.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
struct KeepNotes {
    local: Option<String>,
    remote: Option<String>,
}

#[derive(Serialize)]
pub struct SyncRun {
    pub(crate) view: SyncView,
    /// After the remote version is downloaded the file is locked (the master password may have
    /// changed).
    pub(crate) locked: bool,
}

fn status_name(s: sync::Status) -> &'static str {
    match s {
        sync::Status::RemoteMissing => "no_file",
        sync::Status::InSync => "in_sync",
        sync::Status::LocalChanged => "local_changes",
        sync::Status::RemoteChanged => "remote_changes",
        sync::Status::Conflict => "conflict",
    }
}

/// The version from the folder against the local one: the hashes, and the lists of earlier files
/// when both documents can be read.
pub(crate) struct Compared {
    pub(crate) status: sync::Status,
    /// See `SyncView::review`.
    review: bool,
}

impl Compared {
    /// Whether the user has to choose the version. The version that loses then always stays as a
    /// conflict copy, also when it was synchronized before: with Syncthing it usually was.
    fn needs_choice(&self) -> bool {
        self.status == sync::Status::Conflict || self.review
    }
}

/// Of the remote document only the list of earlier files is needed for its order.
#[derive(serde::Deserialize)]
struct LineageOnly {
    #[serde(default)]
    lineage: Lineage,
}

/// State of the two files. The hashes alone take any new file in the folder for a newer version,
/// while with Syncthing or Nextcloud it may be a version made next to ours, without our last
/// changes, or an old one put back from the history; `Lineage` tells these apart. The local file may
/// be the old one too: a backup that took its place on the unlock screen, with the newest version in
/// the folder.
///
/// A newer version made from ours that lacks a security key or the recovery code of ours is a
/// conflict: a program from before `Vault::save_adopting` kept its own version that way, and a merge
/// joins the keys of both. With two different codes only the user can choose one.
pub(crate) fn compare(
    unlocked: Option<&Unlocked>,
    local: Option<&[u8]>,
    remote: Option<&[u8]>,
    base: Option<&str>,
) -> Compared {
    use sync::Status;
    let local_hash = local.map(sync::hash_bytes);
    let remote_hash = remote.map(sync::hash_bytes);
    let by_hash = sync::classify(local_hash.as_deref(), remote_hash.as_deref(), base);
    let plain = |status| Compared {
        status,
        review: false,
    };
    let (Some(lh), Some(rh), Some(data)) = (&local_hash, &remote_hash, remote) else {
        return plain(by_hash);
    };
    if by_hash == Status::InSync {
        return plain(by_hash);
    }
    let theirs = unlocked.and_then(|u| {
        let remote = u.vault.read_bytes::<LineageOnly>(data).ok().flatten()?;
        Some((&u.doc.lineage, remote.lineage))
    });
    // The hash alone tells one of our earlier files, also one that the key from memory no longer
    // opens (from before the password, the keys or the recovery code changed).
    let ours_earlier = unlocked.is_some_and(|u| u.doc.lineage.contains(rh));
    let order = match &theirs {
        Some((ours, theirs)) => relation(ours, lh, theirs, rh),
        None if ours_earlier => Relation::RemoteOlder,
        None => Relation::Unknown,
    };
    let keys = unlocked
        .and_then(|u| u.vault.compare_keys(data))
        .unwrap_or_default();
    // The last synchronized version is not among our earlier files, and it cannot be read, or it has
    // no list (an older program saved it) while our file has one.
    let replaced_ours = || {
        unlocked.is_some_and(|u| match &theirs {
            None => true,
            Some((_, list)) => list.is_empty() && !u.doc.lineage.is_empty(),
        })
    };
    let (status, review) = match (by_hash, order) {
        (_, Relation::RemoteNewer) if keys.missing_there => (Status::Conflict, false),
        (_, Relation::RemoteNewer) => (Status::RemoteChanged, keys.other_code),
        (_, Relation::RemoteOlder) => (Status::LocalChanged, false),
        (Status::RemoteChanged | Status::LocalChanged, Relation::Diverged) => {
            (Status::Conflict, false)
        }
        (Status::LocalChanged, Relation::Unknown) if replaced_ours() => (Status::Conflict, false),
        (Status::RemoteChanged, Relation::Unknown) => (Status::RemoteChanged, true),
        (other, _) => (other, false),
    };
    Compared { status, review }
}

/// What a choice of one whole version does to the ways of opening the file: a recovery code written
/// down or a key in a drawer that silently stopped working would be found out only when needed. The
/// header of a version that the key from memory does not open is not authenticated, so it only makes
/// a warning.
fn key_notes(u: &Unlocked, local: &[u8], remote: &[u8]) -> KeepNotes {
    let (Ok(ours), Ok(theirs)) = (vault::header_info(local), vault::header_info(remote)) else {
        return KeepNotes::default();
    };
    // A version without keys is not downloaded in place of one with them (`removed_factor`), and
    // the local one keeps its own.
    if !theirs.hardware_key {
        return KeepNotes::default();
    }
    let mut keep_remote = Vec::new();
    let lost: Vec<String> = u
        .vault
        .keys()
        .into_iter()
        .filter(|k| !theirs.credentials.contains(&k.credential))
        .map(|k| k.name)
        .collect();
    if !lost.is_empty() {
        let names = lost.join(", ");
        keep_remote.push(lang::tr!(
            "If you keep the version from the folder, these security keys will no longer open the file: {names}.",
            "Jeśli zachowasz wersję z folderu, te klucze sprzętowe przestaną otwierać plik: {names}."
        ));
    }
    if ours.recovery.is_some() && ours.recovery != theirs.recovery {
        keep_remote.push(
            lang::pick(
                "If you keep the version from the folder, the recovery code of the local file will stop working. Create a new one afterwards and destroy the old note.",
                "Jeśli zachowasz wersję z folderu, kod odzyskiwania lokalnego pliku przestanie działać. Utwórz potem nowy i zniszcz starą kartkę.",
            )
            .to_owned(),
        );
    }
    let mut keep_local = Vec::new();
    match u.vault.compare_keys(remote) {
        Some(d) => {
            if d.too_many {
                keep_local.push(lang::tr!(
                    "The two versions have more than {} security keys together. If you keep the local version, the keys added on the other computer will not open the file.",
                    "Obie wersje mają razem więcej niż {} klucze sprzętowe. Jeśli zachowasz wersję lokalną, klucze dodane na drugim komputerze nie otworzą pliku.",
                    vault::MAX_KEYS
                ));
            }
            if d.other_code {
                keep_local.push(
                    lang::pick(
                        "Each version has its own recovery code. If you merge them or keep the local version, only the code created on this computer will work.",
                        "Każda wersja ma własny kod odzyskiwania. Jeśli je scalisz albo zachowasz wersję lokalną, zadziała tylko kod utworzony na tym komputerze.",
                    )
                    .to_owned(),
                );
            }
        }
        None => {
            if theirs.key_salt != ours.key_salt || theirs.credentials != ours.credentials {
                keep_local.push(
                    lang::pick(
                        "The security keys were changed on the other computer. If you keep the local version, that change is undone: a key or a recovery code removed there opens the file again, and one added there does not.",
                        "Na drugim komputerze zmieniono klucze sprzętowe. Jeśli zachowasz wersję lokalną, ta zmiana przepadnie: klucz albo kod odzyskiwania usunięty tam znów otworzy plik, a dodany tam go nie otworzy.",
                    )
                    .to_owned(),
                );
            } else if theirs.recovery.is_some() && theirs.recovery != ours.recovery {
                keep_local.push(
                    lang::pick(
                        "If you keep the local version, the recovery code created on the other computer will not open the file.",
                        "Jeśli zachowasz wersję lokalną, kod odzyskiwania utworzony na drugim komputerze nie otworzy pliku.",
                    )
                    .to_owned(),
                );
            }
        }
    }
    let text = |notes: Vec<String>| (!notes.is_empty()).then(|| notes.join(" "));
    KeepNotes {
        local: text(keep_local),
        remote: text(keep_remote),
    }
}

/// Reads the file from the sync folder for `sync_view`, with the folder and the base it belongs to
/// (`None` when sync is off). One check at a time: the next one waits for it as long as for the
/// folder itself, because the previous one may just be waiting for an upload to end.
async fn read_for_check(
    state: &AppState,
) -> Option<(PathBuf, Option<String>, Result<Option<Vec<u8>>, String>)> {
    loop {
        let folder = state.config.lock().expect("config").sync_folder.clone()?;
        let io = state.folder_now();
        let Ok(turn) = tokio::time::timeout(FOLDER_TIMEOUT, io.checking.clone().lock_owned()).await
        else {
            return Some((folder, None, Err(folder_not_responding())));
        };
        if !std::sync::Arc::ptr_eq(&io, &state.folder_now()) {
            // Another folder was set meanwhile.
            continue;
        }
        let (folder, base) = {
            let c = state.config.lock().expect("config");
            (c.sync_folder.clone()?, c.sync_base.clone())
        };
        let dir = folder.clone();
        let read = io
            .run(FOLDER_TIMEOUT, move || {
                // Released when the folder answers, also after the time limit.
                let _turn = turn;
                sync::read_remote(&dir)
            })
            .await
            .and_then(|r| r.map_err(err));
        return Some((folder, base, read));
    }
}

/// Sync state to show. The folder read runs outside the async runtime and with a time limit
/// (`AppState::folder_io`). A change that its save did not upload is sent again on this occasion
/// (`AppState::resend_upload`).
pub(crate) async fn sync_view(state: &AppState) -> SyncView {
    let Some((folder, base, res)) = read_for_check(state).await else {
        return SyncView::empty(None, None);
    };
    let compared = match res {
        Ok(remote) => {
            // The document lock, so that the local file and the document in memory are the same
            // version.
            let guard = state.inner.lock().await;
            sync::read_capped(&state.path).map_err(err).map(|local| {
                let out = compare(
                    guard.as_ref(),
                    local.as_deref(),
                    remote.as_deref(),
                    base.as_deref(),
                );
                let mut view = SyncView {
                    status: Some(status_name(out.status)),
                    review: out.review,
                    ..SyncView::empty(None, None)
                };
                match (out.status, guard.as_ref(), &local, &remote) {
                    (sync::Status::InSync, _, Some(data), _) => {
                        note_in_sync(state, &folder, base.as_deref(), data);
                    }
                    (sync::Status::LocalChanged, Some(u), _, Some(theirs)) => {
                        let hash = sync::hash_bytes(theirs);
                        // As in `sync_pre`.
                        if base.as_ref() == Some(&hash) && u.doc.lineage.contains(&hash) {
                            state.resend_upload(&folder, hash);
                        }
                    }
                    (_, Some(u), Some(ours), Some(theirs)) if out.needs_choice() => {
                        view.keep_notes = key_notes(u, ours, theirs);
                        if out.status == sync::Status::Conflict {
                            view.merge_refused = crate::sync_merge::refusal(u, theirs);
                            view.mergeable = view.merge_refused.is_none();
                        }
                    }
                    _ => {}
                }
                view
            })
        }
        Err(e) => Err(e),
    };
    let folder = Some(folder.display().to_string());
    match compared {
        Ok(view) => SyncView { folder, ..view },
        Err(e) => SyncView::empty(folder, Some(e)),
    }
}

/// Both sides have the same file, but the configuration remembers another base (or none): the
/// folder was just set and already had this file, or the other computer uploaded the same version.
/// Without this the next change on either side would look like a conflict. Nothing is written when
/// the folder or the base changed since the check began.
fn note_in_sync(state: &AppState, folder: &std::path::Path, seen_base: Option<&str>, data: &[u8]) {
    let hash = sync::hash_bytes(data);
    if seen_base == Some(hash.as_str()) {
        return;
    }
    {
        let mut c = state.config.lock().expect("config");
        if c.sync_folder.as_deref() != Some(folder) || c.sync_base.as_deref() != seen_base {
            return;
        }
        c.sync_base = Some(hash);
    }
    keep_base(state, data);
    // The save error is already in the log; a lost base gives a cautious conflict at most.
    let _ = state.save_config();
}

#[tauri::command]
pub async fn sync_status(state: State<'_, AppState>) -> Result<SyncView, String> {
    Ok(sync_view(&state).await)
}

#[tauri::command]
pub async fn sync_set_folder(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    folder: Option<String>,
) -> Result<SyncView, String> {
    let folder = folder
        .map(|f| f.trim().to_owned())
        .filter(|f| !f.is_empty())
        .map(PathBuf::from);
    if let Some(f) = &folder {
        // A relative path would depend on the directory the program was started from.
        if !f.is_absolute() {
            return Err(lang::pick(
                "The folder path must be absolute.",
                "Ścieżka folderu musi być bezwzględna.",
            )
            .into());
        }
        if f.as_os_str().len() > 4096 || f.to_string_lossy().chars().any(char::is_control) {
            return Err(lang::pick(
                "The folder path contains characters that are not allowed.",
                "Ścieżka folderu zawiera niedozwolone znaki.",
            )
            .into());
        }
        // The folder already in use needs no question; any other one is confirmed before it is
        // touched (the files go there on every save).
        let current = state.config.lock().expect("config").sync_folder.clone();
        crate::picker::confirm_folder(&window, &state, f, current.as_slice()).await?;
    }
    set_folder_in(&state, folder).await?;
    Ok(sync_view(&state).await)
}

/// Sets the checked sync folder (`None` turns the sync off). The folder already in use changes
/// nothing: the base copies are needed for a merge. An error leaves the previous folder.
async fn set_folder_in(state: &AppState, folder: Option<PathBuf>) -> Result<(), String> {
    if state.config.lock().expect("config").sync_folder == folder {
        return Ok(());
    }
    // An access of its own: the previous folder may hang.
    let io = std::sync::Arc::new(crate::state::FolderIo::default());
    if let Some(f) = &folder {
        let dir = f.clone();
        if !io.clone().run(FOLDER_TIMEOUT, move || dir.is_dir()).await? {
            return Err(lang::tr!(
                "The folder does not exist: {}",
                "Folder nie istnieje: {}",
                f.display()
            ));
        }
    }
    let previous = {
        let mut c = state.config.lock().expect("config");
        let previous = (c.sync_folder.clone(), c.sync_base.take());
        c.sync_folder = folder;
        previous
    };
    if let Err(e) = state.save_config() {
        let mut c = state.config.lock().expect("config");
        (c.sync_folder, c.sync_base) = previous;
        return Err(e);
    }
    state.use_folder(io);
    // The base copy belongs to the previous folder; `read_base` would not take it anyway (no base
    // hash), so a failed removal only leaves a stale file.
    if let Err(e) = sync::forget_base(&state.path) {
        state.log(format!("sync: the base copy was not removed: {e}"));
    }
    state.log("sync: folder changed");
    Ok(())
}

/// Keeps `data` as the base copy for a later three-way merge: the version both sides have after a
/// synchronization, or the one from the folder replaced by `keep_local` or a merge. A failure only
/// goes to the log: without the copy a conflict offers the choice of a whole version, as before.
pub(crate) fn keep_base(state: &AppState, data: &[u8]) {
    if let Err(e) = sync::save_base(&state.path, data) {
        state.log(format!("sync: the base copy was not saved: {e}"));
    }
}

/// After the password changed, the first security key was added, or a key or the recovery code was
/// removed: the older base copies open with what protected the file before, so they are removed.
pub(crate) fn drop_old_bases(state: &AppState) {
    if let Err(e) = sync::forget_base(&state.path) {
        state.log(format!("sync: the old base copies were not removed: {e}"));
    }
}

/// Result of `sync_pull_locked`.
pub(crate) struct SyncOutcome {
    status: sync::Status,
    pub(crate) new_base: Option<String>,
    pulled: bool,
}

/// Whether the given state and decision end with downloading the remote version.
fn pulls(st: &Compared, keep: Option<sync::Keep>) -> bool {
    match st.status {
        sync::Status::RemoteChanged if !st.review => keep != Some(sync::Keep::Local),
        sync::Status::RemoteChanged => keep == Some(sync::Keep::Remote),
        sync::Status::Conflict => keep == Some(sync::Keep::Remote),
        _ => false,
    }
}

/// The choice made for a state that has changed since: carrying it out would do the opposite of it
/// (the other computer settled the conflict meanwhile, so the state now asks for a download).
fn choice_outdated(st: &Compared, keep: Option<sync::Keep>) -> bool {
    use sync::Status;
    match (keep, st.status) {
        (Some(sync::Keep::Local), Status::RemoteChanged) => !st.review,
        (Some(sync::Keep::Remote), Status::LocalChanged | Status::RemoteMissing) => true,
        _ => false,
    }
}

/// Saves a document that takes the place of the version `other` as well, together with the security
/// keys and the recovery code added to that version (`Vault::save_adopting`).
pub(crate) fn save_adopting(
    state: &AppState,
    vault: &mut vault::Vault,
    doc: &Document,
    other: &[u8],
) -> vault::Result<()> {
    if vault.save_adopting(doc, other)? {
        // As after adding a key or the code: a removal started before does not count them.
        *state.key_removal.lock().expect("key_removal") = None;
        state.log(
            "sync: took over the security keys or the recovery code added in the other version",
        );
    }
    Ok(())
}

/// Before the local version is uploaded over a remote one with other changes, by the user's choice:
/// saves the document with the remote version among its earlier ones, so that the other computer
/// sees an ordinary newer version and does not ask about the same choice again. A key or a recovery
/// code added there stays (`save_adopting`): the choice is about the content, and nothing would say
/// that the code written down for that version opens no file. Returns the bytes of the saved file. A
/// remote file that cannot be read has only its hash recorded.
fn keep_local(
    state: &AppState,
    u: &mut Unlocked,
    remote: &[u8],
) -> Result<Option<Vec<u8>>, String> {
    let theirs = u
        .vault
        .read_bytes::<LineageOnly>(remote)
        .ok()
        .flatten()
        .map(|r| r.lineage)
        .unwrap_or_default();
    let mut next = u.doc.clone();
    next.lineage.absorb(&theirs, &sync::hash_bytes(remote));
    state.extend_lineage(&mut next);
    save_adopting(state, &mut u.vault, &next, remote).map_err(err)?;
    u.doc = next;
    // The other computer may go on from its version before it sees this choice, and that version is
    // then the base of the next merge. Against an older one, what was rejected here would look like a
    // new change of the other side and what was kept here like an untouched item.
    if u.vault.compare_keys(remote).is_some() {
        keep_base(state, remote);
    }
    sync::read_capped(&state.path).map_err(err)
}

/// Of the remote file's content only the additional factor is needed for the check; the other
/// fields (also unknown ones from a newer version of the program) are skipped.
#[derive(serde::Deserialize)]
struct MfaOnly {
    #[serde(default)]
    mfa: model::mfa::Mfa,
}

/// Whether the remote version removes an opening factor that protects the file on this computer: a
/// hardware key or one-time codes. Returns the refusal message. An older version of one's own file
/// (from before the key was added or the codes were enabled) passes the authentication check, so
/// without this someone with write access to the folder who knows the password could silently
/// remove the second factor. Removing a factor on purpose on another computer therefore requires
/// removing it here too before the download. The local factors come from the unlocked file, and
/// when the file is locked, from the header.
fn removed_factor(
    local: Option<&[u8]>,
    remote: &[u8],
    unlocked: Option<&Unlocked>,
) -> Option<String> {
    let Ok(theirs) = vault::header_info(remote) else {
        // `validate_bytes` guards the file structure before this check.
        return None;
    };
    let ours = local.and_then(|d| vault::header_info(d).ok());
    let local_key = unlocked.is_some_and(|u| !u.vault.keys().is_empty())
        || ours.as_ref().is_some_and(|i| i.hardware_key);
    // Version 2 without a key list is written only for a file with an additional factor in the
    // document.
    let local_codes = unlocked.is_some_and(|u| u.doc.mfa.totp.is_some())
        || ours
            .as_ref()
            .is_some_and(|i| i.protected && !i.hardware_key);
    if local_key && !theirs.hardware_key {
        return Some(
            lang::pick("The remote file does not require the security key that protects the file on this computer, so it was not downloaded (it could be a planted older version). If the key was removed on purpose on another computer, remove it here too (Settings) and sync again.", "Zdalny plik nie wymaga klucza sprzętowego, którym jest chroniony plik na tym komputerze, \
             więc go nie pobrano (mogłaby to być podrzucona starsza wersja). Jeśli klucz usunięto \
             celowo na innym komputerze, usuń go także tutaj (Ustawienia) i zsynchronizuj ponownie.")
                .into(),
        );
    }
    if local_key && theirs.hardware_key && foreign_key(&theirs, ours.as_ref(), unlocked) {
        return Some(
            lang::pick("The remote file requires a security key that is not registered on this computer, with a different key list, so it was not downloaded (it could be a planted file). If the keys were replaced on purpose on another computer, remove the keys here first (Settings; lost keys are removed with the recovery code) and sync again.", "Zdalny plik wymaga klucza sprzętowego, którego nie zarejestrowano na tym komputerze, z inną listą kluczy, więc go nie pobrano (mógłby to być podrzucony plik). Jeśli klucze wymieniono celowo na innym komputerze, najpierw usuń klucze tutaj (Ustawienia; zgubione klucze usuniesz kodem odzyskiwania) i zsynchronizuj ponownie.")
                .into(),
        );
    }
    if !local_codes {
        return None;
    }
    let codes_gone = if !theirs.protected {
        // Version 1 of the format carries no additional factor.
        true
    } else {
        // The same content key: we check the document. A different key (another password or key
        // list): there is nothing to check with, and a version 2 header does not contradict the
        // protection.
        match unlocked.map(|u| u.vault.read_bytes::<MfaOnly>(remote)) {
            Some(Ok(Some(doc))) => doc.mfa.totp.is_none(),
            Some(Ok(None)) | None => false,
            Some(Err(_)) => true,
        }
    };
    codes_gone.then(|| {
        lang::pick("The remote file does not require the one-time codes that protect the file on this computer, so it was not downloaded (it could be a planted older version). If the codes were turned off on purpose on another computer, turn them off here too (Settings) and sync again.", "Zdalny plik nie wymaga kodów jednorazowych, które chronią plik na tym komputerze, więc go \
         nie pobrano (mogłaby to być podrzucona starsza wersja). Jeśli kody wyłączono celowo \
         na innym komputerze, wyłącz je także tutaj (Ustawienia) i zsynchronizuj ponownie.")
            .into()
    })
}

/// Whether the remote file has a new key list (another challenge salt) with a credential that the
/// local file does not know. Adding a key on another computer keeps the salt, and removing one
/// gives a new salt with only known credentials; a new salt with an unknown credential means a list
/// built from scratch, e.g. by someone who knows the password and wants the file to depend on their
/// own key.
fn foreign_key(
    theirs: &vault::HeaderInfo,
    ours: Option<&vault::HeaderInfo>,
    unlocked: Option<&Unlocked>,
) -> bool {
    let local_salt = unlocked
        .and_then(|u| u.vault.key_salt())
        .or_else(|| ours.and_then(|i| i.key_salt));
    if theirs.key_salt == local_salt {
        return false;
    }
    let mut known: Vec<Vec<u8>> = unlocked
        .map(|u| u.vault.keys().into_iter().map(|k| k.credential).collect())
        .unwrap_or_default();
    if let Some(i) = ours {
        known.extend(i.credentials.iter().cloned());
    }
    theirs.credentials.iter().any(|c| !known.contains(c))
}

/// Refuses to download a remote file that is damaged or removes a factor protecting the local one.
/// A structural check, and when the file has the same key as the unlocked vault (the same salt and
/// KDF parameters), also full authentication: a file truncated in the ciphertext is rejected.
fn check_remote(
    state: &AppState,
    local: Option<&[u8]>,
    remote: &[u8],
    unlocked: Option<&Unlocked>,
) -> Result<(), String> {
    let checked = vault::validate_bytes(remote).and_then(|()| match unlocked {
        Some(u) => u.vault.verify_bytes(remote).map(|_| ()),
        None => Ok(()),
    });
    if let Err(e) = checked {
        state.log(format!("sync: download refused, remote file: {e}"));
        return Err(lang::tr!(
            "The remote file does not look like a valid hosts file ({e}). It was not downloaded, the local file stays unchanged.",
            "Zdalny plik nie wygląda na poprawny plik z hostami ({e}). Nie pobrano go, lokalny plik zostaje bez zmian."
        ));
    }
    if let Some(msg) = removed_factor(local, remote, unlocked) {
        state.log("sync: download refused, the remote file removes an opening factor");
        return Err(msg);
    }
    Ok(())
}

/// The actual sync on `AppState`, without `AppHandle` (which makes it testable). The remote file is
/// read once, outside the document lock and with a time limit, and the state, the check and the
/// download use the same bytes (a file changed in the meantime will not replace the checked
/// version). A remote file that is not a valid MRMV file is not downloaded (an error, the local
/// file and the configuration unchanged); a valid file with a different password is legitimate. A
/// file that removes a hardware key or one-time codes protecting the local file is not downloaded
/// either (`removed_factor`). After the download the key disappears from memory under the same
/// document lock as the file write (a concurrent `mutate` will not overwrite the downloaded file
/// with the old document), then the trust questions are cancelled. The upload to the folder already
/// runs without the document lock. Closing the sessions and the `vault-locked` event are done by
/// the caller through `lock_all`.
pub(crate) async fn sync_pull_locked(
    state: &AppState,
    folder: &std::path::Path,
    base: Option<&str>,
    keep: Option<sync::Keep>,
) -> Result<SyncOutcome, String> {
    let dir = folder.to_owned();
    let remote = state
        .folder_io(FOLDER_TIMEOUT, move || sync::read_remote(&dir))
        .await?
        .map_err(err)?;
    let remote_hash = remote.as_deref().map(sync::hash_bytes);
    // The document lock for the time of reading and replacing the local file, so that a save from
    // the interface does not cut in. The local file lives in the data directory, not in the sync
    // folder.
    let mut guard = state.inner.lock().await;
    let mut local = sync::read_capped(&state.path).map_err(err)?;
    let compared = compare(guard.as_ref(), local.as_deref(), remote.as_deref(), base);
    let status = compared.status;
    if choice_outdated(&compared, keep) {
        return Err(lang::pick(
            "The state has changed since you chose; nothing was done. Look at the sync state again.",
            "Stan zmienił się od Twojego wyboru; niczego nie zrobiono. Sprawdź ponownie stan synchronizacji.",
        )
        .to_string());
    }
    let copy_base = if compared.needs_choice() { None } else { base };
    let (new_base, pulled) = match (status, keep) {
        (sync::Status::InSync, _) => {
            if let Some(data) = &local {
                keep_base(state, data);
            }
            (remote_hash, false)
        }
        // The checks of the file come first: a damaged file is not something to choose.
        (sync::Status::RemoteChanged, None) if compared.review => {
            if let Some(data) = remote.as_deref() {
                check_remote(state, local.as_deref(), data, guard.as_ref())?;
            }
            return Err(lang::pick(
                "The version in the folder may not contain your last changes. Look at the differences and choose which version to keep.",
                "Wersja w folderze może nie zawierać Twoich ostatnich zmian. Zobacz różnice i wybierz, którą wersję zachować.",
            )
            .to_string());
        }
        (sync::Status::Conflict, None) => {
            return Err(lang::pick(
                "Conflict: choose which version to keep.",
                "Konflikt: wybierz, którą wersję zachować.",
            )
            .to_string());
        }
        (_, k) if pulls(&compared, k) => {
            let data = remote
                .as_deref()
                .ok_or_else(|| sync::Error::RemoteMissing.to_string())?;
            check_remote(state, local.as_deref(), data, guard.as_ref())?;
            // A download does not go through `Vault::save`, which keeps the daily copy.
            if let Err(e) = vault::keep_day(&state.path) {
                state.log(format!("sync: the daily copy was not saved: {e}"));
            }
            let hash =
                sync::pull_bytes(&state.path, local.as_deref(), data, copy_base).map_err(err)?;
            keep_base(state, data);
            // As in `lock_document`: the lock counter changes under the document lock, so an
            // unlock in progress drops its result instead of opening the file from before the pull.
            state
                .locks
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            *guard = None;
            (Some(hash), true)
        }
        _ => {
            if matches!(status, sync::Status::Conflict | sync::Status::RemoteChanged)
                && let (Some(u), Some(data)) = (guard.as_mut(), remote.as_deref())
            {
                local = keep_local(state, u, data)?;
            }
            let data = local.ok_or_else(|| sync::Error::LocalMissing.to_string())?;
            drop(guard);
            let dir = folder.to_owned();
            let base = copy_base.map(str::to_owned);
            let sent = data.clone();
            let hash = state
                .folder_io(FOLDER_TIMEOUT, move || {
                    sync::push_bytes(&data, &dir, base.as_deref(), remote_hash.as_deref())
                })
                .await?
                .map_err(err)?;
            keep_base(state, &sent);
            (Some(hash), false)
        }
    };
    if pulled {
        state.cancel_trust();
        state.log("sync: the previous local version was kept in a file ending with .before-pull");
    }
    Ok(SyncOutcome {
        status,
        new_base,
        pulled,
    })
}

/// Synchronizes according to the state. In a conflict, and when the version in the folder may lack
/// local changes (`SyncView::review`), it requires `keep` ("local" or "remote").
#[tauri::command]
pub async fn sync_run(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    keep: Option<String>,
) -> Result<SyncRun, String> {
    let keep = match keep.as_deref() {
        None => None,
        Some("local") => Some(sync::Keep::Local),
        Some("remote") => Some(sync::Keep::Remote),
        Some(_) => {
            return Err(lang::pick(
                "Unknown resolution choice.",
                "Nieznany wybór rozstrzygnięcia.",
            )
            .into());
        }
    };
    let (folder, base) = {
        let c = state.config.lock().expect("config");
        (
            c.sync_folder.clone().ok_or(lang::pick(
                "Sync is not configured.",
                "Synchronizacja nie jest skonfigurowana.",
            ))?,
            c.sync_base.clone(),
        )
    };
    let out = sync_pull_locked(&state, &folder, base.as_deref(), keep).await?;
    if out.pulled {
        // The key has already disappeared under the lock; `lock_all` finishes the rest (trust,
        // sessions, event).
        crate::commands::lock_all(&app, &state, "sync: file locked after the download").await;
    }
    let same_folder = {
        let mut c = state.config.lock().expect("config");
        let same = c.sync_folder.as_deref() == Some(folder.as_path());
        if same {
            c.sync_base = out.new_base;
        }
        same
    };
    if same_folder {
        // The save error is already in the log; a lost base gives a cautious conflict at most.
        let _ = state.save_config();
    } else {
        state.log("sync: the folder was changed meanwhile, the base was not saved");
    }
    state.log(format!(
        "sync: {}{}",
        status_name(out.status),
        if out.pulled {
            ", remote version downloaded"
        } else {
            ""
        }
    ));
    Ok(SyncRun {
        view: sync_view(&state).await,
        locked: out.pulled,
    })
}

/// Differences between the local version and the file from the sync folder.
#[derive(Serialize)]
pub struct SyncDiff {
    /// `false`: the file from the folder has a different master password, so it cannot be read with
    /// the key from memory.
    readable: bool,
    diff: Option<model::diff::DocDiff>,
}

/// Compares the document from memory with the file from the folder. The file is only read: it goes
/// through the same structure check as before a download, and the key from memory decrypts it
/// (without asking for the password). The result names the differences without field values, so
/// passwords and keys do not reach the interface; error messages do not quote the file's content.
async fn sync_diff_for(state: &AppState, folder: &std::path::Path) -> Result<SyncDiff, String> {
    if state.inner.lock().await.is_none() {
        return Err(lang::pick(
            "The hosts file is locked",
            "Plik z hostami jest zablokowany",
        )
        .into());
    }
    // The folder read outside the document lock and with a time limit.
    let dir = folder.to_owned();
    let remote = state
        .folder_io(FOLDER_TIMEOUT, move || sync::read_remote(&dir))
        .await?
        .map_err(err)?
        .ok_or(lang::pick(
            "There is no hosts file in the sync folder yet.",
            "W folderze synchronizacji nie ma jeszcze pliku z hostami.",
        ))?;
    // The document lock for the time of the comparison, to compare a consistent local version.
    let guard = state.inner.lock().await;
    let u = guard.as_ref().ok_or(lang::pick(
        "The hosts file is locked",
        "Plik z hostami jest zablokowany",
    ))?;
    vault::validate_bytes(&remote).map_err(|e| {
        lang::tr!(
            "The file in the folder does not look like a valid hosts file ({e}).",
            "Plik w folderze nie wygląda na poprawny plik z hostami ({e})."
        )
    })?;
    let other = u
        .vault
        .read_bytes::<Document>(&remote)
        .map_err(|e| match e {
            vault::Error::Decrypt => {
                lang::pick("The file in the folder is damaged: it does not pass authentication.", "Plik w folderze jest uszkodzony: nie przechodzi uwierzytelnienia.").to_string()
            }
            vault::Error::Serde(_) => {
                lang::pick("The file in the folder has an unknown structure (it may come from a newer version of the program).", "Plik w folderze ma nieznaną strukturę (być może pochodzi z nowszej wersji programu).")
                    .to_string()
            }
            other => lang::tr!("Cannot read the file from the folder: {other}.", "Nie można odczytać pliku z folderu: {other}."),
        })?;
    Ok(match other {
        None => SyncDiff {
            readable: false,
            diff: None,
        },
        Some(doc) => SyncDiff {
            readable: true,
            diff: Some(model::diff::diff(&u.doc, &doc)),
        },
    })
}

/// Shows how the local version differs from the file in the sync folder. Changes nothing.
#[tauri::command]
pub async fn sync_diff(state: State<'_, AppState>) -> Result<SyncDiff, String> {
    let folder = state
        .config
        .lock()
        .expect("config")
        .sync_folder
        .clone()
        .ok_or(lang::pick(
            "Sync is not configured.",
            "Synchronizacja nie jest skonfigurowana.",
        ))?;
    sync_diff_for(&state, &folder).await
}

// ---------- backups ----------

#[derive(Serialize)]
pub struct BackupInfo {
    /// See `backup_path`.
    n: usize,
    kind: BackupKind,
    modified: u64,
    size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum BackupKind {
    /// The version from before one of the last saves.
    Save,
    /// The version replaced by the last download from the sync folder.
    Download,
    /// The version from before the first save of a day.
    Day,
}

#[tauri::command]
pub async fn list_backups(state: State<'_, AppState>) -> Result<Vec<BackupInfo>, String> {
    Ok(backups_of(&state.path))
}

/// File and kind of backup no. `n`. Number 0 is the local version from before the last download from
/// the sync folder: a download does not rotate the `.bakN` files, so it is in none of them. The
/// numbers up to `MAX_BACKUPS` are the `.bakN` files, and a higher one is the day (since the start of
/// the epoch) of a daily copy, so the same number means the same day also after another save.
fn backup_path(path: &std::path::Path, n: usize) -> (PathBuf, BackupKind) {
    match n {
        0 => (sync::pre_pull_copy(path), BackupKind::Download),
        1..=MAX_BACKUPS => (vault::backup_file(path, n), BackupKind::Save),
        day => (vault::day_file(path, day as u64), BackupKind::Day),
    }
}

/// Numbers of the daily copies, from the newest (`backup_path`).
fn day_numbers(path: &std::path::Path) -> impl Iterator<Item = usize> {
    vault::day_files(path)
        .into_iter()
        .filter_map(|day| usize::try_from(day).ok())
        .filter(|&n| n > MAX_BACKUPS)
}

/// Contents of all the backups, for the common version of a merge. One that cannot be read is left
/// out.
pub(crate) fn read_backup_files(path: &std::path::Path) -> Vec<Vec<u8>> {
    (0..=MAX_BACKUPS)
        .chain(day_numbers(path))
        .filter_map(|n| sync::read_capped(&backup_path(path, n).0).ok().flatten())
        .collect()
}

fn backups_of(path: &std::path::Path) -> Vec<BackupInfo> {
    let mut out = Vec::new();
    for n in (0..=MAX_BACKUPS).chain(day_numbers(path)) {
        let (p, kind) = backup_path(path, n);
        let Ok(meta) = std::fs::metadata(&p) else {
            continue;
        };
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        out.push(BackupInfo {
            n,
            kind,
            modified,
            size: meta.len(),
        });
    }
    out
}

/// Decrypts a backup. A backup without hardware keys is opened by the password alone. A backup with
/// the data key of the open file (also from before another key was added) uses it from memory, so
/// the key does not have to be touched. A backup from before a key or the recovery code was removed
/// cannot be read by the program.
pub(crate) async fn read_backup(
    state: &AppState,
    n: usize,
    password: Secret,
) -> Result<Document, String> {
    let bad_password = || {
        lang::pick(
            "Wrong password for this backup or a damaged backup.",
            "Nieprawidłowe hasło dla tej kopii albo uszkodzona kopia.",
        )
        .to_string()
    };
    let (file, _) = backup_path(&state.path, n);
    let (probe_file, probe) = (file.clone(), password.clone());
    let plain =
        tokio::task::spawn_blocking(move || vault::open_backup::<Document>(&probe_file, &probe))
            .await
            .map_err(err)?;
    match plain {
        Ok(doc) => Ok(doc),
        Err(vault::Error::NeedsKey) => {
            let guard = state.inner.lock().await;
            let u = guard.as_ref().ok_or(lang::pick(
                "The hosts file is locked",
                "Plik z hostami jest zablokowany",
            ))?;
            // Argon2 takes long to compute: `block_in_place` does not stop other tokio tasks.
            tokio::task::block_in_place(|| u.vault.open_sibling::<Document>(&file, &password))
                .map_err(|e| match e {
                    vault::Error::Decrypt => bad_password(),
                    vault::Error::NeedsKey => {
                        lang::pick("This backup comes from before a security key or the recovery code was removed, or from another file, so the program cannot read it.", "Ta kopia pochodzi sprzed usunięcia klucza sprzętowego albo kodu odzyskiwania lub z innego pliku, więc program nie może jej odczytać.")
                            .to_string()
                    }
                    other => other.to_string(),
                })
        }
        Err(vault::Error::Decrypt) => Err(bad_password()),
        Err(other) => Err(other.to_string()),
    }
}

/// The backup that the unlock screen proposes when there is no hosts file or it does not have the
/// structure of a hosts file (then it cannot be unlocked, and restoring from Settings requires
/// unlocking).
#[derive(Serialize, Debug, PartialEq)]
pub struct BackupRescue {
    n: usize,
    modified: u64,
    /// `true`: there is no file; `false`: the file is damaged.
    missing: bool,
}

/// The newest backup with a valid structure, when the main file does not exist or is damaged. A
/// file with a valid structure gets no proposal: a decryption error may mean a wrong password, and
/// the file would then be needlessly replaced with an older version.
fn rescue_candidate(path: &std::path::Path) -> Option<BackupRescue> {
    let missing = match std::fs::symlink_metadata(path) {
        Ok(_) => false,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => return None,
    };
    if !missing {
        match vault::validate_file(path) {
            Ok(()) => return None,
            // A read error (e.g. no permissions) is not damage; a file that is too big is.
            Err(vault::Error::Io(e)) if e.kind() != std::io::ErrorKind::InvalidData => return None,
            // A file written by a newer version of the program is valid, just not supported here:
            // replacing it with an older backup would throw newer data out of circulation (also out
            // of sync).
            Err(vault::Error::UnsupportedVersion(_) | vault::Error::UnsupportedFeatures) => {
                return None;
            }
            Err(_) => {}
        }
    }
    (1..=MAX_BACKUPS).chain(day_numbers(path)).find_map(|n| {
        let (file, _) = backup_path(path, n);
        vault::validate_file(&file).ok()?;
        let modified = std::fs::metadata(&file)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Some(BackupRescue {
            n,
            modified,
            missing,
        })
    })
}

/// Backup proposal for the unlock screen (`None` when the file is unlocked or there is nothing to
/// propose).
#[tauri::command]
pub async fn backup_rescue(state: State<'_, AppState>) -> Result<Option<BackupRescue>, String> {
    backup_rescue_in(&state).await
}

async fn backup_rescue_in(state: &AppState) -> Result<Option<BackupRescue>, String> {
    if state.inner.lock().await.is_some() {
        return Ok(None);
    }
    let path = state.path.clone();
    tokio::task::spawn_blocking(move || rescue_candidate(&path))
        .await
        .map_err(err)
}

/// Sets backup no. `n` as the hosts file when there is no file or it is damaged. The file stays
/// locked: the backup is opened by the password (and the hardware key) that applied when it was
/// written. The damaged file is not removed, it only gets the `.damaged-<time>` suffix; the
/// command returns its path.
#[tauri::command]
pub async fn rescue_backup(state: State<'_, AppState>, n: usize) -> Result<Option<String>, String> {
    rescue_backup_in(&state, n).await
}

async fn rescue_backup_in(state: &AppState, n: usize) -> Result<Option<String>, String> {
    if n == 0 || (n > MAX_BACKUPS && !day_numbers(&state.path).any(|day| day == n)) {
        return Err(lang::pick("Invalid backup number.", "Nieprawidłowy numer kopii.").into());
    }
    // The document lock rules out a concurrent unlock and file creation.
    let guard = state.inner.lock().await;
    if guard.is_some() {
        return Err(lang::pick(
            "The hosts file is unlocked; backups are restored in Settings.",
            "Plik z hostami jest odblokowany; kopie przywraca się w Ustawieniach.",
        )
        .into());
    }
    let path = state.path.clone();
    let aside = tokio::task::spawn_blocking(move || {
        if rescue_candidate(&path).is_none() {
            return Err(
                lang::pick("The hosts file has a valid structure, so it was not replaced with the backup. If the password does not match, backups are restored in Settings after unlocking.", "Plik z hostami ma poprawną strukturę, więc nie zastąpiono go kopią. Jeśli hasło \
                 się nie zgadza, kopie przywraca się w Ustawieniach po odblokowaniu.")
                    .to_string(),
            );
        }
        vault::promote_backup(&path, &backup_path(&path, n).0).map_err(err)
    })
    .await
    .map_err(err)??;
    // Unlock steps set aside concern the previous file content.
    crate::hwkey::clear(state);
    crate::mfa::clear(state);
    drop(guard);
    state.log(format!(
        "restored backup no. {n} as the hosts file{}",
        if aside.is_some() {
            "; the damaged file was kept under a name ending with .damaged"
        } else {
            ""
        }
    ));
    Ok(aside.map(|p| p.display().to_string()))
}

/// Restores the document from a backup. The password is needed, because the backup may have been
/// made before the master password was changed.
#[tauri::command]
pub async fn restore_backup(
    state: State<'_, AppState>,
    n: usize,
    password: Secret,
) -> Result<(), String> {
    restore_in(&state, n, password).await
}

/// Restores backup no. `n`; common part of the command and the tests.
pub(crate) async fn restore_in(state: &AppState, n: usize, password: Secret) -> Result<(), String> {
    if n > MAX_BACKUPS && !day_numbers(&state.path).any(|day| day == n) {
        return Err(lang::pick("Invalid backup number.", "Nieprawidłowy numer kopii.").into());
    }
    let doc = read_backup(state, n, password).await?;
    // The additional factor (one-time codes) stays the current one: a backup must not turn it off
    // without a code or bring back used backup codes or an old secret.
    let differs = state
        .mutate(|d| {
            let mfa = std::mem::take(&mut d.mfa);
            let differs = doc.mfa != mfa;
            *d = doc;
            d.mfa = mfa;
            Ok(differs)
        })
        .await?;
    state.log(format!("restored backup no. {n}"));
    if differs {
        state.log(format!(
            "restored backup no. {n}; the one-time code settings stay as they are now"
        ));
    }
    Ok(())
}

// ---------- diagnostics and local configuration ----------

#[tauri::command]
pub async fn get_diagnostics(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    Ok(state.diag.lock().expect("diag").iter().cloned().collect())
}

#[tauri::command]
pub async fn clear_diagnostics(state: State<'_, AppState>) -> Result<(), String> {
    state.diag.lock().expect("diag").clear();
    Ok(())
}

#[derive(Serialize)]
pub struct LocalConfig {
    log_sessions: bool,
    rdp_clipboard: bool,
    logs_dir: String,
    backup_count: usize,
    check_updates: bool,
    prerelease_updates: bool,
    /// The chosen interface language, or `null` when there was no choice (the interface takes the
    /// system language).
    language: Option<String>,
    /// Hardware acceleration (`Config::hardware_acceleration`).
    hardware_acceleration: bool,
    /// The settings were damaged at the start and are the defaults now.
    reset: Option<crate::config::Reset>,
}

#[tauri::command]
pub async fn get_local_config(state: State<'_, AppState>) -> Result<LocalConfig, String> {
    Ok(local_config(&state))
}

fn local_config(state: &AppState) -> LocalConfig {
    // One lock: two `lock()` calls in one expression deadlocked the thread, because the temporary
    // lock from the first field lives until the end of the whole expression.
    let (
        log_sessions,
        rdp_clipboard,
        backup_count,
        check_updates,
        prerelease_updates,
        language,
        hardware_acceleration,
    ) = {
        let c = state.config.lock().expect("config");
        (
            c.log_sessions,
            c.rdp_clipboard,
            c.backup_count,
            c.check_updates,
            c.prerelease_updates,
            // A value outside the list (e.g. typed by hand in the file) counts as no choice.
            c.language
                .as_deref()
                .filter(|l| crate::config::LANGUAGES.contains(l))
                .map(str::to_owned),
            c.hardware_acceleration,
        )
    };
    LocalConfig {
        log_sessions,
        rdp_clipboard,
        backup_count,
        check_updates,
        prerelease_updates,
        language,
        hardware_acceleration,
        reset: state.config_reset.clone(),
        logs_dir: state.data_dir.join("logs").display().to_string(),
    }
}

/// Changes the number of backups: the save in config.json, the setting in the open file and
/// removing the backups with numbers above the new limit (up to 20).
#[tauri::command]
pub async fn set_backup_count(state: State<'_, AppState>, count: usize) -> Result<(), String> {
    if !(1..=MAX_BACKUPS).contains(&count) {
        return Err(lang::tr!(
            "The number of backups must be a number from 1 to {MAX_BACKUPS}.",
            "Liczba kopii zapasowych musi być liczbą od 1 do {MAX_BACKUPS}."
        ));
    }
    state.config.lock().expect("config").backup_count = count;
    // Without the save in config.json we do not remove backups: after a restart the old limit would
    // come back.
    state.save_config()?;
    if let Some(u) = state.inner.lock().await.as_mut() {
        u.vault.set_backup_count(count);
    }
    let removed = prune_backups(&state.path, count);
    state.log(format!("backups: limit {count}, removed {removed}"));
    Ok(())
}

/// Removes `.bak{n}` for n in (count+1)..=MAX_BACKUPS; returns the number removed.
fn prune_backups(path: &std::path::Path, count: usize) -> usize {
    ((count + 1)..=MAX_BACKUPS)
        .filter(|&n| std::fs::remove_file(vault::backup_file(path, n)).is_ok())
        .count()
}

#[tauri::command]
pub async fn set_log_sessions(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    state.config.lock().expect("config").log_sessions = enabled;
    state.save_config()
}

/// Turns the check for a new version at startup on or off (the interface sends the question to
/// GitHub).
#[tauri::command]
pub async fn set_check_updates(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    state.config.lock().expect("config").check_updates = enabled;
    state.save_config()
}

/// Turns notifying about pre-releases (rc) on a stable version on or off.
#[tauri::command]
pub async fn set_prerelease_updates(
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<(), String> {
    state.config.lock().expect("config").prerelease_updates = enabled;
    state.save_config()
}

/// Saves the interface language for this machine and switches the backend messages to it (they go
/// through `lang`; the diagnostic log stays in English). Works also with the file locked, because
/// the language is chosen already on the unlock screen.
#[tauri::command]
pub async fn set_language(state: State<'_, AppState>, language: String) -> Result<(), String> {
    let Some(chosen) = known_language(&language) else {
        return Err(lang::pick("Unknown interface language.", "Nieznany język interfejsu.").into());
    };
    lang::set(chosen);
    state.config.lock().expect("config").language = Some(language);
    state.save_config()
}

/// The interface reports the language it runs in when the user has not chosen one (the system
/// language). Saves nothing: it only switches the backend messages so that they match the
/// interface.
#[tauri::command]
pub fn ui_language(language: String) -> Result<(), String> {
    let Some(shown) = known_language(&language) else {
        return Err(lang::pick("Unknown interface language.", "Nieznany język interfejsu.").into());
    };
    lang::set(shown);
    Ok(())
}

/// The language with the given code, provided it is on the list of interface languages.
fn known_language(code: &str) -> Option<lang::Lang> {
    crate::config::LANGUAGES
        .contains(&code)
        .then(|| lang::Lang::from_code(code))
        .flatten()
}

/// The program's releases page. A constant: the command that opens the browser does not take an
/// address from the interface.
pub const RELEASES_URL: &str = "https://github.com/KazmirBO/keja/releases";

/// Opens an http or https address in the system's default browser: `xdg-open` (or another desktop
/// launcher) on Linux, `open` on macOS, `ShellExecuteExW` on Windows, always with the address as one
/// argument and never through a shell. The launcher can wait a moment to see whether it failed, so
/// it runs on a blocking thread.
async fn open_in_browser(address: String) -> std::io::Result<()> {
    tokio::task::spawn_blocking(move || open::that_detached(&address))
        .await
        .map_err(std::io::Error::other)?
}

/// Opens the releases page in the system's default browser. The address is a constant of the
/// program.
#[tauri::command]
pub async fn open_releases_page(state: State<'_, AppState>) -> Result<(), String> {
    open_in_browser(RELEASES_URL.to_owned()).await.map_err(|e| {
        state.log(format!("could not open the releases page: {e}"));
        lang::tr!(
            "Could not open the browser. Address of the releases page: {RELEASES_URL}",
            "Nie udało się otworzyć przeglądarki. Adres strony wydań: {RELEASES_URL}"
        )
    })
}

/// Opens a link from the terminal output (Ctrl+click) in the system's default browser. The address
/// comes from the server, so it passes `model::link::web_address` first: only http and https, no
/// whitespace, control or direction characters, normalized. The address does not go to the
/// diagnostic log (it can carry tokens).
#[tauri::command]
pub async fn open_link(state: State<'_, AppState>, address: String) -> Result<(), String> {
    let address = model::link::web_address(&address).map_err(|e| e.to_string())?;
    open_in_browser(address).await.map_err(|e| {
        // Without the text of the error: it quotes the whole command, so the address too.
        state.log(format!(
            "could not open a link from the terminal: {:?}, system code {:?}",
            e.kind(),
            e.raw_os_error()
        ));
        lang::pick(
            "Could not open the browser.",
            "Nie udało się otworzyć przeglądarki.",
        )
        .to_owned()
    })
}

#[tauri::command]
pub async fn set_rdp_clipboard(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    state.config.lock().expect("config").rdp_clipboard = enabled;
    // Turning off works right away also when it could not be saved for later.
    let saved = state.save_config();
    if !enabled {
        crate::rdp_sessions::clipboard_disabled(&state);
    }
    state.log(if enabled {
        "RDP clipboard on"
    } else {
        "RDP clipboard off"
    });
    saved
}

/// Hardware acceleration on or off. New RDP sessions follow it at once (`connect_rdp` reads the
/// configuration); the window takes it at the next start, because WebView2 gets its arguments only
/// when it is created.
#[tauri::command]
pub async fn set_hardware_acceleration(
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<(), String> {
    state.config.lock().expect("config").hardware_acceleration = enabled;
    let saved = state.save_config();
    state.log(if enabled {
        "Hardware acceleration on (window after a restart)"
    } else {
        "Hardware acceleration off (window after a restart)"
    });
    saved
}

// ---------- linki ----------

#[derive(Serialize)]
pub struct LinkView {
    protocol: model::Protocol,
    host: String,
    port: Option<u16>,
    /// The port after resolution: from the link or the default for the protocol. One source for
    /// matching the host and for the question text in the interface.
    resolved_port: u16,
    username: Option<String>,
    domain: Option<String>,
    /// A saved host with the same address, protocol and port (a link without a port means the
    /// protocol's default port). The interface asks before connecting, a link never connects by
    /// itself.
    matching_host: Option<Id>,
}

fn link_view(doc: &Document, link: Link) -> LinkView {
    let port = link.port.unwrap_or(link.protocol.default_port());
    let matching_host = doc
        .tree
        .hosts
        .iter()
        .find(|h| {
            h.protocol == link.protocol
                && h.address.eq_ignore_ascii_case(&link.host)
                && doc
                    .tree
                    .resolve(h.id)
                    .map(|r| r.port == port)
                    .unwrap_or(false)
        })
        .map(|h| h.id);
    LinkView {
        protocol: link.protocol,
        host: link.host,
        port: link.port,
        resolved_port: port,
        username: link.username,
        domain: link.domain,
        matching_host,
    }
}

#[tauri::command]
pub async fn resolve_link(state: State<'_, AppState>, url: String) -> Result<LinkView, String> {
    let link = parse_link(&url)
        .map_err(|e| lang::tr!("Invalid link: {e}.", "Nieprawidłowy link: {e}."))?;
    state.read(|doc| Ok(link_view(doc, link))).await
}

/// A link passed in the launch arguments, received once after unlocking.
#[tauri::command]
pub async fn take_pending_link(state: State<'_, AppState>) -> Result<Option<String>, String> {
    Ok(state.pending_link.lock().expect("pending").take())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_without_port_matches_only_default_port() {
        let mut doc = Document::default();
        let h = doc
            .tree
            .add_host("srv", "srv", model::Protocol::Ssh, None)
            .unwrap();
        doc.tree
            .hosts
            .iter_mut()
            .find(|x| x.id == h)
            .unwrap()
            .fields
            .port = Some(2222);
        let link = |u: &str| link_view(&doc, parse_link(u).unwrap()).matching_host;
        assert_eq!(
            link("ssh://srv"),
            None,
            "the default port 22 is another host"
        );
        assert_eq!(link("ssh://srv:2222"), Some(h));
        assert_eq!(link("rdp://srv:2222"), None, "another protocol");
        let view = |u: &str| link_view(&doc, parse_link(u).unwrap());
        assert_eq!(
            (view("ssh://srv").port, view("ssh://srv").resolved_port),
            (None, 22)
        );
        assert_eq!(view("rdp://srv").resolved_port, 3389);
        assert_eq!(view("ssh://srv:2222").resolved_port, 2222);
    }

    #[test]
    fn local_config_does_not_deadlock() {
        let dir = std::env::temp_dir().join(format!("mrm-localcfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = std::sync::Arc::new(AppState::new(dir.join("hosts.mrm")));
        let (tx, rx) = std::sync::mpsc::channel();
        let s = state.clone();
        std::thread::spawn(move || {
            let cfg = local_config(&s);
            let _ = tx.send(cfg.rdp_clipboard);
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_secs(5)).is_ok(),
            "the read of the local configuration hung"
        );
        // The configuration lock is free after the read.
        assert!(state.config.try_lock().is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_backups_removes_only_numbers_above_limit() {
        let dir = std::env::temp_dir().join(format!("mrm-prune-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hosts.mrm");
        for n in 1..=8 {
            std::fs::write(vault::backup_file(&path, n), b"x").unwrap();
        }
        assert_eq!(prune_backups(&path, 5), 3);
        for n in 1..=5 {
            assert!(vault::backup_file(&path, n).exists(), "{n}");
        }
        for n in 6..=8 {
            assert!(!vault::backup_file(&path, n).exists(), "{n}");
        }
        assert_eq!(prune_backups(&path, 5), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    use tokio::sync::oneshot;
    use vault::{KdfParams, Vault};

    fn dirs(name: &str) -> (PathBuf, PathBuf) {
        let d = std::env::temp_dir().join(format!("mrm-maint-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let remote = d.join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        (d.join("hosts.mrm"), remote)
    }

    fn doc_with(name: &str) -> Document {
        let mut d = Document::default();
        d.tree.add_folder(name, None).unwrap();
        d
    }

    /// State with an unlocked file and one pending trust question.
    async fn unlocked(path: PathBuf) -> (AppState, oneshot::Receiver<crate::state::TrustAnswer>) {
        let doc = doc_with("Local");
        let vault = Vault::create(&path, "main-pass", KdfParams::FAST_FOR_TESTS, &doc).unwrap();
        let state = AppState::new(path);
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        let rx = state.open_trust_question();
        (state, rx)
    }

    #[tokio::test]
    async fn restoring_backup_keeps_current_one_time_codes() {
        let (path, _) = dirs("restore-mfa");
        let (state, _rx) = unlocked(path).await;
        // Backup no. 1 is the file from before the codes were enabled, with one folder more.
        state
            .mutate(|d| {
                d.tree
                    .add_folder("From backup", None)
                    .map_err(|e| e.to_string())?;
                Ok(())
            })
            .await
            .unwrap();
        let totp = model::mfa::Totp::new(vec![7; model::mfa::SECRET_LEN], &[]);
        state
            .mutate(|d| {
                d.tree.folders.retain(|f| f.name != "From backup");
                d.mfa.totp = Some(totp);
                Ok(())
            })
            .await
            .unwrap();
        let e = restore_in(&state, MAX_BACKUPS + 1, "main-pass".into())
            .await
            .unwrap_err();
        assert!(e.contains("number"), "{e}");
        restore_in(&state, 1, "main-pass".into()).await.unwrap();
        // The tree comes from the backup, and the code requirement stays.
        state
            .read(|d| {
                assert!(d.tree.folders.iter().any(|f| f.name == "From backup"));
                assert!(d.mfa.totp.is_some());
                Ok(())
            })
            .await
            .unwrap();
        assert!(
            state
                .diag
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("stay as they are now"))
        );
    }

    #[tokio::test]
    async fn sync_diff_compares_with_remote_file_and_changes_nothing() {
        let (path, remote) = dirs("diff");
        let (state, _rx) = unlocked(path.clone()).await;
        // Without a file in the folder there is nothing to compare.
        let e = sync_diff_for(&state, &remote).await.err().unwrap();
        assert!(e.contains("no hosts file in the sync folder yet"), "{e}");
        // In sync: no differences.
        sync::sync(&path, &remote, None, None).unwrap();
        let same = sync_diff_for(&state, &remote).await.unwrap();
        assert!(same.readable);
        assert!(same.diff.unwrap().is_empty());
        // A local change with a password: the difference is named, without the value.
        state
            .mutate(|d| {
                let id = d
                    .tree
                    .add_host("db", "10.0.0.5", model::Protocol::Ssh, None)
                    .map_err(err)?;
                d.tree
                    .hosts
                    .iter_mut()
                    .find(|h| h.id == id)
                    .unwrap()
                    .fields
                    .password = Some("db-pass".into());
                Ok(())
            })
            .await
            .unwrap();
        let local_before = std::fs::read(&path).unwrap();
        let remote_before = std::fs::read(sync::remote_path(&remote)).unwrap();
        let out = sync_diff_for(&state, &remote).await.unwrap();
        let d = out.diff.unwrap();
        assert_eq!(d.hosts.len(), 1);
        assert_eq!(d.hosts[0].side, model::diff::Side::LocalOnly);
        assert_eq!(d.hosts[0].name, "db");
        let json = serde_json::to_string(&d).unwrap();
        assert!(!json.contains("db-pass"), "{json}");
        // The comparison saves nothing.
        assert_eq!(std::fs::read(&path).unwrap(), local_before);
        assert_eq!(
            std::fs::read(sync::remote_path(&remote)).unwrap(),
            remote_before
        );
        // A file in the folder with a different master password: unreadable, but that is not an
        // error.
        let foreign = remote.join("foreign.mrm");
        Vault::create(
            &foreign,
            "other-pass",
            KdfParams::FAST_FOR_TESTS,
            &doc_with("Obcy"),
        )
        .unwrap();
        std::fs::copy(&foreign, sync::remote_path(&remote)).unwrap();
        let out = sync_diff_for(&state, &remote).await.unwrap();
        assert!(!out.readable);
        assert!(out.diff.is_none());
        // A damaged and a foreign file: a readable error.
        let mut broken = remote_before.clone();
        *broken.last_mut().unwrap() ^= 1;
        std::fs::write(sync::remote_path(&remote), &broken).unwrap();
        let e = sync_diff_for(&state, &remote).await.err().unwrap();
        assert!(e.contains("damaged"), "{e}");
        std::fs::write(sync::remote_path(&remote), b"this is not a hosts file").unwrap();
        let e = sync_diff_for(&state, &remote).await.err().unwrap();
        assert!(e.contains("does not look like a valid hosts file"), "{e}");
        // Locked local file.
        *state.inner.lock().await = None;
        let e = sync_diff_for(&state, &remote).await.err().unwrap();
        assert!(e.contains("is locked"), "{e}");
    }

    #[tokio::test]
    async fn pull_locks_cancels_trust_and_keeps_previous_local_version() {
        let (path, remote) = dirs("pull");
        let (state, rx) = unlocked(path.clone()).await;
        let (_, base) = sync::sync(&path, &remote, None, None).unwrap();
        // A remote version encrypted with a different password (the master password changed on
        // another machine).
        let other = remote.join("other.mrm");
        Vault::create(
            &other,
            "new-pass",
            KdfParams::FAST_FOR_TESTS,
            &doc_with("Remote"),
        )
        .unwrap();
        std::fs::copy(&other, sync::remote_path(&remote)).unwrap();
        let before = std::fs::read(&path).unwrap();

        // The file cannot be read here, so its order is unknown and the user has to confirm.
        let e = sync_pull_locked(&state, &remote, base.as_deref(), None)
            .await
            .err()
            .unwrap();
        assert!(e.contains("choose which version to keep"), "{e}");
        assert!(state.inner.lock().await.is_some());
        let keep = Some(sync::Keep::Remote);
        let out = sync_pull_locked(&state, &remote, base.as_deref(), keep)
            .await
            .unwrap();
        assert!(out.pulled);
        let listed = backups_of(&path);
        assert_eq!(listed[0].n, 0, "the previous version is on the backup list");
        assert!(state.inner.lock().await.is_none(), "file locked");
        assert!(state.trust.lock().unwrap().is_empty());
        assert!(rx.await.is_err(), "the trust question is canceled");
        assert_eq!(
            std::fs::read(sync::pre_pull_copy(&path)).unwrap(),
            before,
            "the previous local version is in the copy"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            std::fs::read(sync::remote_path(&remote)).unwrap()
        );
    }

    #[tokio::test]
    async fn truncated_remote_is_refused_and_local_file_is_untouched() {
        let (path, remote) = dirs("trunc");
        let (state, _rx) = unlocked(path.clone()).await;
        let (_, base) = sync::sync(&path, &remote, None, None).unwrap();
        let before = std::fs::read(&path).unwrap();
        let remote_file = sync::remote_path(&remote);
        let full = std::fs::read(&remote_file).unwrap();
        std::fs::write(&remote_file, &full[..30]).unwrap();

        let err = sync_pull_locked(&state, &remote, base.as_deref(), None)
            .await
            .err()
            .expect("refusal");
        assert!(err.contains("was not downloaded"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(!sync::pre_pull_copy(&path).exists());
        assert!(state.inner.lock().await.is_some(), "file still unlocked");
        assert_eq!(state.trust.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn remote_truncated_inside_ciphertext_with_same_key_is_refused() {
        let (path, remote) = dirs("trunc-mid");
        // A document big enough for the ciphertext to be clearly longer than the header.
        let mut doc = doc_with("Local");
        for i in 0..50 {
            doc.tree.add_folder(format!("k{i}"), None).unwrap();
        }
        let vault = Vault::create(&path, "main-pass", KdfParams::FAST_FOR_TESTS, &doc).unwrap();
        let state = AppState::new(path.clone());
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        let (_, base) = sync::sync(&path, &remote, None, None).unwrap();
        let before = std::fs::read(&path).unwrap();
        let remote_file = sync::remote_path(&remote);
        let full = std::fs::read(&remote_file).unwrap();
        // Structurally valid (longer than the header and the tag), but cut in half.
        std::fs::write(&remote_file, &full[..full.len() / 2]).unwrap();
        vault::validate_file(&remote_file).expect("passes the structure check");

        let err = sync_pull_locked(&state, &remote, base.as_deref(), None)
            .await
            .err()
            .expect("refusal");
        assert!(err.contains("was not downloaded"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(!sync::pre_pull_copy(&path).exists());
        assert!(state.inner.lock().await.is_some(), "file still unlocked");
    }

    #[tokio::test]
    async fn local_change_is_pushed_without_locking() {
        let (path, remote) = dirs("push");
        let (state, _rx) = unlocked(path.clone()).await;
        let (_, base) = sync::sync(&path, &remote, None, None).unwrap();
        state
            .mutate(|d| d.tree.add_folder("New", None).map(|_| ()).map_err(err))
            .await
            .unwrap();
        let out = sync_pull_locked(&state, &remote, base.as_deref(), None)
            .await
            .unwrap();
        assert_eq!(out.status, sync::Status::LocalChanged);
        assert!(!out.pulled);
        assert_eq!(out.new_base, sync::file_hash(&path).unwrap());
        assert_eq!(
            std::fs::read(&path).unwrap(),
            std::fs::read(sync::remote_path(&remote)).unwrap()
        );
        assert!(state.inner.lock().await.is_some(), "file still unlocked");
    }

    /// Registers a hardware key in the unlocked file (a secret as from the device, constant here).
    async fn add_test_key(state: &AppState) {
        let mut guard = state.inner.lock().await;
        let u = guard.as_mut().unwrap();
        let salt = Vault::new_key_salt().unwrap();
        u.vault
            .add_key(&u.doc, "Key", b"cred", &salt, &[9; vault::KEY_SECRET_LEN])
            .unwrap();
    }

    #[tokio::test]
    async fn remote_without_hardware_key_is_not_pulled_until_removed_here() {
        let (path, remote) = dirs("no-key");
        let (state, _rx) = unlocked(path.clone()).await;
        // A version from before the key was added: the same salt, the password alone.
        let before_key = std::fs::read(&path).unwrap();
        add_test_key(&state).await;
        let (_, base) = sync::sync(&path, &remote, None, None).unwrap();
        let local = std::fs::read(&path).unwrap();
        std::fs::write(sync::remote_path(&remote), &before_key).unwrap();

        let err = sync_pull_locked(&state, &remote, base.as_deref(), None)
            .await
            .err()
            .expect("refusal");
        assert!(err.contains("security key"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), local);
        assert!(!sync::pre_pull_copy(&path).exists());
        assert!(state.inner.lock().await.is_some(), "file still unlocked");
        // Locked file: the factor shows in the header of the local file.
        let saved = state.inner.lock().await.take();
        let err = sync_pull_locked(&state, &remote, base.as_deref(), None)
            .await
            .err()
            .expect("refusal without unlocking");
        assert!(err.contains("security key"), "{err}");
        *state.inner.lock().await = saved;
        // The key removed here too: the remote version can be chosen in the conflict.
        {
            let mut guard = state.inner.lock().await;
            let u = guard.as_mut().unwrap();
            let salt = Vault::new_key_salt().unwrap();
            u.vault.remove_key(&u.doc, b"cred", &salt, &[]).unwrap();
        }
        let out = sync_pull_locked(&state, &remote, base.as_deref(), Some(sync::Keep::Remote))
            .await
            .unwrap();
        assert!(out.pulled);
        assert_eq!(std::fs::read(&path).unwrap(), before_key);
    }

    #[tokio::test]
    async fn remote_with_a_foreign_key_list_is_not_pulled() {
        let (path, remote) = dirs("foreign-key");
        let (state, _rx) = unlocked(path.clone()).await;
        add_test_key(&state).await;
        let (_, base) = sync::sync(&path, &remote, None, None).unwrap();
        let local = std::fs::read(&path).unwrap();
        // Someone who knows the password builds a new file that depends on their own key.
        let planted_path = path.with_file_name("planted.mrm");
        let mut planted = Vault::create(
            &planted_path,
            "main-pass",
            KdfParams::FAST_FOR_TESTS,
            &doc_with("X"),
        )
        .unwrap();
        let salt = Vault::new_key_salt().unwrap();
        planted
            .add_key(
                &doc_with("X"),
                "Evil",
                b"evil",
                &salt,
                &[3; vault::KEY_SECRET_LEN],
            )
            .unwrap();
        std::fs::copy(&planted_path, sync::remote_path(&remote)).unwrap();
        let err = sync_pull_locked(&state, &remote, base.as_deref(), None)
            .await
            .err()
            .expect("refusal");
        assert!(err.contains("not registered"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), local);
        // Locked: the local header gives the known keys.
        let saved = state.inner.lock().await.take();
        let err = sync_pull_locked(&state, &remote, base.as_deref(), None)
            .await
            .err()
            .expect("refusal without unlocking");
        assert!(err.contains("not registered"), "{err}");
        *state.inner.lock().await = saved;
    }

    #[test]
    fn key_lists_from_adding_and_removing_keys_are_not_foreign() {
        let info = |salt: u8, creds: &[&[u8]]| vault::HeaderInfo {
            hardware_key: true,
            protected: true,
            key_salt: Some([salt; vault::KEY_SECRET_LEN]),
            credentials: creds.iter().map(|c| c.to_vec()).collect(),
            recovery: None,
        };
        let ours = info(1, &[b"a", b"b"]);
        // A key added elsewhere keeps the salt.
        assert!(!foreign_key(
            &info(1, &[b"a", b"b", b"c"]),
            Some(&ours),
            None
        ));
        // A key removed elsewhere: a new salt, only known keys.
        assert!(!foreign_key(&info(2, &[b"a"]), Some(&ours), None));
        // A new salt with an unknown key.
        assert!(foreign_key(&info(2, &[b"a", b"x"]), Some(&ours), None));
        assert!(foreign_key(&info(2, &[b"x"]), Some(&ours), None));
    }

    #[tokio::test]
    async fn remote_without_one_time_codes_is_not_pulled() {
        let (path, remote) = dirs("no-codes");
        let (state, _rx) = unlocked(path.clone()).await;
        // A version from before the codes were enabled (version 1 of the format, the same salt).
        let before_codes = std::fs::read(&path).unwrap();
        let totp = model::mfa::Totp::new(vec![7; model::mfa::SECRET_LEN], &[]);
        state
            .mutate(|d| {
                d.mfa.totp = Some(totp);
                Ok(())
            })
            .await
            .unwrap();
        // Version 2 with the same key but without codes in the document, and an ordinary change
        // with the codes.
        let (stripped, legit) = {
            let guard = state.inner.lock().await;
            let u = guard.as_ref().unwrap();
            let mut plain = u.doc.clone();
            plain.mfa = model::mfa::Mfa::default();
            u.vault.save(&plain).unwrap();
            let stripped = std::fs::read(&path).unwrap();
            let mut changed = u.doc.clone();
            changed.tree.add_folder("Remote", None).unwrap();
            u.vault.save(&changed).unwrap();
            let legit = std::fs::read(&path).unwrap();
            u.vault.save(&u.doc).unwrap();
            (stripped, legit)
        };
        assert_eq!(stripped[4], vault::FORMAT_PROTECTED);
        let (_, base) = sync::sync(&path, &remote, None, None).unwrap();
        let local = std::fs::read(&path).unwrap();
        // The version from before the codes is known to be older, so ours replaces it.
        std::fs::write(sync::remote_path(&remote), &before_codes).unwrap();
        let out = sync_pull_locked(&state, &remote, base.as_deref(), None)
            .await
            .unwrap();
        assert!(!out.pulled);
        assert_eq!(std::fs::read(&path).unwrap(), local);
        assert_eq!(std::fs::read(sync::remote_path(&remote)).unwrap(), local);
        // A version without codes is refused also when the user asks for it.
        let keep = Some(sync::Keep::Remote);
        std::fs::write(sync::remote_path(&remote), &stripped).unwrap();
        let err = sync_pull_locked(&state, &remote, base.as_deref(), keep)
            .await
            .err()
            .expect("refusal");
        assert!(err.contains("one-time codes"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), local);
        // A remote change that keeps the codes is downloaded.
        std::fs::write(sync::remote_path(&remote), &legit).unwrap();
        let out = sync_pull_locked(&state, &remote, base.as_deref(), keep)
            .await
            .unwrap();
        assert!(out.pulled);
        assert_eq!(std::fs::read(&path).unwrap(), legit);
    }

    #[tokio::test]
    async fn rescue_offers_backup_only_for_missing_or_damaged_file() {
        let (path, _) = dirs("rescue");
        let v = Vault::create(
            &path,
            "main-pass",
            KdfParams::FAST_FOR_TESTS,
            &doc_with("A"),
        )
        .unwrap();
        v.save(&doc_with("B")).unwrap();
        drop(v);
        let state = AppState::new(path.clone());
        // A file with a valid structure: nothing to propose or restore.
        assert_eq!(backup_rescue_in(&state).await.unwrap(), None);
        let e = rescue_backup_in(&state, 1).await.unwrap_err();
        assert!(e.contains("valid structure"), "{e}");
        // A file from a newer version of the program (an unknown format version or unknown flags)
        // is not damaged: no proposal and no replacing with a backup.
        let good = std::fs::read(&path).unwrap();
        let mut future = good.clone();
        future[4] = 3;
        std::fs::write(&path, &future).unwrap();
        assert!(matches!(
            vault::validate_file(&path),
            Err(vault::Error::UnsupportedVersion(3))
        ));
        assert_eq!(backup_rescue_in(&state).await.unwrap(), None);
        assert!(rescue_backup_in(&state, 1).await.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), future);
        // A damaged file: the newest backup, and the damaged file stays under another name.
        std::fs::write(&path, b"MRMV").unwrap();
        let offer = backup_rescue_in(&state).await.unwrap().expect("proposal");
        assert_eq!((offer.n, offer.missing), (1, false));
        let e = rescue_backup_in(&state, 0).await.unwrap_err();
        assert!(e.contains("number"), "{e}");
        let aside = rescue_backup_in(&state, 1).await.unwrap().expect("kept");
        assert_eq!(std::fs::read(&aside).unwrap(), b"MRMV");
        let (_, d): (_, Document) = Vault::open(&path, "main-pass").unwrap();
        assert!(d.tree.folders.iter().any(|f| f.name == "A"));
        // No file next to the backups: a proposal with the information that there is no file.
        std::fs::remove_file(&path).unwrap();
        let offer = backup_rescue_in(&state).await.unwrap().expect("proposal");
        assert_eq!((offer.n, offer.missing), (1, true));
        assert_eq!(rescue_backup_in(&state, 1).await.unwrap(), None);
        assert!(path.exists());
        // Unlocked file: nothing is proposed or restored.
        let (vault, doc) = Vault::open::<Document>(&path, "main-pass").unwrap();
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        assert_eq!(backup_rescue_in(&state).await.unwrap(), None);
        assert!(rescue_backup_in(&state, 1).await.is_err());
        // Without the numbered backups the copy from before the first save of the day is left.
        *state.inner.lock().await = None;
        std::fs::remove_file(&path).unwrap();
        for n in 1..=MAX_BACKUPS {
            let _ = std::fs::remove_file(vault::backup_file(&path, n));
        }
        let day = backup_rescue_in(&state).await.unwrap().expect("proposal").n;
        assert!(day > MAX_BACKUPS);
        assert!(rescue_backup_in(&state, day - 1).await.is_err());
        assert_eq!(rescue_backup_in(&state, day).await.unwrap(), None);
        let listed = backups_of(&path);
        assert_eq!((listed[0].n, listed[0].kind), (day, BackupKind::Day));
        // No backups: nothing to propose.
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(backup_path(&path, day).0).unwrap();
        assert_eq!(backup_rescue_in(&state).await.unwrap(), None);
    }

    #[test]
    fn unlock_error_points_to_newest_backup() {
        let (path, _) = dirs("message");
        let msg = crate::commands::unlock_err(vault::Error::Truncated, &path);
        assert!(!msg.contains("newest backup"), "{msg}");
        std::fs::write(vault::backup_file(&path, 2), b"x").unwrap();
        let msg = crate::commands::unlock_err(vault::Error::Truncated, &path);
        assert!(
            msg.contains(&vault::backup_file(&path, 2).display().to_string()),
            "{msg}"
        );
        let msg = crate::commands::unlock_err(vault::Error::Decrypt, &path);
        assert!(msg.contains("If the password is correct"), "{msg}");
        // An error unrelated to the file's content does not suggest a backup.
        let msg = crate::commands::unlock_err(vault::Error::NeedsKey, &path);
        assert!(!msg.contains("newest backup"), "{msg}");
    }

    #[tokio::test]
    async fn oversized_remote_is_refused_and_local_file_is_untouched() {
        let (path, remote) = dirs("toolarge");
        let (state, _rx) = unlocked(path.clone()).await;
        let before = std::fs::read(&path).unwrap();
        let f = std::fs::File::create(sync::remote_path(&remote)).unwrap();
        f.set_len(sync::MAX_FILE + 1).unwrap();
        drop(f);
        let err = sync_pull_locked(&state, &remote, None, Some(sync::Keep::Remote))
            .await
            .err()
            .expect("refusal");
        assert!(err.contains("too large"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(state.inner.lock().await.is_some());
        let e = sync_diff_for(&state, &remote).await.err().unwrap();
        assert!(e.contains("too large"), "{e}");
    }

    /// A file in sync with its folder, both set in the configuration.
    async fn synced(name: &str) -> (AppState, PathBuf) {
        let (path, remote) = dirs(name);
        let (state, _rx) = unlocked(path).await;
        // The first version has something earlier than itself in the list.
        add_folder(&state, "First").await;
        let (_, base) = sync::sync(&state.path, &remote, None, None).unwrap();
        {
            let mut c = state.config.lock().unwrap();
            c.sync_folder = Some(remote.clone());
            c.sync_base = base;
        }
        assert_eq!(sync_view(&state).await.status, Some("in_sync"));
        (state, remote)
    }

    async fn add_folder(state: &AppState, name: &str) {
        state
            .mutate(|d| d.tree.add_folder(name, None).map(|_| ()).map_err(err))
            .await
            .unwrap();
    }

    /// A version made on another computer from the file in the folder.
    fn change_there(remote: &std::path::Path, change: impl FnOnce(&mut Vault, &mut Document)) {
        let path = sync::remote_path(remote);
        let (mut vault, mut doc) = Vault::open::<Document>(&path, "main-pass").unwrap();
        doc.lineage.push(&sync::file_hash(&path).unwrap().unwrap());
        change(&mut vault, &mut doc);
    }

    async fn run(state: &AppState, keep: Option<sync::Keep>) -> Result<SyncOutcome, String> {
        let (folder, base) = {
            let c = state.config.lock().unwrap();
            (c.sync_folder.clone().unwrap(), c.sync_base.clone())
        };
        sync_pull_locked(state, &folder, base.as_deref(), keep).await
    }

    fn conflict_copies(path: &std::path::Path) -> Vec<Vec<u8>> {
        std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap())
            .filter(|e| e.file_name().to_string_lossy().contains(".conflict-"))
            .map(|e| std::fs::read(e.path()).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn a_save_on_a_restored_backup_does_not_replace_the_newer_file_in_the_folder() {
        let (state, remote) = synced("oldbackup").await;
        add_folder(&state, "Newest").await;
        let newest = std::fs::read(sync::remote_path(&remote)).unwrap();
        assert_eq!(newest, std::fs::read(&state.path).unwrap(), "uploaded");
        // The unlock screen puts a backup in the place of the file, and the user goes on with it.
        std::fs::copy(vault::backup_file(&state.path, 1), &state.path).unwrap();
        let (vault, doc) = Vault::open::<Document>(&state.path, "main-pass").unwrap();
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        assert_eq!(sync_view(&state).await.status, Some("remote_changes"));
        add_folder(&state, "On the backup").await;
        assert_eq!(std::fs::read(sync::remote_path(&remote)).unwrap(), newest);
        let view = sync_view(&state).await;
        assert_eq!((view.status, view.mergeable), (Some("conflict"), true));
        // A manual synchronization asks as well.
        let e = run(&state, None).await.err().unwrap();
        assert!(e.contains("choose which version"), "{e}");
        assert_eq!(std::fs::read(sync::remote_path(&remote)).unwrap(), newest);
    }

    #[tokio::test]
    async fn the_version_that_loses_a_choice_stays_as_a_conflict_copy() {
        for keep in [sync::Keep::Remote, sync::Keep::Local] {
            let (state, remote) = synced(&format!("loser-{keep:?}")).await;
            // With Syncthing our version reached the folder, so it is the last synchronized one, and
            // then the version of the other computer took its place.
            let before = std::fs::read(sync::remote_path(&remote)).unwrap();
            add_folder(&state, "Ours").await;
            let ours = std::fs::read(&state.path).unwrap();
            assert_eq!(std::fs::read(sync::remote_path(&remote)).unwrap(), ours);
            std::fs::write(sync::remote_path(&remote), before).unwrap();
            change_there(&remote, |vault, doc| {
                doc.tree.add_folder("Theirs", None).unwrap();
                vault.save(doc).unwrap();
            });
            let theirs = std::fs::read(sync::remote_path(&remote)).unwrap();
            assert_eq!(sync_view(&state).await.status, Some("conflict"));
            run(&state, Some(keep)).await.unwrap();
            // Next to the file that was replaced.
            let (lost, replaced) = match keep {
                sync::Keep::Remote => (ours, state.path.clone()),
                sync::Keep::Local => (theirs, sync::remote_path(&remote)),
            };
            assert!(conflict_copies(&replaced) == [lost], "{keep:?}");
        }
    }

    #[tokio::test]
    async fn a_version_from_before_a_password_change_is_older() {
        let (state, remote) = synced("oldpass").await;
        let old = std::fs::read(&state.path).unwrap();
        {
            let mut guard = state.inner.lock().await;
            let u = guard.as_mut().unwrap();
            state.extend_lineage(&mut u.doc);
            u.vault.change_password("new-pass", &u.doc).unwrap();
        }
        run(&state, None).await.unwrap();
        let new = std::fs::read(&state.path).unwrap();
        state.config.lock().unwrap().sync_base = Some(sync::hash_bytes(&new));
        assert_eq!(std::fs::read(sync::remote_path(&remote)).unwrap(), new);
        // The sync tool puts back the version from before, which our key does not open.
        std::fs::write(sync::remote_path(&remote), old).unwrap();
        let view = sync_view(&state).await;
        assert_eq!((view.status, view.review), (Some("local_changes"), false));
        run(&state, None).await.unwrap();
        assert_eq!(std::fs::read(sync::remote_path(&remote)).unwrap(), new);
    }

    #[tokio::test]
    async fn a_choice_made_for_a_state_that_is_gone_does_nothing() {
        let (state, remote) = synced("latechoice").await;
        // The user looked at a conflict, and the other computer has settled it since: the file in
        // the folder is now a newer version made from ours.
        change_there(&remote, |vault, doc| {
            doc.tree.add_folder("Theirs", None).unwrap();
            vault.save(doc).unwrap();
        });
        let ours = std::fs::read(&state.path).unwrap();
        let theirs = std::fs::read(sync::remote_path(&remote)).unwrap();
        let e = run(&state, Some(sync::Keep::Local)).await.err().unwrap();
        assert!(e.contains("changed since you chose"), "{e}");
        assert_eq!(std::fs::read(&state.path).unwrap(), ours);
        assert_eq!(std::fs::read(sync::remote_path(&remote)).unwrap(), theirs);
        assert!(state.inner.lock().await.is_some(), "still unlocked");
        // And the other way round.
        std::fs::write(sync::remote_path(&remote), &ours).unwrap();
        state.config.lock().unwrap().sync_folder = None;
        add_folder(&state, "Ours").await;
        state.config.lock().unwrap().sync_folder = Some(remote.clone());
        let e = run(&state, Some(sync::Keep::Remote)).await.err().unwrap();
        assert!(e.contains("changed since you chose"), "{e}");
        assert_eq!(std::fs::read(sync::remote_path(&remote)).unwrap(), ours);
    }

    /// A backup took the place of the file, and the folder holds the last synchronized version, which
    /// a program without the list of earlier files (0.2.1 and older) saved.
    #[tokio::test]
    async fn a_backup_does_not_replace_a_version_of_an_older_program_without_a_question() {
        let (state, remote) = synced("oldprogram").await;
        add_folder(&state, "A").await;
        add_folder(&state, "B").await;
        change_there(&remote, |vault, doc| {
            doc.lineage = Default::default();
            doc.tree.add_folder("Theirs", None).unwrap();
            vault.save(doc).unwrap();
        });
        let theirs = std::fs::read(sync::remote_path(&remote)).unwrap();
        run(&state, Some(sync::Keep::Remote)).await.unwrap();
        state.config.lock().unwrap().sync_base = Some(sync::hash_bytes(&theirs));
        std::fs::remove_file(&state.path).unwrap();
        rescue_backup_in(&state, 1).await.unwrap();
        let (vault, doc) = Vault::open::<Document>(&state.path, "main-pass").unwrap();
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        assert_eq!(sync_view(&state).await.status, Some("conflict"));
        let e = run(&state, None).await.err().unwrap();
        assert!(e.contains("Conflict"), "{e}");
        assert_eq!(std::fs::read(sync::remote_path(&remote)).unwrap(), theirs);
    }

    /// The same with a backup from before the list of earlier files (the first version of the file, or
    /// one saved by 0.2.1), when the password was changed after it.
    #[tokio::test]
    async fn a_backup_without_a_list_does_not_replace_a_version_it_cannot_read() {
        let (state, remote) = synced("nolist").await;
        {
            let mut guard = state.inner.lock().await;
            let u = guard.as_mut().unwrap();
            state.extend_lineage(&mut u.doc);
            u.vault.change_password("new-pass", &u.doc).unwrap();
        }
        run(&state, None).await.unwrap();
        let newest = std::fs::read(sync::remote_path(&remote)).unwrap();
        assert_eq!(newest, std::fs::read(&state.path).unwrap());
        state.config.lock().unwrap().sync_base = Some(sync::hash_bytes(&newest));
        *state.inner.lock().await = None;
        std::fs::remove_file(&state.path).unwrap();
        rescue_backup_in(&state, 2).await.unwrap();
        let (vault, doc) = Vault::open::<Document>(&state.path, "main-pass").unwrap();
        assert!(doc.lineage.is_empty());
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        assert_eq!(sync_view(&state).await.status, Some("conflict"));
        let e = run(&state, None).await.err().unwrap();
        assert!(e.contains("Conflict"), "{e}");
        assert_eq!(std::fs::read(sync::remote_path(&remote)).unwrap(), newest);
    }

    #[tokio::test]
    async fn setting_the_same_folder_keeps_what_a_merge_needs() {
        let (state, remote) = synced("samefolder").await;
        add_folder(&state, "Uploaded").await;
        let base = state.config.lock().unwrap().sync_base.clone();
        assert!(base.is_some() && !sync::read_bases(&state.path).is_empty());
        set_folder_in(&state, Some(remote.clone())).await.unwrap();
        assert_eq!(state.config.lock().unwrap().sync_base, base);
        assert!(!sync::read_bases(&state.path).is_empty());
        // A folder that is not there leaves everything as it was.
        let e = set_folder_in(&state, Some(remote.join("missing"))).await;
        assert!(e.unwrap_err().contains("does not exist"));
        assert_eq!(state.config.lock().unwrap().sync_base, base);
        // Another one starts from the beginning.
        let other = remote.join("other");
        std::fs::create_dir(&other).unwrap();
        set_folder_in(&state, Some(other.clone())).await.unwrap();
        assert!(sync::read_bases(&state.path).is_empty());
        let c = state.config.lock().unwrap();
        assert_eq!(
            (c.sync_folder.as_ref(), &c.sync_base),
            (Some(&other), &None)
        );
    }

    #[tokio::test]
    async fn a_folder_that_hangs_does_not_block_another_one() {
        let (state, remote) = synced("hungfolder").await;
        let other = remote.join("other");
        std::fs::create_dir(&other).unwrap();
        let _hung = state.folder_now().hang();
        set_folder_in(&state, Some(other.clone())).await.unwrap();
        let view = sync_view(&state).await;
        assert_eq!((view.status, view.error), (Some("no_file"), None));
        run(&state, None).await.unwrap();
        assert!(sync::remote_path(&other).exists());
    }

    #[tokio::test]
    async fn two_checks_at_once_give_the_same_answer() {
        let (state, _) = synced("twochecks").await;
        let hung = state.folder_now().hang();
        let (first, second, ()) = tokio::join!(sync_view(&state), sync_view(&state), async move {
            tokio::task::yield_now().await;
            drop(hung);
        });
        for view in [first, second] {
            assert_eq!((view.status, view.error), (Some("in_sync"), None));
        }
    }

    #[tokio::test]
    async fn a_change_that_was_not_uploaded_goes_up_with_the_next_check() {
        let (state, remote) = synced("resend").await;
        let mut queue = state.open_uploads().unwrap();
        // The folder is away for the time of the save.
        let away = remote.with_extension("away");
        std::fs::rename(&remote, &away).unwrap();
        add_folder(&state, "Offline").await;
        assert!(queue.try_recv().is_err(), "nothing to upload to");
        std::fs::rename(&away, &remote).unwrap();
        assert_eq!(sync_view(&state).await.status, Some("local_changes"));
        let upload = queue.try_recv().expect("sent again");
        // While it waits, the next check does not add another one.
        sync_view(&state).await;
        assert!(queue.try_recv().is_err());
        state.run_upload(upload).await;
        assert_eq!(
            std::fs::read(&state.path).unwrap(),
            std::fs::read(sync::remote_path(&remote)).unwrap()
        );
        assert_eq!(sync_view(&state).await.status, Some("in_sync"));
    }
}
