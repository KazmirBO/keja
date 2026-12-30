use model::{Document, Id, Protocol, Secret, Settings, StoredKey, TrustedKey};
use tauri::State;
use tauri::ipc::{InvokeBody, Request};
use vault::{KdfParams, Opened, Vault};

use crate::dto::{DocView, FieldsIo, FolderInput, FolderView, HostInput, HostView, SnippetInput};
use crate::state::{AppState, Unlocked};

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

/// Maps vault errors to messages for the user.
fn vault_err(e: vault::Error) -> String {
    match e {
        vault::Error::Decrypt => lang::pick(
            "Wrong master password or a damaged file.",
            "Nieprawidłowe hasło główne albo uszkodzony plik.",
        )
        .into(),
        other => other.to_string(),
    }
}

/// Unlock error. On a decryption error or a damaged file structure the message gives the full paths
/// of the copies one can go back to: from before the last download during sync and the newest
/// `.bakN` backup (a damaged file cannot be unlocked, so restoring from Settings is out of the
/// question).
pub(crate) fn unlock_err(e: vault::Error, path: &std::path::Path) -> String {
    let decrypt = matches!(e, vault::Error::Decrypt);
    let damaged = decrypt
        || matches!(
            e,
            vault::Error::Truncated
                | vault::Error::BadMagic
                | vault::Error::BadKeys
                | vault::Error::BadKdfParams
                | vault::Error::Serde(_)
        );
    let mut msg = vault_err(e);
    if !damaged {
        return msg;
    }
    let copy = sync::pre_pull_copy(path);
    if copy.exists() {
        msg.push_str(&lang::tr!(
            " The version from before the last sync download is in the file: {}",
            " Wersja sprzed ostatniego pobrania przy synchronizacji leży w pliku: {}",
            copy.display()
        ));
    }
    if let Some(backup) = (1..=crate::config::MAX_BACKUPS)
        .map(|n| vault::backup_file(path, n))
        .find(|b| b.exists())
    {
        // A decryption error is most often a mistake in the password, so the backup is only a hint.
        let lead = if decrypt {
            lang::pick(
                " If the password is correct, the file may be damaged. ",
                " Jeśli hasło jest poprawne, plik mógł zostać uszkodzony. ",
            )
        } else {
            " "
        };
        msg.push_str(&lang::tr!(
            "{lead}The newest backup is in the file: {} (to use it, close the program and give it the name of the hosts file).", "{lead}Najnowsza kopia zapasowa leży w pliku: {} (aby jej użyć, zamknij program i nadaj jej nazwę pliku z hostami).",
            backup.display()
        ));
    }
    msg
}

#[tauri::command]
pub async fn vault_state(state: State<'_, AppState>) -> Result<&'static str, String> {
    if state.inner.lock().await.is_some() {
        Ok("unlocked")
    } else if state.path.exists() {
        Ok("locked")
    } else {
        Ok("missing")
    }
}

/// Message for an unlock (or file creation) interrupted by a file lock.
pub(crate) fn unlock_interrupted() -> &'static str {
    lang::pick(
        "Unlocking was interrupted because the file was locked meanwhile. Enter the master password again.",
        "Odblokowanie przerwano, bo plik zablokowano w trakcie. Podaj hasło główne ponownie.",
    )
}

/// The document lock for the end of an unlock started at the lock counter `locks`. `None` when a
/// file lock came in the meantime (e.g. while computing Argon2 or waiting for the key): the unlock
/// result is dropped, and the file stays locked. The counter changes under the same lock
/// (`lock_all`), so an unlock that gets it earlier will be closed by the file lock, and a later one
/// will see the new counter.
pub(crate) async fn unlock_guard(
    state: &AppState,
    locks: u64,
) -> Option<tokio::sync::MutexGuard<'_, Option<Unlocked>>> {
    let guard = state.inner.lock().await;
    (state.locks.load(std::sync::atomic::Ordering::SeqCst) == locks).then_some(guard)
}

#[tauri::command]
pub async fn create_vault(state: State<'_, AppState>, password: Secret) -> Result<(), String> {
    if password.chars().count() < 8 {
        return Err(lang::pick(
            "The master password must be at least 8 characters long.",
            "Hasło główne musi mieć co najmniej 8 znaków.",
        )
        .into());
    }
    // The document lock for the whole creation, as in `adopt_in`: `Vault::create` checks that the
    // file does not exist and then writes it, and an adoption or a backup restore must not put a
    // file there in between (the new one would replace it).
    let mut inner = state.inner.lock().await;
    if inner.is_some() {
        return Err(lang::pick(
            "The hosts file is unlocked; a new one was not created.",
            "Plik z hostami jest odblokowany; nowego nie utworzono.",
        )
        .into());
    }
    let path = state.path.clone();
    let doc = Document::default();
    let (vault, doc) = tokio::task::spawn_blocking(move || {
        Vault::create(path, &password, KdfParams::DEFAULT, &doc).map(|v| (v, doc))
    })
    .await
    .map_err(err)?
    .map_err(vault_err)?;
    let mut vault = vault;
    vault.set_backup_count(state.config.lock().expect("config").backup_count);
    *inner = Some(Unlocked { vault, doc });
    drop(inner);
    state.touch_activity();
    Ok(())
}

/// The first run with a hosts file moved from another computer: the content of the file chosen in
/// the window (raw bytes; the window reads files, not the backend) becomes the hosts file of this
/// installation. Works only when there is no file yet. The file stays locked: the master password,
/// the hardware key and the code are checked only by the ordinary unlock.
#[tauri::command]
pub async fn adopt_vault(state: State<'_, AppState>, request: Request<'_>) -> Result<(), String> {
    let InvokeBody::Raw(data) = request.body() else {
        return Err(lang::pick("Raw data expected.", "Oczekiwano surowych danych.").into());
    };
    adopt_in(&state, data.clone()).await
}

/// Message for content that cannot be adopted as a hosts file.
fn adopt_err(e: vault::Error, data: &[u8]) -> String {
    match e {
        vault::Error::Io(io) if io.kind() == std::io::ErrorKind::AlreadyExists => {
            lang::pick("The hosts file already exists; it was not replaced.", "Plik z hostami już istnieje; nie został zastąpiony.").into()
        }
        vault::Error::Io(io) if io.kind() == std::io::ErrorKind::InvalidData => {
            lang::pick("The selected file is too large for a hosts file (over 64 MiB).", "Wybrany plik jest za duży na plik z hostami (ponad 64 MiB).").into()
        }
        vault::Error::BadMagic if vault::looks_like_export(data) => {
            lang::pick("This is a hosts export file, not a hosts file. Create a new file and load the export in Settings.", "To jest plik eksportu hostów, a nie plik z hostami. Utwórz nowy plik, a eksport wczytaj w Ustawieniach.").into()
        }
        vault::Error::BadMagic => lang::pick("The selected file is not a hosts file of this program.", "Wybrany plik nie jest plikiem z hostami tego programu.").into(),
        vault::Error::Truncated | vault::Error::BadKeys | vault::Error::BadKdfParams => {
            lang::pick("The selected hosts file is damaged or truncated.", "Wybrany plik z hostami jest uszkodzony albo obcięty.").into()
        }
        vault::Error::UnsupportedVersion(_) | vault::Error::UnsupportedFeatures => {
            lang::pick("The selected file was saved by a newer version of the program. Update the program and select the file again.", "Wybrany plik zapisała nowsza wersja programu. Zaktualizuj program i wskaż plik ponownie.").into()
        }
        other => lang::tr!("Could not save the hosts file: {other}.", "Nie udało się zapisać pliku z hostami: {other}."),
    }
}

/// Common part of `adopt_vault` and the tests.
pub(crate) async fn adopt_in(state: &AppState, data: Vec<u8>) -> Result<(), String> {
    // The document lock rules out a concurrent unlock and backup restore.
    let guard = state.inner.lock().await;
    if guard.is_some() {
        return Err(lang::pick(
            "The hosts file is unlocked; it was not replaced.",
            "Plik z hostami jest odblokowany; nie został zastąpiony.",
        )
        .into());
    }
    let path = state.path.clone();
    let size = data.len();
    let hash = tokio::task::spawn_blocking(move || {
        vault::adopt_bytes(&path, &data)
            .map(|()| sync::hash_bytes(&data))
            .map_err(|e| adopt_err(e, &data))
    })
    .await
    .map_err(err)??;
    // Unlock steps set aside would concern different file content.
    crate::hwkey::clear(state);
    crate::mfa::clear(state);
    // The lock counter read under the document lock, as in `lock_document`.
    let locks = state.locks.load(std::sync::atomic::Ordering::SeqCst);
    *state.adopted.lock().expect("adopted") = Some((hash, locks));
    drop(guard);
    // Without the name and path of the chosen file: the window does not pass them, and the log does
    // not need them.
    state.log(format!(
        "adopted an existing hosts file ({size} B); it waits to be unlocked"
    ));
    Ok(())
}

/// Undoes `adopt_vault` when the adopted file cannot be unlocked (wrong file or unknown password):
/// the file gets the name `<file>.rejected-<time>` (returned by the command) and the program goes
/// back to the first run. Works only for a file adopted in this run of the program that has not
/// been unlocked or changed since then; it touches no other file.
#[tauri::command]
pub async fn discard_adopted(state: State<'_, AppState>) -> Result<String, String> {
    discard_in(&state).await
}

/// Common part of `discard_adopted` and the tests.
pub(crate) async fn discard_in(state: &AppState) -> Result<String, String> {
    fn gone() -> &'static str {
        lang::pick(
            "This hosts file is no longer a freshly adopted file, so it stays in place.",
            "Ten plik z hostami nie jest już świeżo przyjętym plikiem, więc zostaje na miejscu.",
        )
    }
    let guard = state.inner.lock().await;
    if guard.is_some() {
        return Err(gone().into());
    }
    let adopted = state.adopted.lock().expect("adopted").clone();
    let Some((hash, at)) = adopted else {
        return Err(gone().into());
    };
    // A file lock after the adoption means that the file may have been unlocked and used already.
    if at != state.locks.load(std::sync::atomic::Ordering::SeqCst) {
        *state.adopted.lock().expect("adopted") = None;
        return Err(gone().into());
    }
    let path = state.path.clone();
    let aside = tokio::task::spawn_blocking(move || {
        let same = matches!(sync::file_hash(&path), Ok(Some(current)) if current == hash);
        if !same {
            return Err(gone().to_string());
        }
        vault::set_aside(&path).map_err(err)
    })
    .await
    .map_err(err)??;
    *state.adopted.lock().expect("adopted") = None;
    crate::hwkey::clear(state);
    crate::mfa::clear(state);
    drop(guard);
    state.log("moved the adopted hosts file aside under a name ending with .rejected");
    Ok(aside.display().to_string())
}

/// The first unlock step: the master password. A file with a hardware key stays encrypted and waits
/// for the key (`NEEDS_KEY:`), a file with codes waits decrypted for the code (`NEEDS_TOTP:`).
pub(crate) async fn unlock_with(
    state: &AppState,
    password: Secret,
    key: Option<crate::hwkey::Key>,
) -> Result<(), String> {
    let locks = state.locks.load(std::sync::atomic::Ordering::SeqCst);
    unlock_from(state, password, key, locks).await
}

/// `unlock_with` from the remembered lock counter `locks` (separate for the tests).
async fn unlock_from(
    state: &AppState,
    password: Secret,
    key: Option<crate::hwkey::Key>,
    locks: u64,
) -> Result<(), String> {
    let path = state.path.clone();
    let opened = tokio::task::spawn_blocking(move || Vault::open_step::<Document>(path, &password))
        .await
        .map_err(err)?
        .map_err(|e| unlock_err(e, &state.path))?;
    // We store the result (also the key or code step) under the document lock and only when no file
    // lock came while Argon2 was being computed.
    let Some(mut inner) = unlock_guard(state, locks).await else {
        return Err(unlock_interrupted().into());
    };
    let (mut vault, doc) = match opened {
        Opened::Ready(vault, doc) => (vault, doc),
        Opened::NeedsKey(challenge) => {
            // The recovery code opens the file also where the program does not support keys.
            if key.is_none() && !challenge.has_recovery() {
                return Err(
                    lang::pick("This file is protected with a security key, and this version of the program does not support such keys on this system.", "Ten plik jest zabezpieczony kluczem sprzętowym, a ta wersja programu nie \
                     obsługuje kluczy sprzętowych na tym systemie.")
                        .into(),
                );
            }
            // The password cannot be checked yet: without the key's secret there is nothing to
            // decrypt with.
            let step = crate::hwkey::needs_key(key.as_deref(), challenge.has_recovery());
            crate::hwkey::begin(state, challenge);
            return Err(step);
        }
    };
    vault.set_backup_count(state.config.lock().expect("config").backup_count);
    // A file with an additional factor: the decrypted content waits for the code and is not yet
    // available to any command.
    if doc.mfa.totp.is_some() {
        crate::mfa::begin_second_step(state, Unlocked { vault, doc });
        return Err(crate::mfa::needs_totp().into());
    }
    *inner = Some(Unlocked { vault, doc });
    drop(inner);
    state.touch_activity();
    state.log("hosts file unlocked");
    Ok(())
}

#[tauri::command]
pub async fn unlock(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    password: Secret,
) -> Result<(), String> {
    let key = crate::hwkey::authenticator(&app, &state);
    unlock_with(&state, password, key).await
}

#[tauri::command]
pub async fn lock(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    lock_all(&app, &state, "hosts file locked").await;
    Ok(())
}

/// File lock from any place (command, tray): removes the key from memory, emits `vault-locked`, so
/// that the interface hides the tree and the tabs, and closes the sessions together with the trust
/// questions.
pub async fn lock_all(app: &tauri::AppHandle, state: &AppState, log: &str) {
    use tauri::Emitter;
    lock_and_close(state, || {
        state.log(log);
        let _ = app.emit("vault-locked", ());
    })
    .await;
}

/// `lock_all` with its log entry and event as `locked`, so that it can be checked without a window.
/// `locked` does not wait for the sessions: closing them takes seconds when a server stopped
/// answering, and until then the terminals would stay on the screen. A later event would also throw
/// a user who has unlocked the file in the meantime back to the unlock screen.
pub(crate) async fn lock_and_close(state: &AppState, locked: impl FnOnce()) {
    lock_document(state).await;
    locked();
    close_all_sessions(state).await;
}

/// The first part of `lock_all`: removes the key and the decrypted document from memory, without
/// closing the sessions.
async fn lock_document(state: &AppState) {
    // The order is deliberate: first the key in memory disappears, then the trust questions are
    // cancelled and the sessions closed. A connection that finishes after the maps are emptied will
    // already see a locked file. The lock counter changes under the document lock: an unlock in
    // progress will then drop its result (`unlock_guard`) instead of opening the file after this
    // lock.
    {
        let mut inner = state.inner.lock().await;
        state
            .locks
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *inner = None;
    }
    // A file waiting for the code or for the hardware key and unfinished factor changes disappear
    // too.
    crate::mfa::clear(state);
    crate::hwkey::clear(state);
    // The question about quitting the program is dropped together with the interface (`onLocked`),
    // so the next close request must ask again, not quit the program as a "second request".
    state
        .quit_pending
        .store(false, std::sync::atomic::Ordering::SeqCst);
}

/// Cancels the trust questions and closes all sessions without touching the file lock.
/// Sessions are first taken out of the maps and only then closed: session loops end because their
/// map entry is gone. SSH sessions close in parallel and with a time limit
/// (`sessions::close_live`), so a server that stopped receiving data does not hold up the file
/// lock. Returns the number of sessions closed.
pub async fn close_all_sessions(state: &AppState) -> usize {
    state.cancel_trust();
    // Sessions still being connected would be added after the maps are emptied: a program that is
    // quitting would sign in to a server, or start an RDP process the installer cannot replace.
    state.attempts.lock().expect("attempts").clear();
    // The key capture belongs to RDP sessions: it must disappear together with them (on Windows a
    // forgotten hook would stop the whole keyboard as long as the window is in the foreground).
    state.keys.release_all();
    // Started file uploads die together with the sessions: every session aborts its own before
    // disconnecting.
    let mut uploads = crate::upload::take_session_uploads(state, None);
    crate::download::cancel_all(state);
    let ssh: Vec<_> = state.sessions.lock().expect("sessions").drain().collect();
    let ftp: Vec<_> = state.ftp.lock().expect("ftp").drain().collect();
    // An upload started between the first take and the removal of the sessions.
    uploads.extend(crate::upload::take_session_uploads(state, None));
    let rdp: Vec<_> = state
        .rdp
        .lock()
        .expect("rdp")
        .drain()
        .map(|(_, c)| c)
        .collect();
    // Taking a VNC session out of the map ends its loop, which closes the client and the tunnel.
    let vnc: Vec<_> = state.vnc.lock().expect("vnc").drain().collect();
    state.vnc_flow.lock().expect("flow").clear();
    let count = ssh.len() + ftp.len() + rdp.len() + vnc.len();
    drop(vnc);
    for c in rdp {
        c.close();
    }
    let mut tasks: Vec<_> = ssh
        .into_iter()
        .map(|(id, l)| {
            let (own, rest) = std::mem::take(&mut uploads)
                .into_iter()
                .partition(|p| p.session() == id);
            uploads = rest;
            tokio::spawn(crate::sessions::close_live(l, own))
        })
        .collect();
    tasks.extend(ftp.into_iter().map(|(id, f)| {
        let (own, rest) = std::mem::take(&mut uploads)
            .into_iter()
            .partition(|p| p.session() == id);
        uploads = rest;
        tokio::spawn(async move {
            crate::ftp_sessions::close_ftp(f, own).await;
            None
        })
    }));
    for t in tasks {
        if let Ok(Some(msg)) = t.await {
            state.log(msg);
        }
    }
    count
}

/// A request to quit the program (closing the window or "Quit" in the tray). Without sessions or
/// without `confirm_quit` it quits right away. Before `app.exit` the sessions are closed
/// (`close_all_sessions`), because `app.exit` ends the process without destructors: uploads would
/// leave temporary files on the server. Otherwise it shows the window and emits `quit-requested`; a
/// second request while the question waits for an answer quits the program without asking (the
/// interface may not be responding). During the installation of a deb package the first request only
/// says that the program is about to restart.
pub async fn request_quit(app: tauri::AppHandle) {
    use std::sync::atomic::Ordering;
    use tauri::{Emitter, Manager};
    let state = app.state::<AppState>();
    if state.updates.holds_quit() {
        crate::present::show_main(&app, None);
        let _ = app.emit("quit-during-update", ());
        return;
    }
    let sessions = state.live_sessions();
    let confirm = sessions > 0
        && state
            .inner
            .lock()
            .await
            .as_ref()
            .is_some_and(|u| u.doc.settings.confirm_quit);
    if !confirm || state.quit_pending.swap(true, Ordering::SeqCst) {
        quit_now(&app, &state).await;
        return;
    }
    crate::present::show_main(&app, None);
    let _ = app.emit(
        "quit-requested",
        serde_json::json!({ "sessions": sessions }),
    );
    #[cfg(target_os = "linux")]
    crate::present::notify_quit_question(&app).await;
}

/// Closes the sessions, finishes the saves and the uploads to the sync folder and ends the program.
/// The window disappears at once, because a slow folder may hold the end back for a few seconds.
async fn quit_now(app: &tauri::AppHandle, state: &AppState) {
    prepare_quit(app, state).await;
    app.exit(0);
}

/// Everything that has to end before the process does (also before an update replaces its files).
pub async fn prepare_quit(app: &tauri::AppHandle, state: &AppState) {
    use tauri::Manager;
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.hide();
    }
    close_all_sessions(state).await;
    state.finish_work().await;
    // `app.exit` does not wait for download tasks: we remove their temporary files ourselves.
    ssh::remove_partial_downloads();
}

/// The interface's answer to the question about quitting the program.
#[tauri::command]
pub async fn answer_quit(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    quit: bool,
) -> Result<(), String> {
    if quit {
        quit_now(&app, &state).await;
    } else {
        state
            .quit_pending
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }
    Ok(())
}

/// The start of a page load in the main window. After a reload (F5, Ctrl+R, the WebView menu) the
/// new interface has no handles to the running sessions, so they would be orphaned. The file stays
/// unlocked. The first load at startup has no sessions and no side effects.
pub async fn reset_after_reload(state: &AppState) {
    use std::sync::atomic::Ordering;
    // First the counter, then the maps: a connection in progress sees the change after inserting
    // the session into the map.
    state.reloads.fetch_add(1, Ordering::SeqCst);
    state.quit_pending.store(false, Ordering::SeqCst);
    // The new interface does not remember that it was waiting for a code or a key: unlocking starts
    // from the password.
    crate::mfa::clear(state);
    crate::hwkey::clear(state);
    crate::updates::cancel(state);
    let closed = close_all_sessions(state).await;
    if closed > 0 {
        state.log(format!("interface reloaded: sessions closed ({closed})"));
    }
}

#[tauri::command]
pub async fn change_password(
    state: State<'_, AppState>,
    old: Secret,
    new: Secret,
) -> Result<(), String> {
    if new.chars().count() < 8 {
        return Err(lang::pick(
            "The new password must be at least 8 characters long.",
            "Nowe hasło musi mieć co najmniej 8 znaków.",
        )
        .into());
    }
    // Checking the old password with a separate opening of the file, so as not to trust the session
    // state alone. The password alone does not open a file with a hardware key: then we compare the
    // old password below with the key from memory, without asking for the hardware key.
    let path = state.path.clone();
    let probe = old.clone();
    let keyed = match tokio::task::spawn_blocking(move || {
        Vault::open::<Document>(path, &probe).map(|_| ())
    })
    .await
    .map_err(err)?
    {
        Ok(()) => false,
        Err(vault::Error::NeedsKey) => true,
        Err(e) => return Err(vault_err(e)),
    };
    let mut guard = state.inner.lock().await;
    let u = guard.as_mut().ok_or(lang::pick(
        "The hosts file is locked",
        "Plik z hostami jest zablokowany",
    ))?;
    if keyed && !tokio::task::block_in_place(|| u.vault.check_password(&old)).map_err(vault_err)? {
        return Err(vault_err(vault::Error::Decrypt));
    }
    let pre = state.sync_pre(&u.doc).await;
    // Argon2 (about 64 MiB) takes long to compute: `block_in_place` does not stop other tokio
    // tasks.
    state.extend_lineage(&mut u.doc);
    tokio::task::block_in_place(|| u.vault.change_password(&new, &u.doc)).map_err(vault_err)?;
    crate::maintenance::drop_old_bases(&state);
    let pre = state.enqueue_upload(pre);
    drop(guard);
    state.upload_saved(pre).await;
    state.log("master password changed");
    Ok(())
}

/// A change must not break the bastion chain of a host that worked before it (a cycle, an RDP
/// bastion, a bastion outside the tree). Hosts broken earlier do not block unrelated changes.
pub(crate) fn check_jumps(before: &model::Tree, after: &model::Tree) -> Result<(), String> {
    // One pass over each tree: an imported chain of thousands of bastions checked host by host
    // held the document lock for minutes.
    let was = before.jump_results();
    let now = after.jump_results();
    for h in &after.hosts {
        if was.get(&h.id).is_some_and(|r| r.is_err()) {
            continue;
        }
        if let Some(Err(e)) = now.get(&h.id) {
            return Err(lang::tr!(
                "The change breaks the bastion chain of host {}: {e}.",
                "Zmiana psuje łańcuch bastionów hosta {}: {e}.",
                h.name
            ));
        }
    }
    Ok(())
}

fn view(doc: &Document) -> DocView {
    DocView {
        folders: doc.tree.folders.iter().map(FolderView::from).collect(),
        hosts: doc.tree.hosts.iter().map(HostView::from).collect(),
        settings: Settings {
            unknown: Default::default(),
            ..doc.settings.clone()
        },
        trusted_count: doc.trusted_keys.len(),
        mfa: (&doc.mfa).into(),
        snippets: doc.snippets.clone(),
    }
}

#[tauri::command]
pub async fn get_doc(state: State<'_, AppState>) -> Result<DocView, String> {
    state.read(|d| Ok(view(d))).await
}

/// Trusted SSH host keys and RDP certificates for the list in Settings, in host order.
#[tauri::command]
pub async fn list_trusted_keys(state: State<'_, AppState>) -> Result<Vec<TrustedKey>, String> {
    state
        .read(|doc| {
            let mut keys = doc.trusted_keys.clone();
            keys.sort_by_key(|k| {
                (
                    k.host.to_ascii_lowercase(),
                    k.port,
                    k.protocol == Protocol::Rdp,
                    k.algorithm.clone(),
                )
            });
            Ok(keys)
        })
        .await
}

/// Removes the given trusted keys with one file save and returns the number removed. A key that is
/// no longer there (or has a different fingerprint than on the list) is skipped. Open sessions keep
/// working; the next connection to such a host asks about the key again.
#[tauri::command]
pub async fn remove_trusted_keys(
    state: State<'_, AppState>,
    keys: Vec<TrustedKey>,
) -> Result<usize, String> {
    let removed = state.mutate(|doc| Ok(doc.forget_trusted(&keys))).await?;
    if removed > 0 {
        state.log(format!("removed trusted keys and certificates: {removed}"));
    }
    Ok(removed)
}

/// Imports a key from the input outside the document lock (the key's KDF can be slow).
async fn prepare_input<T: Send + 'static>(
    mut input: T,
    fields: fn(&mut T) -> &mut FieldsIo,
) -> Result<(T, Option<StoredKey>), String> {
    let (input, imported) = tokio::task::spawn_blocking(move || {
        let r = fields(&mut input).prepare();
        (input, r)
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok((input, imported?))
}

/// Only the algorithm and the fingerprint go to the log, never the key text.
fn import_summary(key: Option<&StoredKey>) -> Option<(String, String)> {
    key.map(|k| (k.algorithm.clone(), k.fingerprint.clone()))
}

fn log_import(state: &AppState, key: Option<(String, String)>, what: &str, name: &str) {
    if let Some((algorithm, fingerprint)) = key {
        state.log(format!(
            "imported an SSH key ({algorithm} {fingerprint}) for {what} \"{name}\""
        ));
    }
}

#[tauri::command]
pub async fn save_folder(state: State<'_, AppState>, input: FolderInput) -> Result<Id, String> {
    if input.name.trim().is_empty() {
        return Err(lang::pick(
            "The folder name cannot be empty.",
            "Nazwa katalogu nie może być pusta.",
        )
        .into());
    }
    let (input, imported) = prepare_input(input, |i| &mut i.fields).await?;
    let name = input.name.trim().to_owned();
    let logged = import_summary(imported.as_ref());
    let key_path = input.fields.ssh_key_path.clone();
    let id = state
        .mutate(|doc| {
            let before = doc.tree.clone();
            let id = match input.id {
                Some(id) => {
                    let existing = doc
                        .tree
                        .folder(id)
                        .ok_or(lang::pick("No such folder", "Nie ma takiego katalogu"))?
                        .clone();
                    if existing.parent != input.parent {
                        doc.tree.move_folder(id, input.parent).map_err(err)?;
                    }
                    id
                }
                None => doc
                    .tree
                    .add_folder(input.name.trim(), input.parent)
                    .map_err(err)?,
            };
            let f = doc
                .tree
                .folders
                .iter_mut()
                .find(|f| f.id == id)
                .expect("exists");
            f.name = input.name.trim().to_owned();
            f.fields = input.fields.apply(&f.fields, imported);
            check_jumps(&before, &doc.tree)?;
            Ok(id)
        })
        .await?;
    crate::approvals::approve_key_path(&state, key_path.as_deref());
    log_import(&state, logged, "folder", &name);
    Ok(id)
}

#[tauri::command]
pub async fn save_host(state: State<'_, AppState>, input: HostInput) -> Result<Id, String> {
    save_host_in(&state, input).await
}

pub(crate) async fn save_host_in(state: &AppState, mut input: HostInput) -> Result<Id, String> {
    if input.name.trim().is_empty() || input.address.trim().is_empty() {
        return Err(lang::pick(
            "Host name and address are required.",
            "Nazwa i adres hosta są wymagane.",
        )
        .into());
    }
    // An IPv6 address pasted from a URL.
    input.address = model::bare_address(input.address.trim()).to_owned();
    // The RDP, FTP and VNC forms do not show the key section, so text pasted earlier (before the
    // protocol change) must not end up in the file as a hidden secret.
    if input.protocol != Protocol::Ssh {
        input.fields.ssh_key = None;
        input.fields.ssh_key_passphrase = None;
        // A hidden key path must not block the save with an error about an invisible field.
        input.fields.ssh_key_path = None;
        // The same goes for a hidden terminal type.
        input.fields.ssh_term = None;
        // And for a hidden terminal font size and the command after login.
        input.fields.terminal_font_size = None;
        input.fields.ssh_login_command = None;
    }
    // The saved key and the legacy algorithms would stay in the file with no way to see or remove
    // them. The CLI console of an RDP host still logs in with them.
    if matches!(input.protocol, Protocol::Vnc | Protocol::Ftp) {
        input.fields.clear_ssh_key = true;
        input.fields.ssh_legacy = None;
    }
    // Only the RDP form shows the port of the CLI console, so a wrong one saved by an earlier version
    // must not block the save of another host.
    if input.protocol != Protocol::Rdp && input.fields.cli_port == Some(0) {
        input.fields.cli_port = None;
    }
    // A bastion of an FTP host is refused when connecting; the form does not offer one.
    if input.protocol == Protocol::Ftp {
        input.fields.jump_host = None;
    }
    // Port forwards belong to SSH hosts only; the other forms do not show them, so a list kept from
    // before a protocol change is dropped.
    if input.protocol != Protocol::Ssh {
        input.forwards = Some(Vec::new());
    }
    if let Some(list) = &mut input.forwards {
        model::forward::normalize(list);
        model::forward::check(list).map_err(|e| e.to_string())?;
    }
    let (input, imported) = prepare_input(input, |i| &mut i.fields).await?;
    let name = input.name.trim().to_owned();
    let logged = import_summary(imported.as_ref());
    let key_path = input.fields.ssh_key_path.clone();
    let (id, entered, kept) = state
        .mutate(|doc| {
            let before = doc.tree.clone();
            // A copy of an existing host starts from its fields, so the saved password and key
            // carry over if the form does not change them (`FieldsIo::apply` keeps them from the
            // base fields).
            let copied = match (input.id, input.copy_from) {
                (None, Some(src)) => Some(
                    doc.tree
                        .host(src)
                        .ok_or(lang::pick(
                            "The host to copy from does not exist.",
                            "Nie ma hosta, z którego miała powstać kopia.",
                        ))?
                        .clone(),
                ),
                _ => None,
            };
            let id = match input.id {
                Some(id) => {
                    doc.tree
                        .host(id)
                        .ok_or(lang::pick("No such host", "Nie ma takiego hosta"))?;
                    doc.tree.move_host(id, input.folder).map_err(err)?;
                    id
                }
                None => doc
                    .tree
                    .add_host(
                        input.name.trim(),
                        input.address.as_str(),
                        input.protocol,
                        input.folder,
                    )
                    .map_err(err)?,
            };
            let h = doc
                .tree
                .hosts
                .iter_mut()
                .find(|h| h.id == id)
                .expect("exists");
            h.name = input.name.trim().to_owned();
            h.address = input.address;
            h.protocol = input.protocol;
            h.notes = input.notes;
            // What is new or changed was entered here, on this computer. The rest may have come with
            // a synchronization and the user may not even have looked at it: it stays approved only
            // if it was approved in the host the form was filled from. A forward written before
            // `normalize` changed is not new either.
            let mut entered = Vec::new();
            let mut kept = Vec::new();
            if let Some(list) = input.forwards {
                let source = copied
                    .as_ref()
                    .map_or((id, &h.forwards), |c| (c.id, &c.forwards));
                let mut normal = source.1.clone();
                model::forward::normalize(&mut normal);
                for f in &list {
                    match normal.iter().position(|n| n == f) {
                        Some(i) => kept.push((source.0, source.1[i].clone(), f.clone())),
                        None => entered.push(f.clone()),
                    }
                }
                h.forwards = list;
            }
            let base = copied.map_or_else(|| h.fields.clone(), |c| c.fields);
            h.fields = input.fields.apply(&base, imported);
            // A bastion must not lead to a cycle or break the chains of other hosts (e.g. changing
            // the bastion's protocol to RDP).
            doc.tree.jump_chain(id).map_err(err)?;
            check_jumps(&before, &doc.tree)?;
            Ok((id, entered, kept))
        })
        .await?;
    let approved = kept
        .iter()
        .filter(|(source, old, _)| !crate::approvals::forward_waits(state, *source, old))
        .map(|(_, _, new)| new);
    crate::approvals::approve_forwards(state, id, approved);
    crate::approvals::approve_forwards(state, id, &entered);
    crate::approvals::approve_key_path(state, key_path.as_deref());
    log_import(state, logged, "host", &name);
    Ok(id)
}

#[tauri::command]
pub async fn delete_folder(state: State<'_, AppState>, id: Id) -> Result<usize, String> {
    state
        .mutate(|doc| doc.tree.remove_folder(id).map(|h| h.len()).map_err(err))
        .await
}

#[tauri::command]
pub async fn delete_host(state: State<'_, AppState>, id: Id) -> Result<(), String> {
    state
        .mutate(|doc| doc.tree.remove_host(id).map(|_| ()).map_err(err))
        .await
}

#[tauri::command]
pub async fn move_host(
    state: State<'_, AppState>,
    id: Id,
    folder: Option<Id>,
) -> Result<(), String> {
    state
        .mutate(|doc| {
            let before = doc.tree.clone();
            doc.tree.move_host(id, folder).map_err(err)?;
            check_jumps(&before, &doc.tree)
        })
        .await
}

#[tauri::command]
pub async fn move_folder(
    state: State<'_, AppState>,
    id: Id,
    parent: Option<Id>,
) -> Result<(), String> {
    state
        .mutate(|doc| {
            let before = doc.tree.clone();
            doc.tree.move_folder(id, parent).map_err(err)?;
            check_jumps(&before, &doc.tree)
        })
        .await
}

/// Puts a host in `folder` (`None` = the top level) and sets the custom order of that folder's
/// hosts (`order`, the moved host included) in one save. Dragging in the tree in the custom order.
#[tauri::command]
pub async fn place_host(
    state: State<'_, AppState>,
    id: Id,
    folder: Option<Id>,
    order: Vec<Id>,
) -> Result<(), String> {
    state
        .mutate(|doc| {
            let before = doc.tree.clone();
            doc.tree.move_host(id, folder).map_err(err)?;
            doc.tree.order_hosts(folder, &order).map_err(err)?;
            check_jumps(&before, &doc.tree)
        })
        .await
}

/// Like `place_host`, for a folder among the subfolders of `parent`.
#[tauri::command]
pub async fn place_folder(
    state: State<'_, AppState>,
    id: Id,
    parent: Option<Id>,
    order: Vec<Id>,
) -> Result<(), String> {
    state
        .mutate(|doc| {
            let before = doc.tree.clone();
            doc.tree.move_folder(id, parent).map_err(err)?;
            doc.tree.order_folders(parent, &order).map_err(err)?;
            check_jumps(&before, &doc.tree)
        })
        .await
}

#[tauri::command]
pub async fn set_favorite(
    state: State<'_, AppState>,
    id: Id,
    favorite: bool,
) -> Result<(), String> {
    state
        .mutate(|doc| {
            doc.tree
                .hosts
                .iter_mut()
                .find(|h| h.id == id)
                .ok_or(lang::pick("No such host", "Nie ma takiego hosta"))?
                .favorite = favorite;
            Ok(())
        })
        .await
}

/// Adds a command snippet (`id` empty) or changes one; returns its identifier. The text does not
/// go to the diagnostic log.
#[tauri::command]
pub async fn save_snippet(state: State<'_, AppState>, input: SnippetInput) -> Result<Id, String> {
    state
        .mutate(|doc| {
            doc.save_snippet(input.id, &input.name, &input.text, input.enter)
                .map_err(err)
        })
        .await
}

#[tauri::command]
pub async fn delete_snippet(state: State<'_, AppState>, id: Id) -> Result<(), String> {
    state
        .mutate(|doc| doc.remove_snippet(id).map_err(err))
        .await
}

#[tauri::command]
pub async fn save_settings(state: State<'_, AppState>, settings: Settings) -> Result<(), String> {
    validate_settings(&settings)?;
    state
        .mutate(|doc| {
            // The interface does not know the fields of a newer version.
            let unknown = std::mem::take(&mut doc.settings.unknown);
            doc.settings = settings;
            doc.settings.unknown = unknown;
            Ok(())
        })
        .await
}

/// Checks the settings before saving: theme, terminal scheme, shortcuts and font size.
fn validate_settings(settings: &Settings) -> Result<(), String> {
    if !matches!(settings.theme.as_str(), "dark" | "light" | "system") {
        return Err(lang::pick("Unknown theme.", "Nieznany motyw.").into());
    }
    if !matches!(
        settings.terminal_scheme.as_str(),
        "default" | "gray" | "contrast" | "color"
    ) {
        return Err(lang::pick(
            "Unknown terminal color scheme.",
            "Nieznany schemat terminala.",
        )
        .into());
    }
    if settings.shortcuts.len() > 64
        || settings
            .shortcuts
            .iter()
            .any(|(k, v)| k.len() > 64 || v.len() > 64 || v.is_empty())
    {
        return Err(lang::pick(
            "Invalid keyboard shortcuts.",
            "Nieprawidłowe skróty klawiszowe.",
        )
        .into());
    }
    if !(9..=32).contains(&settings.terminal_font_size) {
        return Err(lang::pick(
            "The terminal font size must be a number from 9 to 32.",
            "Rozmiar czcionki terminala musi być liczbą od 9 do 32.",
        )
        .into());
    }
    if (settings.terminal_font == model::TerminalFont::Custom
        || !settings.terminal_font_custom.is_empty())
        && !model::valid_font_family(&settings.terminal_font_custom)
    {
        return Err(lang::pick(
            "The font name can have at most 64 characters, without quotes, backslashes, commas, semicolons, braces and angle brackets.",
            "Nazwa czcionki może mieć najwyżej 64 znaki, bez cudzysłowów, ukośników wstecznych, przecinków, średników, nawiasów klamrowych i ostrych.",
        )
        .into());
    }
    if !ssh::valid_term(&settings.ssh_term) {
        return Err(lang::pick("The default terminal type can have at most 64 characters: letters, digits and - _ . + (e.g. xterm-256color).", "Domyślny typ terminala może mieć najwyżej 64 znaki: litery, cyfry oraz - _ . + (np. xterm-256color).").into());
    }
    if settings.terminal_scrollback > 100_000 {
        return Err(lang::pick(
            "The scrollback history must be a number from 0 to 100000 lines.",
            "Historia przewijania musi być liczbą od 0 do 100000 wierszy.",
        )
        .into());
    }
    if settings.ssh_keepalive_secs > 3600 {
        return Err(lang::pick(
            "The SSH keepalive interval must be a number from 0 to 3600 seconds.",
            "Odstęp podtrzymywania połączenia SSH musi być liczbą od 0 do 3600 sekund.",
        )
        .into());
    }
    if settings.auto_lock_minutes > 1440 {
        return Err(lang::pick(
            "The auto-lock time must be a number from 0 to 1440 minutes.",
            "Czas automatycznej blokady musi być liczbą od 0 do 1440 minut.",
        )
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{Protocol, Tree};

    #[test]
    fn folder_change_that_creates_bastion_cycle_is_rejected() {
        let mut t = Tree::default();
        let fa = t.add_folder("A", None).unwrap();
        let fb = t.add_folder("B", None).unwrap();
        let a = t.add_host("a", "a", Protocol::Ssh, Some(fa)).unwrap();
        let b = t.add_host("b", "b", Protocol::Ssh, Some(fb)).unwrap();
        t.hosts
            .iter_mut()
            .find(|h| h.id == a)
            .unwrap()
            .fields
            .jump_host = Some(b);
        let before = t.clone();
        // A folder with bastion B gets bastion A: A -> B -> A.
        t.folders
            .iter_mut()
            .find(|f| f.id == fb)
            .unwrap()
            .fields
            .jump_host = Some(a);
        let e = check_jumps(&before, &t).unwrap_err();
        assert!(e.contains("cycle"), "{e}");
    }

    #[test]
    fn settings_validation_rejects_bad_values() {
        assert!(validate_settings(&Settings::default()).is_ok());

        let with_size = |terminal_font_size| Settings {
            terminal_font_size,
            ..Settings::default()
        };
        assert!(validate_settings(&with_size(8)).is_err());
        assert!(validate_settings(&with_size(33)).is_err());
        assert!(validate_settings(&with_size(9)).is_ok());
        assert!(validate_settings(&with_size(32)).is_ok());

        let with = |f: fn(&mut Settings)| {
            let mut s = Settings::default();
            f(&mut s);
            validate_settings(&s)
        };
        assert!(with(|s| s.terminal_scrollback = 100_001).is_err());
        assert!(with(|s| s.ssh_keepalive_secs = 3601).is_err());
        assert!(with(|s| s.auto_lock_minutes = 1441).is_err());
        assert!(with(|s| s.ssh_term = "x y".into()).is_err());
        assert!(with(|s| s.terminal_font = model::TerminalFont::Custom).is_err());
        assert!(with(|s| s.terminal_font_custom = "a, monospace".into()).is_err());
        assert!(
            with(|s| {
                s.terminal_font = model::TerminalFont::Custom;
                s.terminal_font_custom = "FiraCode Nerd Font".into();
            })
            .is_ok()
        );
        assert!(with(|s| s.terminal_scrollback = 0).is_ok());
        assert!(with(|s| s.terminal_scrollback = 100_000).is_ok());
        assert!(with(|s| s.ssh_keepalive_secs = 0).is_ok());
        assert!(with(|s| s.ssh_keepalive_secs = 3600).is_ok());
        assert!(with(|s| s.auto_lock_minutes = 0).is_ok());
        assert!(with(|s| s.auto_lock_minutes = 1440).is_ok());

        let unknown_theme = Settings {
            theme: "neon".into(),
            ..Settings::default()
        };
        assert!(validate_settings(&unknown_theme).is_err());

        let unknown_scheme = Settings {
            terminal_scheme: "unknown".into(),
            ..Settings::default()
        };
        assert!(validate_settings(&unknown_scheme).is_err());
        assert!(with(|s| s.terminal_scheme = "color".into()).is_ok());
    }

    #[tokio::test]
    async fn lock_during_unlock_discards_the_result() {
        use vault::{KdfParams, Vault};
        let dir = std::env::temp_dir().join(format!("mrm-unlock-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hosts.mrm");
        Vault::create(
            &path,
            "main-pass",
            KdfParams::FAST_FOR_TESTS,
            &Document::default(),
        )
        .unwrap();
        let state = AppState::new(path);
        // The unlock started before the file lock and finished after it.
        let started = state.locks.load(std::sync::atomic::Ordering::SeqCst);
        lock_document(&state).await;
        let e = unlock_from(&state, "main-pass".into(), None, started)
            .await
            .unwrap_err();
        assert_eq!(e, unlock_interrupted());
        assert!(state.inner.lock().await.is_none());
        assert!(state.pending_unlock.lock().unwrap().is_none());
        assert!(state.pending_key.lock().unwrap().is_none());
        // An unlock started after the lock works as usual.
        unlock_with(&state, "main-pass".into(), None).await.unwrap();
        assert!(state.inner.lock().await.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn adopt_takes_a_valid_file_only_when_none_exists() {
        use vault::{KdfParams, Vault};
        let dir = std::env::temp_dir().join(format!("mrm-adopt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // A file from "another computer"; the password is created during the test, it is not a
        // constant in the code.
        let source = dir.join("source.mrm");
        let secret = format!("{}-from-another-computer", std::process::id());
        drop(
            Vault::create(
                &source,
                &secret,
                KdfParams::FAST_FOR_TESTS,
                &Document::default(),
            )
            .unwrap(),
        );
        let data = std::fs::read(&source).unwrap();
        let path = dir.join("hosts.mrm");
        let state = AppState::new(path.clone());
        // Content that is not a hosts file does not reach the disk.
        let e = adopt_in(&state, b"something else".to_vec())
            .await
            .unwrap_err();
        assert!(e.contains("is not a hosts file"), "{e}");
        let e = adopt_in(&state, b"MRMX".to_vec()).await.unwrap_err();
        assert!(e.contains("hosts export file"), "{e}");
        // Without the password a truncation shows only in the header; the rest will be detected by
        // the unlock.
        let e = adopt_in(&state, data[..20].to_vec()).await.unwrap_err();
        assert!(e.contains("damaged"), "{e}");
        assert!(!path.exists());
        // A valid file is adopted byte for byte and waits locked.
        adopt_in(&state, data.clone()).await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), data);
        assert!(state.inner.lock().await.is_none());
        // It does not replace an existing file, neither before the unlock nor after it.
        let e = adopt_in(&state, data.clone()).await.unwrap_err();
        assert!(e.contains("already exists"), "{e}");
        // A freshly adopted file can be set aside (wrong file or unknown password) and chosen
        // again.
        let aside = discard_in(&state).await.unwrap();
        assert!(aside.contains(".rejected-"), "{aside}");
        assert!(!path.exists());
        assert_eq!(std::fs::read(&aside).unwrap(), data);
        assert!(
            discard_in(&state).await.is_err(),
            "there is nothing left to set aside"
        );
        adopt_in(&state, data.clone()).await.unwrap();
        // After an unlock and a lock the file is an ordinary hosts file: it stays in place.
        unlock_with(&state, secret.into(), None).await.unwrap();
        assert!(state.inner.lock().await.is_some());
        let e = adopt_in(&state, data).await.unwrap_err();
        assert!(e.contains("is unlocked"), "{e}");
        assert!(discard_in(&state).await.is_err());
        lock_document(&state).await;
        assert!(discard_in(&state).await.is_err());
        assert!(path.exists());
        assert!(state.adopted.lock().unwrap().is_none());
        // The log does not contain the file path.
        let diag = state.diag.lock().expect("diag");
        assert!(
            diag.iter()
                .any(|l| l.contains("adopted an existing hosts file"))
        );
        assert!(diag.iter().all(|l| !l.contains("hosts.mrm")));
        drop(diag);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn duplicated_host_keeps_secrets_unless_changed() {
        use crate::dto::{FieldsIo, HostInput};
        use crate::state::Unlocked;
        use vault::{KdfParams, Vault};
        let dir = std::env::temp_dir().join(format!("mrm-dup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hosts.mrm");
        let doc = Document::default();
        let vault = Vault::create(&path, "main-pass", KdfParams::FAST_FOR_TESTS, &doc).unwrap();
        let state = AppState::new(path);
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        let input = |copy_from: Option<Id>, fields: FieldsIo| HostInput {
            id: None,
            name: "copy".into(),
            address: "10.0.0.2".into(),
            protocol: Protocol::Ssh,
            folder: None,
            notes: String::new(),
            fields,
            copy_from,
            forwards: None,
        };
        async fn password(state: &AppState, id: Id) -> Option<Secret> {
            state
                .read(|d| Ok(d.tree.host(id).unwrap().fields.password.clone()))
                .await
                .unwrap()
        }
        let src = save_host_in(
            &state,
            HostInput {
                name: "source".into(),
                address: "10.0.0.1".into(),
                ..input(
                    None,
                    FieldsIo {
                        username: Some("admin".into()),
                        password: Some("hidden".into()),
                        ..FieldsIo::default()
                    },
                )
            },
        )
        .await
        .unwrap();
        // The copy form does not know the password: it arrives without it, and the copy gets it.
        let copy = save_host_in(
            &state,
            input(
                Some(src),
                FieldsIo {
                    username: Some("other".into()),
                    ..FieldsIo::default()
                },
            ),
        )
        .await
        .unwrap();
        assert_ne!(copy, src);
        assert_eq!(password(&state, copy).await.as_deref(), Some("hidden"));
        state
            .read(|d| {
                let c = d.tree.host(copy).unwrap();
                assert_eq!(c.fields.username.as_deref(), Some("other"));
                assert!(!c.favorite);
                Ok(())
            })
            .await
            .unwrap();
        // Removing and replacing the password in the copy form work as with an ordinary save.
        let cleared = save_host_in(
            &state,
            input(
                Some(src),
                FieldsIo {
                    clear_password: true,
                    ..FieldsIo::default()
                },
            ),
        )
        .await
        .unwrap();
        assert_eq!(password(&state, cleared).await, None);
        let replaced = save_host_in(
            &state,
            input(
                Some(src),
                FieldsIo {
                    password: Some("new-pass".into()),
                    ..FieldsIo::default()
                },
            ),
        )
        .await
        .unwrap();
        assert_eq!(
            password(&state, replaced).await.as_deref(),
            Some("new-pass")
        );
        // The source unchanged, a new host without a copy gets no one else's password, an unknown
        // source is an error.
        assert_eq!(password(&state, src).await.as_deref(), Some("hidden"));
        let plain = save_host_in(&state, input(None, FieldsIo::default()))
            .await
            .unwrap();
        assert_eq!(password(&state, plain).await, None);
        let e = save_host_in(&state, input(Some(Id::new_v4()), FieldsIo::default()))
            .await
            .unwrap_err();
        assert!(e.contains("copy from"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn port_forwards_are_checked_and_kept_for_ssh_only() {
        use crate::dto::{FieldsIo, HostInput};
        use crate::state::Unlocked;
        use model::forward::{Forward, ForwardKind};
        use vault::{KdfParams, Vault};
        let dir = std::env::temp_dir().join(format!("mrm-fwd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hosts.mrm");
        let doc = Document::default();
        let master = format!("main-{}", "secret");
        let vault = Vault::create(&path, &master, KdfParams::FAST_FOR_TESTS, &doc).unwrap();
        let state = AppState::new(path);
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        let socks = Forward {
            kind: ForwardKind::Dynamic,
            bind: String::new(),
            port: 1080,
            host: String::new(),
            host_port: 0,
            enabled: true,
        };
        let input = |id: Option<Id>, protocol: Protocol, forwards| HostInput {
            id,
            name: "gw".into(),
            address: "10.0.0.1".into(),
            protocol,
            folder: None,
            notes: String::new(),
            fields: FieldsIo::default(),
            copy_from: None,
            forwards,
        };
        async fn forwards(state: &AppState, id: Id) -> Vec<Forward> {
            state
                .read(move |d| Ok(d.tree.host(id).unwrap().forwards.clone()))
                .await
                .unwrap()
        }
        let id = save_host_in(
            &state,
            input(None, Protocol::Ssh, Some(vec![socks.clone()])),
        )
        .await
        .unwrap();
        let saved = forwards(&state, id).await;
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].bind, model::forward::DEFAULT_BIND);
        // A form that does not send the list keeps it.
        save_host_in(&state, input(Some(id), Protocol::Ssh, None))
            .await
            .unwrap();
        assert_eq!(forwards(&state, id).await, saved);
        // A wrong forward refuses the save and leaves the file as it was.
        let mut taken = socks.clone();
        taken.bind = "localhost".into();
        let mut twice = socks.clone();
        twice.bind = "localhost".into();
        let err = save_host_in(
            &state,
            input(Some(id), Protocol::Ssh, Some(vec![taken, twice])),
        )
        .await
        .unwrap_err();
        assert!(err.contains("forward 2"), "{err}");
        assert_eq!(forwards(&state, id).await, saved);
        // Another protocol drops them.
        save_host_in(&state, input(Some(id), Protocol::Rdp, None))
            .await
            .unwrap();
        assert!(forwards(&state, id).await.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_copied_forward_keeps_waiting_until_it_is_allowed() {
        use crate::approvals::{approve_forwards, forward_waits};
        use crate::dto::{FieldsIo, HostInput};
        use crate::state::Unlocked;
        use model::forward::{Forward, ForwardKind};
        use vault::{KdfParams, Vault};
        let dir = std::env::temp_dir().join(format!("mrm-copyfwd-{}", Id::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hosts.mrm");
        let mut doc = Document::default();
        let remote = |port, host: &str| Forward {
            kind: ForwardKind::Remote,
            bind: model::forward::DEFAULT_BIND.into(),
            port,
            host: host.into(),
            host_port: 22,
            enabled: true,
        };
        // A host that came with a synchronization; the second target is in an old form.
        let synced = vec![remote(8001, "srv"), remote(8002, "[::1]")];
        let src = doc
            .tree
            .add_host("gw", "10.0.0.1", Protocol::Ssh, None)
            .unwrap();
        doc.tree.hosts[0].forwards = synced.clone();
        let master = format!("main-{}", "copy");
        let vault = Vault::create(&path, &master, KdfParams::FAST_FOR_TESTS, &doc).unwrap();
        let state = AppState::new(path);
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        let save = |id, copy_from, address: &str, forwards| {
            let input = HostInput {
                id,
                name: "gw".into(),
                address: address.into(),
                protocol: Protocol::Ssh,
                folder: None,
                notes: String::new(),
                fields: FieldsIo::default(),
                copy_from,
                forwards: Some(forwards),
            };
            save_host_in(&state, input)
        };
        let waits = |id, port, host: &str| forward_waits(&state, id, &remote(port, host));

        let mut list = synced.clone();
        list.push(remote(8003, "new"));
        let copy = save(None, Some(src), "10.0.0.2", list.clone())
            .await
            .unwrap();
        assert!(waits(copy, 8001, "srv") && waits(copy, 8002, "::1"));
        assert!(!waits(copy, 8003, "new"), "entered in the form");
        // Saving the source without a change of its forwards allows nothing either.
        save(Some(src), None, " [::1] ", synced.clone())
            .await
            .unwrap();
        assert!(waits(src, 8001, "srv") && waits(src, 8002, "::1"));
        let address = |d: &Document| Ok(d.tree.host(src).unwrap().address.clone());
        assert_eq!(state.read(address).await.unwrap(), "::1");
        // What was allowed in the source is allowed in the copy.
        approve_forwards(&state, src, [&remote(8001, "srv")]);
        let copy = save(None, Some(src), "10.0.0.2", list).await.unwrap();
        assert!(!waits(copy, 8001, "srv") && waits(copy, 8002, "::1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn setting_defaults_match_ssh_crate() {
        let d = Settings::default();
        assert_eq!(d.ssh_term, ssh::DEFAULT_TERM);
        assert_eq!(
            u64::from(d.ssh_keepalive_secs),
            ssh::DEFAULT_KEEPALIVE.as_secs()
        );
    }

    #[tokio::test]
    async fn ssh_data_leaves_a_host_that_cannot_use_it() {
        use crate::dto::{FieldsIo, HostInput};
        use crate::state::Unlocked;
        use vault::{KdfParams, Vault};
        let dir = std::env::temp_dir().join(format!("mrm-sshdata-{}", Id::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hosts.mrm");
        let mut doc = Document::default();
        let id = doc
            .tree
            .add_host("gw", "10.0.0.1", Protocol::Ssh, None)
            .unwrap();
        let fields = &mut doc.tree.hosts[0].fields;
        fields.ssh_key = Some(StoredKey {
            openssh: "text".into(),
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:abc".into(),
        });
        // Saved by an earlier version; only the RDP form shows this port.
        fields.cli_port = Some(0);
        let master = format!("main-{}", "protocol");
        let vault = Vault::create(&path, &master, KdfParams::FAST_FOR_TESTS, &doc).unwrap();
        let state = AppState::new(path);
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        let save = |protocol, cli_port| {
            let input = HostInput {
                id: Some(id),
                name: "gw".into(),
                address: "10.0.0.1".into(),
                protocol,
                folder: None,
                notes: String::new(),
                fields: FieldsIo {
                    ssh_legacy: Some(true),
                    cli_port,
                    ..Default::default()
                },
                copy_from: None,
                forwards: None,
            };
            save_host_in(&state, input)
        };
        let saved = || async {
            let fields = |d: &Document| {
                let f = &d.tree.host(id).unwrap().fields;
                Ok((f.ssh_key.is_some(), f.ssh_legacy, f.cli_port))
            };
            state.read(fields).await.unwrap()
        };
        let e = save(Protocol::Rdp, Some(0)).await.unwrap_err();
        assert!(e.starts_with("The CLI console port"), "{e}");
        // The CLI console of an RDP host logs in with the key.
        save(Protocol::Rdp, Some(2222)).await.unwrap();
        assert_eq!(saved().await, (true, Some(true), Some(2222)));
        save(Protocol::Ssh, Some(0)).await.unwrap();
        assert_eq!(saved().await, (true, Some(true), None));
        save(Protocol::Vnc, None).await.unwrap();
        assert_eq!(saved().await, (false, None, None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn already_broken_host_does_not_block_unrelated_changes() {
        let mut t = Tree::default();
        let x = t.add_host("x", "x", Protocol::Ssh, None).unwrap();
        t.hosts[0].fields.jump_host = Some(uuid::Uuid::new_v4());
        let before = t.clone();
        t.add_host("y", "y", Protocol::Ssh, None).unwrap();
        assert!(t.jump_chain(x).is_err());
        assert!(check_jumps(&before, &t).is_ok());
    }
}
