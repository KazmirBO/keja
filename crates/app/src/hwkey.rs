//! FIDO2 hardware key when opening the hosts file: the unlock step with a key and adding, removing
//! and checking keys.
//!
//! Unlike a TOTP code (a gate in the program, see `mfa.rs`) the key is a part of the encryption: a
//! file with a key can be decrypted only with the master password together with the secret that the
//! key returns (`vault::KeyChallenge`). So after the password is given, `AppState::pending_key`
//! still holds the encrypted file, not its content. Every registered key opens the file on its own;
//! a second key is the only way to regain access after losing the first one.
//!
//! Key operations block until the touch, so they run in a blocking thread, without holding the
//! document lock. The PIN and the secrets must not be written to the log.

use std::sync::Arc;
use std::time::{Duration, Instant};

use fido::{Authenticator, PinEntry};
use model::Document;
use serde::Serialize;
use tauri::State;
use vault::{KeyChallenge, Vault};
use zeroize::{Zeroize, Zeroizing};

use crate::state::{AppState, Unlocked};

/// `unlock` error after which the interface asks for the key; after the colon the PIN mode (`app`,
/// `system`).
pub const NEEDS_KEY: &str = "NEEDS_KEY:";
fn locked() -> &'static str {
    lang::pick(
        "The hosts file is locked",
        "Plik z hostami jest zablokowany",
    )
}
fn unsupported() -> &'static str {
    lang::pick(
        "This version of the program does not support security keys on this system.",
        "Ta wersja programu nie obsługuje kluczy sprzętowych na tym systemie.",
    )
}
/// This long the file waits for the key after the password is given.
const PENDING_TTL: Duration = Duration::from_secs(5 * 60);
/// This much time there is to touch all the keys that stay after another one is removed.
const REMOVAL_TTL: Duration = Duration::from_secs(10 * 60);

pub type Key = Arc<dyn Authenticator>;
/// Tells the interface that the key has to be touched in a moment: the number of the touch and
/// their count.
pub type Progress = Arc<dyn Fn(u8, u8) + Send + Sync>;
type Pin = Option<Zeroizing<String>>;

/// A file with a hardware key after the password was given, waiting for the key.
pub struct PendingKey {
    challenge: Arc<KeyChallenge>,
    since: Instant,
}

/// A started key removal when others stay: the file will get a new salt, so every remaining key
/// must give the secret for it. The secrets wait here until all are collected.
pub struct Removal {
    target: Vec<u8>,
    /// The file's salt from the moment of starting: a change of the key list in the meantime
    /// invalidates the removal.
    base_salt: [u8; vault::KEY_SECRET_LEN],
    new_salt: [u8; vault::KEY_SECRET_LEN],
    collected: Vec<(Vec<u8>, Zeroizing<[u8; vault::KEY_SECRET_LEN]>)>,
    since: Instant,
}

/// Sets the file aside until the key is used (replaces the one set aside before).
pub fn begin(state: &AppState, challenge: KeyChallenge) {
    *state.pending_key.lock().expect("pending_key") = Some(PendingKey {
        challenge: Arc::new(challenge),
        since: Instant::now(),
    });
}

/// Drops the file waiting for the key and the unfinished removal (file lock, interface reload).
pub fn clear(state: &AppState) {
    *state.pending_key.lock().expect("pending_key") = None;
    *state.key_removal.lock().expect("key_removal") = None;
}

/// PIN mode in the form for the interface.
fn pin_mode(key: &dyn Authenticator) -> &'static str {
    match key.pin_entry() {
        PinEntry::App => "app",
        PinEntry::System => "system",
    }
}

/// `unlock` error for a file with a key.
pub fn needs_key(key: &dyn Authenticator) -> String {
    format!("{NEEDS_KEY}{}", pin_mode(key))
}

/// The hardware key of this system. Created on first use, because on Windows it needs the handle of
/// the main window; tests put a stand-in here.
pub fn authenticator(app: &tauri::AppHandle, state: &AppState) -> Option<Key> {
    let mut slot = state.authenticator.lock().expect("authenticator");
    if slot.is_none() {
        *slot = fido::platform(window_handle(app)).map(Arc::from);
    }
    slot.clone()
}

#[cfg(windows)]
pub fn window_handle(app: &tauri::AppHandle) -> Option<isize> {
    use tauri::Manager;
    let window = app.get_webview_window("main")?;
    window.hwnd().ok().map(|h| h.0 as isize)
}

#[cfg(not(windows))]
pub fn window_handle(_app: &tauri::AppHandle) -> Option<isize> {
    None
}

fn key_err(e: &fido::Error) -> String {
    use fido::Error as E;
    match e {
        E::NoDevice => lang::pick("No security key found. Insert the key and try again.", "Nie znaleziono klucza sprzętowego. Włóż klucz i spróbuj ponownie.").into(),
        E::ManyDevices => {
            lang::pick("More than one key is connected. Leave only the one you want to use.", "Podłączono więcej niż jeden klucz. Zostaw tylko ten, którego chcesz użyć.").into()
        }
        E::PinRequired => lang::pick("Enter the key PIN.", "Podaj PIN klucza.").into(),
        E::PinInvalid { retries: Some(n) } => {
            lang::tr!("Wrong key PIN. Attempts left: {n}.", "Nieprawidłowy PIN klucza. Pozostało prób: {n}.")
        }
        E::PinInvalid { retries: None } => lang::pick("Wrong key PIN.", "Nieprawidłowy PIN klucza.").into(),
        E::PinBlocked => {
            lang::pick("The key PIN is blocked after too many wrong attempts. The key has to be reset with the tool of its manufacturer.", "PIN klucza jest zablokowany po zbyt wielu błędnych próbach. Klucz trzeba \
                          zresetować narzędziem producenta.")
                .into()
        }
        E::PinAuthBlocked => lang::pick("The key paused PIN checking. Take it out, insert it again and try once more.", "Klucz wstrzymał sprawdzanie PIN-u. Wyjmij go, włóż ponownie \
                              i spróbuj jeszcze raz.")
            .into(),
        E::PinNotSet => lang::pick("This key has no PIN set. Set the key PIN in the system settings or with the tool of its manufacturer.", "Ten klucz nie ma ustawionego PIN-u. Ustaw PIN klucza w ustawieniach \
                         systemu albo narzędziem producenta.")
            .into(),
        E::NotRegistered => lang::pick("This key is not registered in this file.", "Ten klucz nie jest zarejestrowany w tym pliku.").into(),
        E::AlreadyRegistered => lang::pick("This key is already registered in this file.", "Ten klucz jest już zarejestrowany w tym pliku.").into(),
        E::Cancelled => lang::pick("The key operation was cancelled.", "Operacja na kluczu została anulowana.").into(),
        E::Timeout => lang::pick("The time to touch the key has passed. Try again.", "Minął czas na dotknięcie klucza. Spróbuj ponownie.").into(),
        E::Unsupported(why) => {
            lang::tr!("This key or system does not support the required feature ({why}).", "Ten klucz albo system nie obsługuje potrzebnej funkcji ({why}).")
        }
        E::Other(why) => lang::tr!("Security key error: {why}.", "Błąd klucza sprzętowego: {why}."),
    }
}

/// Runs a blocking key operation outside the event loop.
async fn with_key<T: Send + 'static>(
    key: &Key,
    f: impl FnOnce(&dyn Authenticator) -> Result<T, fido::Error> + Send + 'static,
) -> Result<T, String> {
    let key = key.clone();
    tokio::task::spawn_blocking(move || f(key.as_ref()))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| key_err(&e))
}

/// Reads the secret of one of the `credentials` and writes to the log how it went. A system window
/// that rejects the key ends like a cancelled one, so the log needs the code and the time.
async fn read_secret(
    state: &AppState,
    key: &Key,
    credentials: Vec<Vec<u8>>,
    salt: [u8; vault::KEY_SECRET_LEN],
    pin: Pin,
) -> Result<fido::Secret, String> {
    let step = format!(
        "reading the secret, keys in the file: {}",
        credentials.len()
    );
    logged(state, key, &step, move |k| {
        k.secret(&credentials, &salt, pin_str(&pin))
    })
    .await
}

/// Runs a key operation and writes its result to the log under the name `step`.
async fn logged<T: Send + 'static>(
    state: &AppState,
    key: &Key,
    step: &str,
    f: impl FnOnce(&dyn Authenticator) -> Result<T, fido::Error> + Send + 'static,
) -> Result<T, String> {
    let start = Instant::now();
    let answer = with_key(key, f).await;
    let outcome = match &answer {
        Ok(_) => "done",
        Err(e) => e.as_str(),
    };
    let details = match key.details() {
        d if d.is_empty() => d,
        d => format!(" ({d})"),
    };
    state.log(format!(
        "security key: {step}, after {:.1} s: {outcome}{details}",
        start.elapsed().as_secs_f32()
    ));
    answer
}

fn pin_str(pin: &Pin) -> Option<&str> {
    pin.as_ref().map(|p| p.as_str())
}

/// Reads the secret twice and requires the same result. The data key will be encrypted with the
/// secret, so a key that does not reproduce the secret would cut off access to the file.
fn read_twice(
    key: &dyn Authenticator,
    credentials: &[Vec<u8>],
    salt: &[u8; vault::KEY_SECRET_LEN],
    pin: Option<&str>,
    before_second: &dyn Fn(),
) -> Result<fido::Secret, fido::Error> {
    let first = key.secret(credentials, salt, pin)?;
    before_second();
    let second = key.secret(std::slice::from_ref(&first.credential), salt, pin)?;
    if first.credential != second.credential || *first.secret != *second.secret {
        return Err(fido::Error::Other(
            lang::pick(
                "the key returned two different secrets for the same salt",
                "klucz zwrócił dwa różne sekrety dla tej samej soli",
            )
            .into(),
        ));
    }
    Ok(first)
}

/// Drops the challenge set aside and the started key removal after their time is up. Both keep
/// waiting while a key operation is in progress (`key_op`), so as not to interrupt a touch.
pub fn expire(state: &AppState) {
    let Ok(_op) = state.key_op.try_lock() else {
        return;
    };
    {
        let mut slot = state.pending_key.lock().expect("pending_key");
        if slot
            .as_ref()
            .is_some_and(|p| p.since.elapsed() > PENDING_TTL)
        {
            *slot = None;
        }
    }
    let mut slot = state.key_removal.lock().expect("key_removal");
    if slot
        .as_ref()
        .is_some_and(|r| r.since.elapsed() > REMOVAL_TTL)
    {
        *slot = None;
    }
}

/// The second step of unlocking a file with a hardware key. The `KEY_BAD:` error allows another try
/// (another key, the PIN), `KEY_EXPIRED:` goes back to the master password.
pub(crate) async fn finish_unlock(state: &AppState, key: Key, pin: Pin) -> Result<(), String> {
    let locks = state.locks.load(std::sync::atomic::Ordering::SeqCst);
    let _op = state.key_op.lock().await;
    let challenge = {
        let mut slot = state.pending_key.lock().expect("pending_key");
        match slot.as_ref() {
            Some(p) if p.since.elapsed() <= PENDING_TTL => p.challenge.clone(),
            Some(_) => {
                *slot = None;
                return Err(
                    lang::pick("KEY_EXPIRED:The time to use the key has passed. Enter the master password again.", "KEY_EXPIRED:Minął czas na użycie klucza. Podaj hasło główne ponownie.").into(),
                );
            }
            None => {
                return Err(
                    lang::pick("KEY_EXPIRED:Enter the master password first. The key step expired or unlocking was interrupted.", "KEY_EXPIRED:Najpierw podaj hasło główne. Krok klucza wygasł albo odblokowanie przerwano.")
                        .into(),
                );
            }
        }
    };
    let credentials: Vec<Vec<u8>> = challenge.keys().into_iter().map(|k| k.credential).collect();
    let salt = challenge.salt();
    let answer = read_secret(state, &key, credentials, salt, pin)
        .await
        .map_err(|e| format!("KEY_BAD:{e}"))?;
    let opened = challenge.finish::<Document>(&answer.credential, &answer.secret);
    // A file lock or an interface reload while waiting for the touch abandons the unlock: the
    // result must not open the file then. The block releases the lock before the `await` below.
    let (mut vault, doc) = {
        let mut slot = state.pending_key.lock().expect("pending_key");
        if !slot
            .as_ref()
            .is_some_and(|p| Arc::ptr_eq(&p.challenge, &challenge))
        {
            return Err(lang::pick(
                "KEY_EXPIRED:Unlocking was interrupted. Enter the master password again.",
                "KEY_EXPIRED:Odblokowanie przerwano. Podaj hasło główne ponownie.",
            )
            .into());
        }
        match opened {
            Ok(v) => {
                *slot = None;
                v
            }
            Err(vault::Error::KeyRejected) => {
                state.log("unlock: the security key does not match the file");
                return Err(lang::pick(
                    "KEY_BAD:This key answered, but its secret does not match the file.",
                    "KEY_BAD:Ten klucz odpowiedział, ale jego sekret nie pasuje do pliku.",
                )
                .into());
            }
            Err(e) => {
                // The password cannot be checked without the key, so a wrong password shows only
                // here.
                *slot = None;
                return Err(format!(
                    "KEY_EXPIRED:{}",
                    crate::commands::unlock_err(e, &state.path)
                ));
            }
        }
    };
    vault.set_backup_count(state.config.lock().expect("config").backup_count);
    // A file lock between the challenge check and this place also drops the result.
    let Some(mut inner) = crate::commands::unlock_guard(state, locks).await else {
        return Err(lang::pick(
            "KEY_EXPIRED:Unlocking was interrupted. Enter the master password again.",
            "KEY_EXPIRED:Odblokowanie przerwano. Podaj hasło główne ponownie.",
        )
        .into());
    };
    if doc.mfa.totp.is_some() {
        crate::mfa::begin_second_step(state, Unlocked { vault, doc });
        return Err(crate::mfa::needs_totp().into());
    }
    *inner = Some(Unlocked { vault, doc });
    drop(inner);
    state.touch_activity();
    state.log("hosts file unlocked (password and security key)");
    Ok(())
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct KeyView {
    /// Credential identifier in hex; used only to point at the key when removing.
    pub id: String,
    pub name: String,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct RemovalView {
    pub id: String,
    /// Names of the keys that still have to be touched to finish the removal.
    pub waiting: Vec<String>,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct KeyStatus {
    /// Whether the program supports hardware keys on this system.
    pub available: bool,
    /// Who asks for the PIN: `app` (a field in the program) or `system` (a system window).
    pub pin: Option<&'static str>,
    pub max: usize,
    pub keys: Vec<KeyView>,
    pub removal: Option<RemovalView>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

pub(crate) async fn status(state: &AppState, key: Option<&Key>) -> Result<KeyStatus, String> {
    let guard = state.inner.lock().await;
    let u = guard.as_ref().ok_or(locked())?;
    let keys = u.vault.keys();
    let removal = state
        .key_removal
        .lock()
        .expect("key_removal")
        .as_ref()
        .filter(|r| r.since.elapsed() <= REMOVAL_TTL && u.vault.key_salt() == Some(r.base_salt))
        .map(|r| RemovalView {
            id: hex(&r.target),
            waiting: keys
                .iter()
                .filter(|k| {
                    k.credential != r.target && !r.collected.iter().any(|(c, _)| *c == k.credential)
                })
                .map(|k| k.name.clone())
                .collect(),
        });
    Ok(KeyStatus {
        available: key.is_some(),
        pin: key.map(|k| pin_mode(k.as_ref())),
        max: vault::MAX_KEYS,
        keys: keys
            .into_iter()
            .map(|k| KeyView {
                id: hex(&k.credential),
                name: k.name,
            })
            .collect(),
        removal,
    })
}

fn save_err(e: vault::Error) -> String {
    lang::tr!(
        "Could not save the key change: {e}.",
        "Nie udało się zapisać zmiany kluczy: {e}."
    )
}

/// Registers a key: the credential on the key, reading the secret twice and saving the file. The
/// key has to be touched three times.
pub(crate) async fn add(
    state: &AppState,
    key: Key,
    pin: Pin,
    name: &str,
    progress: Progress,
) -> Result<KeyStatus, String> {
    let _op = state.key_op.lock().await;
    let name = name.trim().to_owned();
    if name.is_empty() || name.len() > vault::MAX_KEY_NAME || name.chars().any(char::is_control) {
        return Err(lang::pick(
            "Enter a key name (at most 64 bytes).",
            "Podaj nazwę klucza (najwyżej 64 bajty).",
        )
        .into());
    }
    let (existing, salt) = {
        let guard = state.inner.lock().await;
        let u = guard.as_ref().ok_or(locked())?;
        let keys = u.vault.keys();
        if keys.len() >= vault::MAX_KEYS {
            return Err(lang::tr!(
                "The file already has {} keys, which is the most it supports.",
                "Plik ma już {} klucze, czyli tyle, ile najwyżej obsługuje.",
                vault::MAX_KEYS
            ));
        }
        if keys.iter().any(|k| k.name == name) {
            return Err(lang::pick(
                "A key with this name already exists.",
                "Klucz o tej nazwie już istnieje.",
            )
            .into());
        }
        let salt = match u.vault.key_salt() {
            Some(salt) => salt,
            None => Vault::new_key_salt().map_err(|e| e.to_string())?,
        };
        let existing: Vec<Vec<u8>> = keys.into_iter().map(|k| k.credential).collect();
        (existing, salt)
    };
    // Two steps, so that the log says which of them failed.
    progress(1, 3);
    let step = format!("registering, keys in the file: {}", existing.len());
    let register_pin = pin.clone();
    let credential = logged(state, &key, &step, move |k| {
        k.register(pin_str(&register_pin), &existing)
    })
    .await?;
    progress(2, 3);
    let step = "reading the secret of the new credential twice";
    let answer = logged(state, &key, step, move |k| {
        read_twice(k, &[credential], &salt, pin_str(&pin), &|| progress(3, 3))
    })
    .await?;
    let pre = {
        let mut guard = state.inner.lock().await;
        let u = guard.as_mut().ok_or(locked())?;
        let pre = state.sync_pre().await;
        state.extend_lineage(&mut u.doc);
        u.vault
            .add_key(&u.doc, &name, &answer.credential, &salt, &answer.secret)
            .map_err(save_err)?;
        crate::maintenance::drop_old_bases(state);
        pre
    };
    // Upload after the document lock is released, as in `AppState::mutate`.
    state.upload_saved(pre).await;
    // An abandoned removal counted the secrets for the key list from before this change.
    *state.key_removal.lock().expect("key_removal") = None;
    state.log("security key added to the hosts file");
    status(state, Some(&key)).await
}

/// Saves the file without the key `target`. The format version goes back to the ordinary one when,
/// after the last key is removed, the document no longer requires any additional factor. The caller
/// checks the sync state before saving (`sync_pre`) and uploads the file after releasing the
/// document lock.
fn write_removal(
    state: &AppState,
    u: &mut Unlocked,
    target: &[u8],
    new_salt: &[u8; vault::KEY_SECRET_LEN],
    remaining: &[(Vec<u8>, [u8; vault::KEY_SECRET_LEN])],
) -> Result<(), String> {
    let was_protected = u.vault.protected();
    u.vault.set_protected(!u.doc.mfa.is_empty());
    state.extend_lineage(&mut u.doc);
    if let Err(e) = u.vault.remove_key(&u.doc, target, new_salt, remaining) {
        u.vault.set_protected(was_protected);
        return Err(save_err(e));
    }
    crate::maintenance::drop_old_bases(state);
    Ok(())
}

/// Removes a key. The last key has to be touched for that (turning the factor off requires having
/// it). When other keys stay, each of them has to be touched twice: the file gets a new data key
/// and a new salt, and a call collects the secret of one key at a time. A result with `removal`
/// means that the command has to be called again with the next key.
pub(crate) async fn remove(
    state: &AppState,
    key: Key,
    id: &str,
    pin: Pin,
    progress: Progress,
) -> Result<KeyStatus, String> {
    let _op = state.key_op.lock().await;
    let target = unhex(id).ok_or(lang::pick(
        "Invalid key identifier.",
        "Nieprawidłowy identyfikator klucza.",
    ))?;
    let (keys, salt) = {
        let guard = state.inner.lock().await;
        let u = guard.as_ref().ok_or(locked())?;
        (u.vault.keys(), u.vault.key_salt())
    };
    let salt = salt.ok_or(lang::pick(
        "The file has no security keys.",
        "Plik nie ma kluczy sprzętowych.",
    ))?;
    if !keys.iter().any(|k| k.credential == target) {
        return Err(lang::pick("No such key.", "Nie ma takiego klucza.").into());
    }
    let remaining: Vec<Vec<u8>> = keys
        .iter()
        .filter(|k| k.credential != target)
        .map(|k| k.credential.clone())
        .collect();

    if remaining.is_empty() {
        let wanted = target.clone();
        let answer = with_key(&key, move |k| {
            progress(1, 1);
            k.secret(&[wanted], &salt, pin_str(&pin))
        })
        .await?;
        let mut guard = state.inner.lock().await;
        let u = guard.as_mut().ok_or(locked())?;
        if !u.vault.key_matches(&answer.credential, &answer.secret) {
            return Err(lang::pick(
                "This key does not match the file.",
                "Ten klucz nie pasuje do pliku.",
            )
            .into());
        }
        let unused = Vault::new_key_salt().map_err(|e| e.to_string())?;
        let pre = state.sync_pre().await;
        write_removal(state, u, &target, &unused, &[])?;
        drop(guard);
        state.upload_saved(pre).await;
        *state.key_removal.lock().expect("key_removal") = None;
        state.log("last security key removed: the master password opens the file");
        return status(state, Some(&key)).await;
    }

    let (new_salt, needed) = {
        let mut slot = state.key_removal.lock().expect("key_removal");
        let current = slot.as_ref().is_some_and(|r| {
            r.target == target && r.base_salt == salt && r.since.elapsed() <= REMOVAL_TTL
        });
        if !current {
            *slot = Some(Removal {
                target: target.clone(),
                base_salt: salt,
                new_salt: Vault::new_key_salt().map_err(|e| e.to_string())?,
                collected: Vec::new(),
                since: Instant::now(),
            });
        }
        let r = slot.as_ref().expect("set above");
        let needed: Vec<Vec<u8>> = remaining
            .iter()
            .filter(|c| !r.collected.iter().any(|(d, _)| d == *c))
            .cloned()
            .collect();
        (r.new_salt, needed)
    };
    let answer = with_key(&key, move |k| {
        progress(1, 2);
        read_twice(k, &needed, &new_salt, pin_str(&pin), &|| progress(2, 2))
    })
    .await?;
    let complete = {
        let mut slot = state.key_removal.lock().expect("key_removal");
        let Some(r) = slot
            .as_mut()
            .filter(|r| r.target == target && r.new_salt == new_salt)
        else {
            return Err(lang::pick(
                "Key removal was interrupted. Start again.",
                "Usuwanie klucza przerwano. Zacznij od nowa.",
            )
            .into());
        };
        if !r.collected.iter().any(|(c, _)| *c == answer.credential) {
            r.collected.push((answer.credential, answer.secret));
        }
        let all = remaining
            .iter()
            .all(|c| r.collected.iter().any(|(d, _)| d == c));
        if all { slot.take() } else { None }
    };
    if let Some(removal) = complete {
        let mut secrets: Vec<(Vec<u8>, [u8; vault::KEY_SECRET_LEN])> = removal
            .collected
            .iter()
            .map(|(c, s)| (c.clone(), **s))
            .collect();
        let written = async {
            let mut guard = state.inner.lock().await;
            let u = guard.as_mut().ok_or(locked())?;
            if u.vault.key_salt() != Some(salt) {
                return Err(lang::pick(
                    "The list of keys changed meanwhile. Start again.",
                    "Lista kluczy zmieniła się w trakcie. Zacznij od nowa.",
                )
                .to_string());
            }
            let pre = state.sync_pre().await;
            write_removal(state, u, &target, &new_salt, &secrets).map(|()| pre)
        }
        .await;
        for (_, s) in &mut secrets {
            s.zeroize();
        }
        state.upload_saved(written?).await;
        state.log("security key removed from the hosts file");
    }
    status(state, Some(&key)).await
}

/// Checks whether the connected key opens this file, without changing anything. Used to confirm
/// that a key registered on another system works here too.
pub(crate) async fn check(state: &AppState, key: Key, pin: Pin) -> Result<String, String> {
    let _op = state.key_op.lock().await;
    let (keys, salt) = {
        let guard = state.inner.lock().await;
        let u = guard.as_ref().ok_or(locked())?;
        (u.vault.keys(), u.vault.key_salt())
    };
    let salt = salt.ok_or(lang::pick(
        "The file has no security keys.",
        "Plik nie ma kluczy sprzętowych.",
    ))?;
    let credentials: Vec<Vec<u8>> = keys.iter().map(|k| k.credential.clone()).collect();
    let answer = read_secret(state, &key, credentials, salt, pin).await?;
    let guard = state.inner.lock().await;
    let u = guard.as_ref().ok_or(locked())?;
    if !u.vault.key_matches(&answer.credential, &answer.secret) {
        state.log("security key check: the secret does not match the file");
        return Err(
            lang::pick("The key answered, but its secret does not match the file. If the key was registered on another system, this means the systems disagree: report it.", "Klucz odpowiedział, ale jego sekret nie pasuje do pliku. Jeśli klucz był \
             rejestrowany na innym systemie, oznacza to niezgodność między systemami: zgłoś to.")
                .into(),
        );
    }
    state.log("security key check: the key matches the file");
    Ok(keys
        .into_iter()
        .find(|k| k.credential == answer.credential)
        .map(|k| k.name)
        .unwrap_or_default())
}

fn progress_events(app: &tauri::AppHandle) -> Progress {
    use tauri::Emitter;
    let app = app.clone();
    Arc::new(move |step, of| {
        let _ = app.emit("key-touch", serde_json::json!({ "step": step, "of": of }));
    })
}

fn pin_arg(pin: Option<String>) -> Pin {
    pin.map(Zeroizing::new)
}

fn platform_key(app: &tauri::AppHandle, state: &AppState) -> Result<Key, String> {
    authenticator(app, state).ok_or_else(|| unsupported().to_string())
}

/// The second step of unlocking a file that requires a hardware key.
#[tauri::command]
pub async fn unlock_key(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    pin: Option<String>,
) -> Result<(), String> {
    let key = platform_key(&app, &state)?;
    finish_unlock(&state, key, pin_arg(pin)).await
}

#[tauri::command]
pub async fn key_status(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<KeyStatus, String> {
    let key = authenticator(&app, &state);
    status(&state, key.as_ref()).await
}

#[tauri::command]
pub async fn key_add(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    pin: Option<String>,
    name: String,
) -> Result<KeyStatus, String> {
    let key = platform_key(&app, &state)?;
    add(&state, key, pin_arg(pin), &name, progress_events(&app)).await
}

#[tauri::command]
pub async fn key_remove(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    id: String,
    pin: Option<String>,
) -> Result<KeyStatus, String> {
    let key = platform_key(&app, &state)?;
    remove(&state, key, &id, pin_arg(pin), progress_events(&app)).await
}

/// Abandons a started key removal.
#[tauri::command]
pub async fn key_remove_cancel(state: State<'_, AppState>) -> Result<(), String> {
    *state.key_removal.lock().expect("key_removal") = None;
    Ok(())
}

/// Checks the connected key and returns the name under which it is registered.
#[tauri::command]
pub async fn key_check(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    pin: Option<String>,
) -> Result<String, String> {
    let key = platform_key(&app, &state)?;
    check(&state, key, pin_arg(pin)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use fido::soft::SoftKey;
    use model::mfa::{self, Totp};
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use vault::KdfParams;

    const PASS: &str = "main-pass";
    const NOW: u64 = 1_800_000_000;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mrm-hwkey-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    async fn unlocked_state(dir: &Path) -> AppState {
        let path = dir.join("hosts.mrm");
        let doc = Document::default();
        let vault = Vault::create(&path, PASS, KdfParams::FAST_FOR_TESTS, &doc).unwrap();
        let state = AppState::new(path);
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        state
    }

    fn soft(seed: u8) -> (Arc<SoftKey>, Key) {
        let k = Arc::new(SoftKey::new(seed, "1234"));
        (k.clone(), k as Key)
    }

    fn pin(p: &str) -> Pin {
        Some(Zeroizing::new(p.to_owned()))
    }

    fn quiet() -> Progress {
        Arc::new(|_, _| {})
    }

    async fn lock(state: &AppState) {
        *state.inner.lock().await = None;
        clear(state);
    }

    async fn is_unlocked(state: &AppState) -> bool {
        state.inner.lock().await.is_some()
    }

    fn version(state: &AppState) -> u8 {
        std::fs::read(&state.path).unwrap()[4]
    }

    fn names(status: &KeyStatus) -> Vec<&str> {
        status.keys.iter().map(|k| k.name.as_str()).collect()
    }

    #[tokio::test]
    async fn key_is_needed_together_with_password() {
        let d = dir("unlock");
        let state = unlocked_state(&d).await;
        let (a_dev, a) = soft(1);
        let (_, b) = soft(2);
        let empty = status(&state, Some(&a)).await.unwrap();
        assert!(empty.available && empty.keys.is_empty() && empty.removal.is_none());
        assert_eq!((empty.pin, empty.max), (Some("app"), vault::MAX_KEYS));
        assert!(!status(&state, None).await.unwrap().available);

        // A bad name and a bad PIN change nothing.
        let e = add(&state, a.clone(), pin("1234"), "  ", quiet())
            .await
            .unwrap_err();
        assert!(e.contains("key name"), "{e}");
        let e = add(&state, a.clone(), pin("0000"), "Blue", quiet())
            .await
            .unwrap_err();
        assert!(e.contains("Attempts left: 7"), "{e}");
        let entry = state.diag.lock().unwrap().back().cloned().unwrap();
        assert!(
            entry.contains("registering, keys in the file: 0") && !entry.contains("done"),
            "{entry}"
        );
        let e = add(&state, a.clone(), None, "Blue", quiet())
            .await
            .unwrap_err();
        assert!(e.contains("Enter the key PIN"), "{e}");
        assert_eq!(version(&state), vault::FORMAT_VERSION);

        // Registration: three touches, reported in order.
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = seen.clone();
        let progress: Progress =
            Arc::new(move |step, of| recorder.lock().unwrap().push((step, of)));
        let after = add(&state, a.clone(), pin("1234"), " Blue ", progress)
            .await
            .unwrap();
        assert_eq!(names(&after), ["Blue"]);
        assert_eq!(*seen.lock().unwrap(), [(1, 3), (2, 3), (3, 3)]);
        assert_eq!(a_dev.touches(), 3);
        assert_eq!(version(&state), vault::FORMAT_PROTECTED);
        assert_eq!(check(&state, a.clone(), pin("1234")).await.unwrap(), "Blue");
        // An ordinary document save keeps the key.
        state
            .mutate(|doc| {
                doc.settings.confirm_quit = !doc.settings.confirm_quit;
                Ok(())
            })
            .await
            .unwrap();
        lock(&state).await;

        // The key without the password gives nothing, and the password alone does not unlock.
        let e = finish_unlock(&state, a.clone(), pin("1234"))
            .await
            .unwrap_err();
        assert!(e.starts_with("KEY_EXPIRED:") && e.contains("first"), "{e}");
        let e = crate::commands::unlock_with(&state, PASS.into(), None)
            .await
            .unwrap_err();
        assert!(e.contains("does not support"), "{e}");
        let e = crate::commands::unlock_with(&state, PASS.into(), Some(a.clone()))
            .await
            .unwrap_err();
        assert_eq!(e, "NEEDS_KEY:app");
        assert!(!is_unlocked(&state).await);
        // Errors after which one can keep trying: a wrong PIN, no key, someone else's key.
        let e = finish_unlock(&state, a.clone(), pin("9999"))
            .await
            .unwrap_err();
        assert!(e.starts_with("KEY_BAD:") && e.contains("PIN"), "{e}");
        a_dev.set_present(false);
        let e = finish_unlock(&state, a.clone(), pin("1234"))
            .await
            .unwrap_err();
        assert!(
            e.starts_with("KEY_BAD:") && e.contains("No security key found"),
            "{e}"
        );
        a_dev.set_present(true);
        let e = finish_unlock(&state, b.clone(), pin("1234"))
            .await
            .unwrap_err();
        assert!(
            e.starts_with("KEY_BAD:") && e.contains("is not registered"),
            "{e}"
        );
        assert!(!is_unlocked(&state).await);
        let entry = state.diag.lock().unwrap().back().cloned().unwrap();
        assert!(
            entry.contains("keys in the file: 1") && entry.contains("is not registered"),
            "{entry}"
        );
        finish_unlock(&state, a.clone(), pin("1234")).await.unwrap();
        assert!(is_unlocked(&state).await);
        assert_eq!(names(&status(&state, Some(&a)).await.unwrap()), ["Blue"]);

        // A wrong password shows only after the key is used and goes back to the password step.
        lock(&state).await;
        let e = crate::commands::unlock_with(&state, "wrong-pass".into(), Some(a.clone()))
            .await
            .unwrap_err();
        assert_eq!(e, "NEEDS_KEY:app");
        let e = finish_unlock(&state, a.clone(), pin("1234"))
            .await
            .unwrap_err();
        assert!(
            e.starts_with("KEY_EXPIRED:") && e.contains("Wrong master password"),
            "{e}"
        );
        let e = finish_unlock(&state, a.clone(), pin("1234"))
            .await
            .unwrap_err();
        assert!(e.contains("first"), "{e}");
        // A file lock drops the file waiting for the key.
        crate::commands::unlock_with(&state, PASS.into(), Some(a.clone()))
            .await
            .unwrap_err();
        clear(&state);
        let e = finish_unlock(&state, a.clone(), pin("1234"))
            .await
            .unwrap_err();
        assert!(e.contains("first"), "{e}");
        assert!(!is_unlocked(&state).await);
    }

    #[tokio::test]
    async fn expire_drops_stale_removal_only_when_no_key_operation_runs() {
        let d = dir("expiry");
        let state = unlocked_state(&d).await;
        let old = Instant::now() - REMOVAL_TTL - Duration::from_secs(1);
        let stale = || Removal {
            target: vec![1],
            base_salt: [0; vault::KEY_SECRET_LEN],
            new_salt: [1; vault::KEY_SECRET_LEN],
            collected: Vec::new(),
            since: old,
        };
        // A key operation is in progress (e.g. waiting for a touch): the removal keeps waiting.
        *state.key_removal.lock().unwrap() = Some(stale());
        {
            let _op = state.key_op.lock().await;
            expire(&state);
            assert!(state.key_removal.lock().unwrap().is_some());
        }
        // Without an operation an expired removal disappears, and a fresh one stays.
        expire(&state);
        assert!(state.key_removal.lock().unwrap().is_none());
        *state.key_removal.lock().unwrap() = Some(Removal {
            since: Instant::now(),
            ..stale()
        });
        expire(&state);
        assert!(state.key_removal.lock().unwrap().is_some());
    }

    #[tokio::test]
    async fn several_keys_and_removal() {
        let d = dir("remove");
        let state = unlocked_state(&d).await;
        let (a_dev, a) = soft(1);
        let (b_dev, b) = soft(2);
        let (c_dev, c) = soft(3);
        add(&state, a.clone(), pin("1234"), "A", quiet())
            .await
            .unwrap();
        // The same key a second time and the same name are rejected.
        let e = add(&state, a.clone(), pin("1234"), "A2", quiet())
            .await
            .unwrap_err();
        assert!(e.contains("already registered"), "{e}");
        let e = add(&state, b.clone(), pin("1234"), "A", quiet())
            .await
            .unwrap_err();
        assert!(e.contains("with this name"), "{e}");
        add(&state, b.clone(), pin("1234"), "B", quiet())
            .await
            .unwrap();
        let three = add(&state, c.clone(), pin("1234"), "C", quiet())
            .await
            .unwrap();
        assert_eq!(names(&three), ["A", "B", "C"]);
        assert_eq!(check(&state, b.clone(), pin("1234")).await.unwrap(), "B");
        let id_of = |status: &KeyStatus, name: &str| {
            status
                .keys
                .iter()
                .find(|k| k.name == name)
                .unwrap()
                .id
                .clone()
        };
        let id_a = id_of(&three, "A");

        // Removing A requires two touches each of B and C, in any order.
        let e = remove(&state, a.clone(), "zz", pin("1234"), quiet())
            .await
            .unwrap_err();
        assert!(e.contains("identifier"), "{e}");
        let e = remove(&state, a.clone(), &id_a, pin("1234"), quiet())
            .await
            .unwrap_err();
        assert!(e.contains("is not registered"), "{e}");
        let (b_before, c_before) = (b_dev.touches(), c_dev.touches());
        let partial = remove(&state, c.clone(), &id_a, pin("1234"), quiet())
            .await
            .unwrap();
        assert_eq!(names(&partial), ["A", "B", "C"]);
        assert_eq!(
            partial.removal,
            Some(RemovalView {
                id: id_a.clone(),
                waiting: vec!["B".into()]
            })
        );
        // The same key a second time does not advance the removal: it keeps waiting for B.
        let e = remove(&state, c.clone(), &id_a, pin("1234"), quiet())
            .await
            .unwrap_err();
        assert!(e.contains("is not registered"), "{e}");
        let done = remove(&state, b.clone(), &id_a, pin("1234"), quiet())
            .await
            .unwrap();
        assert_eq!(names(&done), ["B", "C"]);
        assert!(done.removal.is_none());
        assert_eq!(b_dev.touches() - b_before, 2);
        assert_eq!(c_dev.touches() - c_before, 2);
        // The removed key does not open the file, the remaining ones do.
        lock(&state).await;
        for (key, ok) in [(&a, false), (&b, true), (&c, true)] {
            crate::commands::unlock_with(&state, PASS.into(), Some(key.clone()))
                .await
                .unwrap_err();
            let r = finish_unlock(&state, key.clone(), pin("1234")).await;
            assert_eq!(r.is_ok(), ok, "{r:?}");
            lock(&state).await;
        }
        crate::commands::unlock_with(&state, PASS.into(), Some(b.clone()))
            .await
            .unwrap_err();
        finish_unlock(&state, b.clone(), pin("1234")).await.unwrap();

        // An abandoned removal leaves no trace.
        let two = status(&state, Some(&b)).await.unwrap();
        let (id_b, id_c) = (id_of(&two, "B"), id_of(&two, "C"));
        let pending = remove(&state, b.clone(), &id_c, pin("1234"), quiet())
            .await
            .unwrap();
        assert_eq!(names(&pending), ["B"]);
        // Two keys: removing one ends with touching the other.
        assert!(pending.removal.is_none());
        // The last key: it has to be touched, someone else's key is not enough.
        let e = remove(&state, c.clone(), &id_b, pin("1234"), quiet())
            .await
            .unwrap_err();
        assert!(e.contains("is not registered"), "{e}");
        assert_eq!(version(&state), vault::FORMAT_PROTECTED);
        let none = remove(&state, b.clone(), &id_b, pin("1234"), quiet())
            .await
            .unwrap();
        assert!(none.keys.is_empty());
        assert_eq!(version(&state), vault::FORMAT_VERSION);
        Vault::open::<Document>(state.path.clone(), PASS).unwrap();
        let e = remove(&state, b.clone(), &id_b, pin("1234"), quiet())
            .await
            .unwrap_err();
        assert!(e.contains("has no security keys"), "{e}");
        let _ = a_dev;
    }

    #[tokio::test]
    async fn key_then_totp_and_format_version() {
        let d = dir("totp");
        let state = unlocked_state(&d).await;
        let (_, a) = soft(1);
        let secret = b"12345678901234567890".to_vec();
        let code = |now: u64| format!("{:06}", mfa::code_at(&secret, now / mfa::PERIOD));
        let totp = Totp::new(secret.clone(), &[]);
        state
            .mutate(|doc| {
                doc.mfa.totp = Some(totp);
                Ok(())
            })
            .await
            .unwrap();
        let one = add(&state, a.clone(), pin("1234"), "A", quiet())
            .await
            .unwrap();
        lock(&state).await;
        // Order: password, key, code.
        let e = crate::commands::unlock_with(&state, PASS.into(), Some(a.clone()))
            .await
            .unwrap_err();
        assert_eq!(e, "NEEDS_KEY:app");
        let e = crate::mfa::finish_unlock(&state, &code(NOW), NOW)
            .await
            .unwrap_err();
        assert!(e.contains("first"), "{e}");
        let e = finish_unlock(&state, a.clone(), pin("1234"))
            .await
            .unwrap_err();
        assert_eq!(e, crate::mfa::needs_totp());
        assert!(!is_unlocked(&state).await);
        crate::mfa::finish_unlock(&state, &code(NOW), NOW)
            .await
            .unwrap();
        assert!(is_unlocked(&state).await);
        // After the last key is removed the file stays in version 2, because it still requires a
        // code.
        remove(&state, a.clone(), &one.keys[0].id, pin("1234"), quiet())
            .await
            .unwrap();
        assert_eq!(version(&state), vault::FORMAT_PROTECTED);
        state
            .mutate(|doc| {
                doc.mfa.totp = None;
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(version(&state), vault::FORMAT_VERSION);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn backups_of_a_keyed_file() {
        let d = dir("backups");
        let state = unlocked_state(&d).await;
        let (_, a) = soft(1);
        let (_, b) = soft(2);
        let toggle = |doc: &mut Document| {
            doc.settings.confirm_quit = !doc.settings.confirm_quit;
            Ok(())
        };
        // Backup no. 1 after adding a key is the file from before the key: the password alone opens
        // it.
        add(&state, a.clone(), pin("1234"), "A", quiet())
            .await
            .unwrap();
        crate::maintenance::read_backup(&state, 1, PASS.into())
            .await
            .unwrap();
        // A backup with the same key list reads without touching the key.
        state.mutate(toggle).await.unwrap();
        crate::maintenance::read_backup(&state, 1, PASS.into())
            .await
            .unwrap();
        let e = crate::maintenance::read_backup(&state, 1, "other-pass".into())
            .await
            .unwrap_err();
        assert!(e.contains("Wrong password for this backup"), "{e}");
        // After the key list changes an older backup with a key cannot be read.
        add(&state, b.clone(), pin("1234"), "B", quiet())
            .await
            .unwrap();
        let e = crate::maintenance::read_backup(&state, 1, PASS.into())
            .await
            .unwrap_err();
        assert!(e.contains("a different list of security keys"), "{e}");
    }
}
