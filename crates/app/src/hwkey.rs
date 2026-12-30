//! FIDO2 hardware key when opening the hosts file: the unlock step with a key and adding, removing
//! and checking keys, and the recovery code that stands in for a key.
//!
//! Unlike a TOTP code (a gate in the program, see `mfa.rs`) the key is a part of the encryption: a
//! file with a key can be decrypted only with the master password together with the secret that the
//! key returns (`vault::KeyChallenge`). So after the password is given, `AppState::pending_key`
//! still holds the encrypted file, not its content. Every registered key opens the file on its own.
//! After losing the only key, access is regained with a second key or with the recovery code
//! (`vault::RecoveryCode`), which replaces the key but not the password. The code is shown once and
//! saved in the file only after the user typed its last group.
//!
//! Key operations block until the touch, so they run in a blocking thread, without holding the
//! document lock. The PIN, the secrets and the recovery code must not be written to the log.

use std::sync::Arc;
use std::time::{Duration, Instant};

use fido::{Authenticator, PinEntry};
use model::{Document, Secret};
use serde::Serialize;
use tauri::State;
use vault::{KeyChallenge, RecoveryCode, Vault};
use zeroize::{Zeroize, Zeroizing};

use crate::state::{AppState, Unlocked};

/// `unlock` error after which the interface asks for the key; after the colon the PIN mode (`app`,
/// `system`, or `none` when the system does not support keys) and `,recovery` when the file can
/// also be opened with a recovery code.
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
/// The same for a file with a recovery code: the note is kept away from the computer and has 28
/// characters to type. The file waits encrypted.
const PENDING_CODE_TTL: Duration = Duration::from_secs(15 * 60);
/// This much time there is to touch all the keys that stay after another one is removed.
const REMOVAL_TTL: Duration = Duration::from_secs(10 * 60);
/// This much time there is to write down a new recovery code.
const NEW_CODE_TTL: Duration = Duration::from_secs(15 * 60);
/// The longest key operation. More than two system windows of 2 minutes each: only a key that went
/// silent gets this far, because reading from it has no time limit on Linux.
const KEY_OP_LIMIT: Duration = Duration::from_secs(5 * 60);
/// This long a command waits for the end of a key operation in progress.
const KEY_FREE_WAIT: Duration = Duration::from_secs(2);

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

impl PendingKey {
    fn expired(&self, now: Instant) -> bool {
        let ttl = if self.challenge.has_recovery() {
            PENDING_CODE_TTL
        } else {
            PENDING_TTL
        };
        now.duration_since(self.since) > ttl
    }
}

/// What a removal takes out of the file: the key with the given credential or the recovery code.
#[derive(Clone, PartialEq, Eq)]
pub enum Target {
    Key(Vec<u8>),
    Code,
}

/// Identifier of the recovery code in the place of a key (keys have hex identifiers).
const CODE_ID: &str = "recovery";

impl Target {
    fn parse(id: &str) -> Option<Self> {
        if id == CODE_ID {
            return Some(Self::Code);
        }
        unhex(id).map(Self::Key)
    }

    fn id(&self) -> String {
        match self {
            Self::Key(credential) => hex(credential),
            Self::Code => CODE_ID.into(),
        }
    }

    /// Whether this key goes away with the removal.
    fn is_key(&self, credential: &[u8]) -> bool {
        matches!(self, Self::Key(c) if c == credential)
    }
}

/// A new recovery code shown to the user. It is saved only after the last group is typed, so that a
/// closed window does not leave a code in the file that nobody has.
pub struct NewCode {
    code: Arc<RecoveryCode>,
    since: Instant,
}

/// A started removal of a key when others stay, or of the recovery code: the file will get a new
/// salt, so every remaining key must give the secret for it. The secrets wait here until all are
/// collected.
pub struct Removal {
    target: Target,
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

/// Drops the file waiting for the key, the unfinished removal and the unsaved recovery code (file
/// lock, interface reload).
pub fn clear(state: &AppState) {
    *state.pending_key.lock().expect("pending_key") = None;
    *state.recovery_new.lock().expect("recovery_new") = None;
    *state.key_removal.lock().expect("key_removal") = None;
}

/// PIN mode in the form for the interface.
fn pin_mode(key: &dyn Authenticator) -> &'static str {
    match key.pin_entry() {
        PinEntry::App => "app",
        PinEntry::System => "system",
    }
}

/// `unlock` error for a file with a key; `recovery` when the file also has a recovery code.
pub fn needs_key(key: Option<&dyn Authenticator>, recovery: bool) -> String {
    let code = if recovery { ",recovery" } else { "" };
    format!("{NEEDS_KEY}{}{code}", key.map_or("none", pin_mode))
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

/// Runs a blocking key operation outside the event loop. After `limit` the operation is given up:
/// its thread cannot be stopped, but its result goes nowhere, and `key_ready` refuses the next
/// operation until the thread ends.
async fn with_key<T: Send + 'static>(
    state: &AppState,
    key: &Key,
    limit: Duration,
    f: impl FnOnce(&dyn Authenticator) -> Result<T, fido::Error> + Send + 'static,
) -> Result<T, fido::Error> {
    let key = key.clone();
    let running = Arc::new(());
    *state.key_thread.lock().expect("key_thread") = Arc::downgrade(&running);
    let operation = tokio::task::spawn_blocking(move || {
        let _running = running;
        f(key.as_ref())
    });
    match tokio::time::timeout(limit, operation).await {
        Ok(Ok(answer)) => answer,
        Ok(Err(e)) => Err(fido::Error::Other(e.to_string())),
        Err(_) => Err(fido::Error::Timeout),
    }
}

/// Waits a moment for the end of a key operation: a key that went silent, or a system window left
/// open when the file was locked, must not hold the next command without a word.
async fn key_free(state: &AppState) -> Result<tokio::sync::MutexGuard<'_, ()>, String> {
    tokio::time::timeout(KEY_FREE_WAIT, state.key_op.lock())
        .await
        .map_err(|_| key_busy().into())
}

/// `key_free` for the commands that use the key: also an operation given up after its time may
/// still hold the key, and another one next to it would only wait with it.
async fn key_ready(state: &AppState) -> Result<tokio::sync::MutexGuard<'_, ()>, String> {
    let op = key_free(state).await?;
    let given_up = state.key_thread.lock().expect("key_thread").strong_count() > 0;
    if given_up {
        return Err(key_busy().into());
    }
    Ok(op)
}

fn key_busy() -> &'static str {
    lang::pick(
        "An operation on the security key is still in progress. Finish it or unplug the key and try again.",
        "Trwa jeszcze operacja na kluczu sprzętowym. Dokończ ją albo odłącz klucz i spróbuj ponownie.",
    )
}

/// Reads the secret of one of the `credentials` and writes to the log how it went. A system window
/// that rejects the key ends like a cancelled one, so the log needs the code and the time.
async fn read_secret(
    state: &AppState,
    key: &Key,
    credentials: Vec<Vec<u8>>,
    salt: [u8; vault::KEY_SECRET_LEN],
    pin: Pin,
) -> Result<fido::Secret, fido::Error> {
    let step = format!(
        "reading the secret, keys in the file: {}",
        credentials.len()
    );
    logged(state, key, &step, move |k| {
        k.secret(&credentials, &salt, pin_str(&pin))
    })
    .await
}

/// Runs a key operation and writes its result to the log under the name `step`. The user is with the
/// key and not with the program window, so the start and a success count as activity.
async fn logged<T: Send + 'static>(
    state: &AppState,
    key: &Key,
    step: &str,
    f: impl FnOnce(&dyn Authenticator) -> Result<T, fido::Error> + Send + 'static,
) -> Result<T, fido::Error> {
    crate::idle::touch(state);
    let start = Instant::now();
    let answer = with_key(state, key, KEY_OP_LIMIT, f).await;
    let outcome = match &answer {
        Ok(_) => {
            crate::idle::touch(state);
            "done".to_owned()
        }
        Err(e) => lang::with(lang::Lang::En, || key_err(e)),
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

/// Drops the challenge set aside, the unsaved recovery code and the started removal after their time
/// is up. They keep waiting while a key operation is in progress (`key_op`), so as not to interrupt a touch.
pub fn expire(state: &AppState) {
    expire_at(state, Instant::now());
}

fn expire_at(state: &AppState, now: Instant) {
    let Ok(_op) = state.key_op.try_lock() else {
        return;
    };
    {
        let mut slot = state.pending_key.lock().expect("pending_key");
        if slot.as_ref().is_some_and(|p| p.expired(now)) {
            *slot = None;
        }
    }
    {
        let mut slot = state.recovery_new.lock().expect("recovery_new");
        if slot
            .as_ref()
            .is_some_and(|c| now.duration_since(c.since) > NEW_CODE_TTL)
        {
            *slot = None;
        }
    }
    let mut slot = state.key_removal.lock().expect("key_removal");
    if slot
        .as_ref()
        .is_some_and(|r| now.duration_since(r.since) > REMOVAL_TTL)
    {
        *slot = None;
    }
}

/// The file waiting for the key or the recovery code. `KEY_EXPIRED:` when there is none.
fn waiting(state: &AppState) -> Result<Arc<KeyChallenge>, String> {
    let mut slot = state.pending_key.lock().expect("pending_key");
    match slot.as_ref() {
        Some(p) if !p.expired(Instant::now()) => Ok(p.challenge.clone()),
        Some(_) => {
            *slot = None;
            Err(
                lang::pick("KEY_EXPIRED:The time to use the key has passed. Enter the master password again.", "KEY_EXPIRED:Minął czas na użycie klucza. Podaj hasło główne ponownie.").into(),
            )
        }
        None => {
            Err(
                lang::pick("KEY_EXPIRED:Enter the master password first. The key step expired or unlocking was interrupted.", "KEY_EXPIRED:Najpierw podaj hasło główne. Krok klucza wygasł albo odblokowanie przerwano.")
                    .into(),
            )
        }
    }
}

/// The second step of unlocking a file with a hardware key. The `KEY_BAD:` error allows another try
/// (another key, the PIN), `KEY_EXPIRED:` goes back to the master password.
pub(crate) async fn finish_unlock(state: &AppState, key: Key, pin: Pin) -> Result<(), String> {
    let locks = state.locks.load(std::sync::atomic::Ordering::SeqCst);
    let _op = key_ready(state).await.map_err(|e| format!("KEY_BAD:{e}"))?;
    let challenge = waiting(state)?;
    let credentials: Vec<Vec<u8>> = challenge.keys().into_iter().map(|k| k.credential).collect();
    let salt = challenge.salt();
    let answer = read_secret(state, &key, credentials, salt, pin)
        .await
        .map_err(|e| format!("KEY_BAD:{}", key_err(&e)))?;
    let opened = challenge.finish::<Document>(&answer.credential, &answer.secret);
    complete_unlock(state, locks, &challenge, opened, "security key").await
}

/// The second step of unlocking with the recovery code in place of a key. The errors as in
/// `finish_unlock`: a mistyped or unknown code is `KEY_BAD:`. It does not wait for a key operation in
/// progress, because the key may be the thing that does not answer: `complete_unlock` gives the file
/// to whoever comes first.
pub(crate) async fn finish_recovery(state: &AppState, code: &str) -> Result<(), String> {
    let locks = state.locks.load(std::sync::atomic::Ordering::SeqCst);
    let challenge = waiting(state)?;
    let code = parse_code(code).map_err(|e| format!("KEY_BAD:{e}"))?;
    let opened = challenge.finish_recovery::<Document>(&code);
    complete_unlock(state, locks, &challenge, opened, "recovery code").await
}

fn parse_code(text: &str) -> Result<RecoveryCode, String> {
    // Text editors turn hyphens into other dashes. The capacity is enough, so no copy of the code
    // is left behind by a reallocation.
    let mut plain = Zeroizing::new(String::with_capacity(text.len()));
    plain.extend(text.chars().map(|c| match c {
        '\u{2010}'..='\u{2015}' | '\u{2212}' => '-',
        c => c,
    }));
    RecoveryCode::parse(&plain).ok_or_else(|| {
        lang::pick(
            "The recovery code is incomplete or has a typo. It has 28 characters in seven groups.",
            "Kod odzyskiwania jest niepełny albo ma literówkę. Ma 28 znaków w siedmiu grupach.",
        )
        .into()
    })
}

/// Opens the file with the result of the challenge. `factor` names in the log what was used next to
/// the password.
async fn complete_unlock(
    state: &AppState,
    locks: u64,
    challenge: &Arc<KeyChallenge>,
    opened: vault::Result<(Vault, Document)>,
    factor: &str,
) -> Result<(), String> {
    // A file lock or an interface reload while waiting for the touch abandons the unlock: the
    // result must not open the file then. The block releases the lock before the `await` below.
    let (mut vault, doc) = {
        let mut slot = state.pending_key.lock().expect("pending_key");
        if !slot
            .as_ref()
            .is_some_and(|p| Arc::ptr_eq(&p.challenge, challenge))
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
            Err(vault::Error::CodeRejected) => {
                state.log("unlock: the recovery code does not match the file");
                return Err(lang::pick(
                    "KEY_BAD:This recovery code does not match the file. A code stops working when it is removed or when a security key is removed.",
                    "KEY_BAD:Ten kod odzyskiwania nie pasuje do pliku. Kod przestaje działać po jego usunięciu albo po usunięciu klucza sprzętowego.",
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
    state.log(format!("hosts file unlocked (password and {factor})"));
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
    /// The identifier of the key, or `recovery` for the recovery code.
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
    /// Whether the file has a recovery code.
    pub recovery: bool,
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
            id: r.target.id(),
            waiting: keys
                .iter()
                .filter(|k| {
                    !r.target.is_key(&k.credential)
                        && !r.collected.iter().any(|(c, _)| *c == k.credential)
                })
                .map(|k| k.name.clone())
                .collect(),
        });
    Ok(KeyStatus {
        available: key.is_some(),
        pin: key.map(|k| pin_mode(k.as_ref())),
        max: vault::MAX_KEYS,
        recovery: u.vault.has_recovery(),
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
    let _op = key_ready(state).await?;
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
    let first = existing.is_empty();
    // Two steps, so that the log says which of them failed.
    progress(1, 3);
    let step = format!("registering, keys in the file: {}", existing.len());
    let register_pin = pin.clone();
    let credential = logged(state, &key, &step, move |k| {
        k.register(pin_str(&register_pin), &existing)
    })
    .await
    .map_err(|e| key_err(&e))?;
    progress(2, 3);
    let step = "reading the secret of the new credential twice";
    let answer = logged(state, &key, step, move |k| {
        read_twice(k, &[credential], &salt, pin_str(&pin), &|| progress(3, 3))
    })
    .await
    .map_err(|e| key_err(&e))?;
    let pre = {
        let mut guard = state.inner.lock().await;
        let u = guard.as_mut().ok_or(locked())?;
        let pre = state.sync_pre(&u.doc).await;
        state.extend_lineage(&mut u.doc);
        u.vault
            .add_key(&u.doc, &name, &answer.credential, &salt, &answer.secret)
            .map_err(save_err)?;
        // The first key: the base copies still open with the password alone. Another key keeps the
        // data key, so they can still be read and are needed for a merge.
        if first {
            crate::maintenance::drop_old_bases(state);
        }
        state.enqueue_upload(pre)
    };
    // Upload after the document lock is released, as in `AppState::mutate`.
    state.upload_saved(pre).await;
    // An abandoned removal counted the secrets for the key list from before this change.
    *state.key_removal.lock().expect("key_removal") = None;
    state.log("security key added to the hosts file");
    status(state, Some(&key)).await
}

/// Saves the file after `change` took a key or the recovery code out of it. The format version goes
/// back to the ordinary one when, after the last key is removed, the document no longer requires any
/// additional factor. The caller checks the sync state before saving (`sync_pre`) and uploads the
/// file after releasing the document lock.
fn write_removal(
    state: &AppState,
    u: &mut Unlocked,
    change: impl FnOnce(&mut Vault, &Document) -> vault::Result<()>,
) -> Result<(), String> {
    let was_protected = u.vault.protected();
    u.vault.set_protected(!u.doc.mfa.is_empty());
    state.extend_lineage(&mut u.doc);
    if let Err(e) = change(&mut u.vault, &u.doc) {
        u.vault.set_protected(was_protected);
        return Err(save_err(e));
    }
    crate::maintenance::drop_old_bases(state);
    Ok(())
}

/// Removes a key or the recovery code. The last key has to be touched for that (turning the factor
/// off requires having it). When other keys stay, each of them has to be touched twice: the file
/// gets a new data key and a new salt, and a call collects the secret of one key at a time. A result
/// with `removal` means that the command has to be called again with the next key; with no name in
/// `waiting` only the save failed, and the next call repeats it without a touch. Removing a key also
/// ends the recovery code, because the new data key cannot be wrapped with it.
pub(crate) async fn remove(
    state: &AppState,
    key: Key,
    id: &str,
    pin: Pin,
    progress: Progress,
) -> Result<KeyStatus, String> {
    let _op = key_ready(state).await?;
    let target = Target::parse(id).ok_or(lang::pick(
        "Invalid key identifier.",
        "Nieprawidłowy identyfikator klucza.",
    ))?;
    let (keys, salt, has_code) = {
        let guard = state.inner.lock().await;
        let u = guard.as_ref().ok_or(locked())?;
        (u.vault.keys(), u.vault.key_salt(), u.vault.has_recovery())
    };
    let salt = salt.ok_or(lang::pick(
        "The file has no security keys.",
        "Plik nie ma kluczy sprzętowych.",
    ))?;
    match &target {
        Target::Key(c) if !keys.iter().any(|k| k.credential == *c) => {
            return Err(lang::pick("No such key.", "Nie ma takiego klucza.").into());
        }
        Target::Code if !has_code => return Err(no_code().into()),
        _ => {}
    }
    let remaining: Vec<Vec<u8>> = keys
        .iter()
        .filter(|k| !target.is_key(&k.credential))
        .map(|k| k.credential.clone())
        .collect();

    // Only the removal of the last key leaves none.
    if remaining.is_empty() {
        let wanted = keys[0].credential.clone();
        let step = "reading the secret to remove the last key";
        let answer = logged(state, &key, step, move |k| {
            progress(1, 1);
            k.secret(&[wanted], &salt, pin_str(&pin))
        })
        .await
        .map_err(|e| key_err(&e))?;
        let mut guard = state.inner.lock().await;
        let u = guard.as_mut().ok_or(locked())?;
        if !u.vault.key_matches(&answer.credential, &answer.secret) {
            return Err(lang::pick(
                "This key does not match the file.",
                "Ten klucz nie pasuje do pliku.",
            )
            .into());
        }
        // A key taken over from another version of the file meanwhile must not go away with it.
        if u.vault.keys().len() > 1 {
            return Err(list_changed().into());
        }
        let pre = state.sync_pre(&u.doc).await;
        write_removal(state, u, |vault, doc| vault.remove_all_keys(doc))?;
        let pre = state.enqueue_upload(pre);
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
    // Everything is collected when only the save failed the last time.
    if !needed.is_empty() {
        let waiting: Vec<&str> = keys
            .iter()
            .filter(|k| needed.contains(&k.credential))
            .map(|k| k.name.as_str())
            .collect();
        let step = format!(
            "reading the secret for a removal, keys left: {}",
            needed.len()
        );
        let asked = needed.clone();
        let answer = logged(state, &key, &step, move |k| {
            progress(1, 2);
            read_twice(k, &asked, &new_salt, pin_str(&pin), &|| progress(2, 2))
        })
        .await;
        let mut slot = state.key_removal.lock().expect("key_removal");
        let Some(r) = slot
            .as_mut()
            .filter(|r| r.target == target && r.new_salt == new_salt)
        else {
            return Err(interrupted().into());
        };
        match answer {
            Ok(a) => {
                if !r.collected.iter().any(|(c, _)| *c == a.credential) {
                    r.collected.push((a.credential, a.secret));
                }
            }
            Err(e) => {
                // Nothing is collected yet, so there is no started removal to come back to.
                if r.collected.is_empty() {
                    *slot = None;
                }
                return Err(removal_err(&e, key.pin_entry(), &waiting.join(", ")));
            }
        }
    }
    // The secrets stay in the slot until the file is saved: a failed save can then be repeated
    // without touching all the keys again. A file lock empties the slot.
    let secrets: Option<Vec<(Vec<u8>, [u8; vault::KEY_SECRET_LEN])>> = {
        let slot = state.key_removal.lock().expect("key_removal");
        let Some(r) = slot
            .as_ref()
            .filter(|r| r.target == target && r.new_salt == new_salt)
        else {
            return Err(interrupted().into());
        };
        let all = remaining
            .iter()
            .all(|c| r.collected.iter().any(|(d, _)| d == c));
        all.then(|| r.collected.iter().map(|(c, s)| (c.clone(), **s)).collect())
    };
    if let Some(mut secrets) = secrets {
        let written = async {
            let mut guard = state.inner.lock().await;
            let u = guard.as_mut().ok_or(locked())?;
            if u.vault.key_salt() != Some(salt) {
                *state.key_removal.lock().expect("key_removal") = None;
                return Err(list_changed().to_string());
            }
            let pre = state.sync_pre(&u.doc).await;
            write_removal(state, u, |vault, doc| match &target {
                Target::Key(c) => vault.remove_key(doc, c, &new_salt, &secrets),
                Target::Code => vault.remove_recovery(doc, &new_salt, &secrets),
            })
            .map(|()| state.enqueue_upload(pre))
        }
        .await;
        for (_, s) in &mut secrets {
            s.zeroize();
        }
        let pre = written?;
        *state.key_removal.lock().expect("key_removal") = None;
        state.upload_saved(pre).await;
        state.log(match target {
            Target::Key(_) => "security key removed from the hosts file",
            Target::Code => "recovery code removed from the hosts file",
        });
    }
    status(state, Some(&key)).await
}

fn list_changed() -> &'static str {
    lang::pick(
        "The list of keys changed meanwhile. Start again.",
        "Lista kluczy zmieniła się w trakcie. Zacznij od nowa.",
    )
}

fn interrupted() -> &'static str {
    lang::pick(
        "Key removal was interrupted. Start again.",
        "Usuwanie klucza przerwano. Zacznij od nowa.",
    )
}

/// Error of reading a key during a removal. `waiting` names the keys that can confirm it: the user
/// often has the one being removed plugged in, and it does not count.
fn removal_err(e: &fido::Error, entry: PinEntry, waiting: &str) -> String {
    match e {
        fido::Error::NotRegistered => lang::tr!(
            "The connected key cannot confirm this removal: the keys that stay in the file do it. Plug in: {waiting}.",
            "Podłączony klucz nie potwierdzi tego usunięcia: robią to klucze, które zostają w pliku. Podłącz: {waiting}."
        ),
        // A system window that does not recognize the key ends like a cancelled one.
        fido::Error::Cancelled if entry == PinEntry::System => lang::tr!(
            "{} The removal is confirmed by the keys that stay in the file: {waiting}.",
            "{} Usunięcie potwierdzają klucze, które zostają w pliku: {waiting}.",
            key_err(e)
        ),
        e => key_err(e),
    }
}

fn no_code() -> &'static str {
    lang::pick(
        "The file has no recovery code.",
        "Plik nie ma kodu odzyskiwania.",
    )
}

/// Draws a recovery code and returns it to be shown once. It starts to work only after
/// `confirm_code`; a code shown earlier and not confirmed is dropped.
pub(crate) async fn begin_code(state: &AppState) -> Result<String, String> {
    {
        let guard = state.inner.lock().await;
        let u = guard.as_ref().ok_or(locked())?;
        if u.vault.keys().is_empty() {
            return Err(lang::pick(
                "Add a security key first: the recovery code stands in for a key.",
                "Najpierw dodaj klucz sprzętowy: kod odzyskiwania zastępuje klucz.",
            )
            .into());
        }
        if u.vault.has_recovery() {
            return Err(lang::pick(
                "The file already has a recovery code. Remove it to create a new one.",
                "Plik ma już kod odzyskiwania. Usuń go, żeby utworzyć nowy.",
            )
            .into());
        }
    }
    let code = RecoveryCode::generate().map_err(|e| e.to_string())?;
    let text = code.text().to_string();
    // The code is written down on paper now, away from the keyboard and the mouse.
    crate::idle::touch(state);
    *state.recovery_new.lock().expect("recovery_new") = Some(NewCode {
        code: Arc::new(code),
        since: Instant::now(),
    });
    Ok(text)
}

/// Saves the shown recovery code in the file when `last_group` is its last group. The
/// `CODE_EXPIRED:` error means that the code on the screen can no longer be confirmed.
pub(crate) async fn confirm_code(
    state: &AppState,
    key: Option<&Key>,
    last_group: &str,
) -> Result<KeyStatus, String> {
    let _op = key_free(state).await?;
    let code = {
        let mut slot = state.recovery_new.lock().expect("recovery_new");
        match slot.as_ref() {
            Some(c) if c.since.elapsed() <= NEW_CODE_TTL => c.code.clone(),
            _ => {
                *slot = None;
                return Err(lang::pick(
                    "CODE_EXPIRED:The code has expired and was not saved. Create a new one.",
                    "CODE_EXPIRED:Kod wygasł i nie został zapisany. Utwórz nowy.",
                )
                .into());
            }
        }
    };
    if !code.ends_with(last_group) {
        return Err(lang::pick(
            "This is not the last group of the code. Check what you wrote down.",
            "To nie jest ostatnia grupa kodu. Sprawdź, co masz zapisane.",
        )
        .into());
    }
    let pre = {
        let mut guard = state.inner.lock().await;
        let u = guard.as_mut().ok_or(locked())?;
        let pre = state.sync_pre(&u.doc).await;
        state.extend_lineage(&mut u.doc);
        u.vault.add_recovery(&u.doc, &code).map_err(save_err)?;
        state.enqueue_upload(pre)
    };
    *state.recovery_new.lock().expect("recovery_new") = None;
    // The base copies stay: the code does not change the data key, so they can still be read.
    state.upload_saved(pre).await;
    // An abandoned removal would drop the new code without a word.
    *state.key_removal.lock().expect("key_removal") = None;
    state.log("recovery code added to the hosts file");
    status(state, key).await
}

/// Removes all the keys, confirmed with the recovery code instead of a touch: for lost keys, which
/// can no longer confirm anything. The master password alone opens the file then.
pub(crate) async fn reset_keys(
    state: &AppState,
    key: Option<&Key>,
    code: &str,
) -> Result<KeyStatus, String> {
    let _op = key_free(state).await?;
    let code = parse_code(code)?;
    let pre = {
        let mut guard = state.inner.lock().await;
        let u = guard.as_mut().ok_or(locked())?;
        if !u.vault.has_recovery() {
            return Err(no_code().into());
        }
        if !u.vault.recovery_matches(&code) {
            return Err(lang::pick(
                "This recovery code does not match the file.",
                "Ten kod odzyskiwania nie pasuje do pliku.",
            )
            .into());
        }
        let pre = state.sync_pre(&u.doc).await;
        write_removal(state, u, |vault, doc| vault.remove_all_keys(doc))?;
        state.enqueue_upload(pre)
    };
    state.upload_saved(pre).await;
    *state.key_removal.lock().expect("key_removal") = None;
    state.log(
        "all security keys removed with the recovery code: the master password opens the file",
    );
    status(state, key).await
}

/// Checks whether the connected key opens this file, without changing anything. Used to confirm
/// that a key registered on another system works here too.
pub(crate) async fn check(state: &AppState, key: Key, pin: Pin) -> Result<String, String> {
    let _op = key_ready(state).await?;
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
    let answer = read_secret(state, &key, credentials, salt, pin)
        .await
        .map_err(|e| key_err(&e))?;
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

/// The second step of unlocking with the recovery code instead of a hardware key.
#[tauri::command]
pub async fn unlock_recovery(state: State<'_, AppState>, code: Secret) -> Result<(), String> {
    finish_recovery(&state, &code).await
}

#[tauri::command]
pub async fn recovery_begin(state: State<'_, AppState>) -> Result<String, String> {
    begin_code(&state).await
}

#[tauri::command]
pub async fn recovery_confirm(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    last_group: String,
) -> Result<KeyStatus, String> {
    let key = authenticator(&app, &state);
    confirm_code(&state, key.as_ref(), &last_group).await
}

/// Drops a recovery code that was shown and will not be confirmed.
#[tauri::command]
pub async fn recovery_cancel(state: State<'_, AppState>) -> Result<(), String> {
    *state.recovery_new.lock().expect("recovery_new") = None;
    Ok(())
}

/// Removes all hardware keys after checking the recovery code.
#[tauri::command]
pub async fn recovery_reset_keys(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    code: Secret,
) -> Result<KeyStatus, String> {
    let key = authenticator(&app, &state);
    reset_keys(&state, key.as_ref(), &code).await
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
        // The time after the removal, not a removal in the past: on Windows the clock starts with the
        // system, so on a machine turned on just now it does not go that far back.
        let since = Instant::now();
        let later = since + REMOVAL_TTL + Duration::from_secs(1);
        let removal = || Removal {
            target: Target::Key(vec![1]),
            base_salt: [0; vault::KEY_SECRET_LEN],
            new_salt: [1; vault::KEY_SECRET_LEN],
            collected: Vec::new(),
            since,
        };
        // A key operation is in progress (e.g. waiting for a touch): the removal keeps waiting.
        *state.key_removal.lock().unwrap() = Some(removal());
        {
            let _op = state.key_op.lock().await;
            expire_at(&state, later);
            assert!(state.key_removal.lock().unwrap().is_some());
        }
        // Without an operation an expired removal disappears, and a fresh one stays.
        expire_at(&state, later);
        assert!(state.key_removal.lock().unwrap().is_none());
        *state.key_removal.lock().unwrap() = Some(removal());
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
        // The key being removed does not count, and nothing is started by it.
        let e = remove(&state, a.clone(), &id_a, pin("1234"), quiet())
            .await
            .unwrap_err();
        assert!(e.contains("Plug in: B, C."), "{e}");
        assert!(status(&state, Some(&a)).await.unwrap().removal.is_none());
        let entry = state.diag.lock().unwrap().back().cloned().unwrap();
        assert!(
            entry.contains("for a removal, keys left: 2") && entry.contains("is not registered"),
            "{entry}"
        );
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
        assert!(e.contains("Plug in: B."), "{e}");
        assert!(status(&state, Some(&a)).await.unwrap().removal.is_some());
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
    async fn a_failed_save_of_a_removal_is_repeated_without_touches() {
        let d = dir("removal-save");
        let state = unlocked_state(&d).await;
        let (_, a) = soft(1);
        let (b_dev, b) = soft(2);
        add(&state, a.clone(), pin("1234"), "A", quiet())
            .await
            .unwrap();
        let two = add(&state, b.clone(), pin("1234"), "B", quiet())
            .await
            .unwrap();
        let id_a = two.keys[0].id.clone();
        // A directory in the place of the oldest backup cannot be removed, so the save fails.
        let backups = state.config.lock().unwrap().backup_count;
        state
            .inner
            .lock()
            .await
            .as_mut()
            .unwrap()
            .vault
            .set_backup_count(backups);
        let blocked: Vec<PathBuf> = (1..=backups)
            .map(|n| vault::backup_file(&state.path, n))
            .collect();
        for path in &blocked {
            let _ = std::fs::remove_file(path);
            std::fs::create_dir(path).unwrap();
        }
        let e = remove(&state, b.clone(), &id_a, pin("1234"), quiet())
            .await
            .unwrap_err();
        assert!(e.contains("Could not save"), "{e}");
        let after = status(&state, Some(&b)).await.unwrap();
        assert_eq!(names(&after), ["A", "B"]);
        assert_eq!(
            after.removal,
            Some(RemovalView {
                id: id_a.clone(),
                waiting: Vec::new()
            })
        );
        for path in &blocked {
            std::fs::remove_dir(path).unwrap();
        }
        // The next call needs neither the PIN nor the key.
        let touches = b_dev.touches();
        b_dev.set_present(false);
        let done = remove(&state, b.clone(), &id_a, None, quiet())
            .await
            .unwrap();
        assert_eq!(names(&done), ["B"]);
        assert!(done.removal.is_none());
        assert!(state.key_removal.lock().unwrap().is_none());
        assert_eq!(b_dev.touches(), touches);
        b_dev.set_present(true);
        lock(&state).await;
        crate::commands::unlock_with(&state, PASS.into(), Some(b.clone()))
            .await
            .unwrap_err();
        finish_unlock(&state, b, pin("1234")).await.unwrap();
    }

    /// Another version of the file, kept or merged while the program waits for the touch, brings its
    /// own keys (`Vault::save_adopting`).
    #[tokio::test]
    async fn removing_the_last_key_spares_a_key_that_came_meanwhile() {
        let d = dir("removal-last");
        let state = Arc::new(unlocked_state(&d).await);
        let (_, a) = soft(1);
        let one = add(&state, a.clone(), pin("1234"), "A", quiet())
            .await
            .unwrap();
        let meanwhile = state.clone();
        let progress: Progress = Arc::new(move |_, _| {
            let mut guard = meanwhile.inner.try_lock().unwrap();
            let u = guard.as_mut().unwrap();
            let salt = u.vault.key_salt().unwrap();
            u.vault
                .add_key(&u.doc, "B", b"cred-b", &salt, &[7; vault::KEY_SECRET_LEN])
                .unwrap();
        });
        let e = remove(&state, a.clone(), &one.keys[0].id, pin("1234"), progress)
            .await
            .unwrap_err();
        assert!(e.contains("changed meanwhile"), "{e}");
        assert_eq!(names(&status(&state, Some(&a)).await.unwrap()), ["A", "B"]);
    }

    #[test]
    fn a_window_cancelled_by_the_system_names_the_keys_of_a_removal() {
        let e = removal_err(&fido::Error::Cancelled, PinEntry::System, "B, C");
        assert!(e.contains("was cancelled") && e.contains("B, C"), "{e}");
        let e = removal_err(&fido::Error::Cancelled, PinEntry::App, "B, C");
        assert!(!e.contains("B, C"), "{e}");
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

    /// Creates a recovery code and confirms it as the interface does.
    async fn new_code(state: &AppState, key: &Key) -> String {
        let code = begin_code(state).await.unwrap();
        let after = confirm_code(state, Some(key), code.rsplit('-').next().unwrap())
            .await
            .unwrap();
        assert!(after.recovery);
        code
    }

    #[tokio::test]
    async fn recovery_code_is_saved_after_confirmation_and_unlocks() {
        let d = dir("recovery");
        let state = unlocked_state(&d).await;
        let (a_dev, a) = soft(1);
        let e = begin_code(&state).await.unwrap_err();
        assert!(e.contains("security key first"), "{e}");
        add(&state, a.clone(), pin("1234"), "A", quiet())
            .await
            .unwrap();
        let e = confirm_code(&state, Some(&a), "0000").await.unwrap_err();
        assert!(e.contains("expired"), "{e}");
        // A code shown but not confirmed does not get into the file.
        let first = begin_code(&state).await.unwrap();
        let e = confirm_code(&state, Some(&a), "UUUU").await.unwrap_err();
        assert!(e.contains("last group"), "{e}");
        assert!(!status(&state, Some(&a)).await.unwrap().recovery);
        let touches = a_dev.touches();
        let code = new_code(&state, &a).await;
        assert_ne!(first, code);
        assert_eq!(a_dev.touches(), touches);
        let e = begin_code(&state).await.unwrap_err();
        assert!(e.contains("already has a recovery code"), "{e}");
        lock(&state).await;

        // Without the password step the code gives nothing.
        let e = finish_recovery(&state, &code).await.unwrap_err();
        assert!(e.starts_with("KEY_EXPIRED:"), "{e}");
        // The code works also where the program does not support keys.
        for (key, step) in [
            (None, "NEEDS_KEY:none,recovery"),
            (Some(a.clone()), "NEEDS_KEY:app,recovery"),
        ] {
            let e = crate::commands::unlock_with(&state, PASS.into(), key)
                .await
                .unwrap_err();
            assert_eq!(e, step);
            // A typo and the code that was not confirmed allow another try.
            let e = finish_recovery(&state, &code[1..]).await.unwrap_err();
            assert!(e.starts_with("KEY_BAD:") && e.contains("typo"), "{e}");
            let e = finish_recovery(&state, &first).await.unwrap_err();
            assert!(
                e.starts_with("KEY_BAD:") && e.contains("does not match"),
                "{e}"
            );
            assert!(!is_unlocked(&state).await);
            finish_recovery(&state, &code.to_lowercase().replace('-', " "))
                .await
                .unwrap();
            assert!(is_unlocked(&state).await);
            lock(&state).await;
        }
        // A wrong password shows only with the code and goes back to the password.
        crate::commands::unlock_with(&state, "wrong-pass".into(), Some(a.clone()))
            .await
            .unwrap_err();
        let e = finish_recovery(&state, &code).await.unwrap_err();
        assert!(
            e.starts_with("KEY_EXPIRED:") && e.contains("Wrong master password"),
            "{e}"
        );
        // The code never gets into the log.
        let groups: Vec<&str> = code.split('-').collect();
        let log = state.diag.lock().unwrap();
        assert!(log.iter().any(|l| l.contains("password and recovery code")));
        assert!(
            !log.iter()
                .any(|l| l.contains(&code) || l.contains(groups[0]))
        );
    }

    /// A key that went silent holds `key_op`.
    #[tokio::test]
    async fn a_silent_key_does_not_hold_the_recovery_code() {
        let d = dir("recovery-silent");
        let state = unlocked_state(&d).await;
        let (_, a) = soft(1);
        add(&state, a.clone(), pin("1234"), "A", quiet())
            .await
            .unwrap();
        let shown = begin_code(&state).await.unwrap();
        let last = shown.rsplit('-').next().unwrap();
        {
            let _op = state.key_op.lock().await;
            let e = confirm_code(&state, Some(&a), last).await.unwrap_err();
            assert!(e.contains("still in progress"), "{e}");
            let e = reset_keys(&state, Some(&a), &shown).await.unwrap_err();
            assert!(e.contains("still in progress"), "{e}");
        }
        confirm_code(&state, Some(&a), last).await.unwrap();
        lock(&state).await;
        crate::commands::unlock_with(&state, PASS.into(), Some(a.clone()))
            .await
            .unwrap_err();
        let _op = state.key_op.lock().await;
        // Dashes put in by a text editor count as hyphens.
        finish_recovery(&state, &shown.replace('-', "\u{2013}"))
            .await
            .unwrap();
        assert!(is_unlocked(&state).await);
    }

    /// The thread of an operation given up after its time still has the key.
    #[tokio::test]
    async fn an_operation_given_up_keeps_the_key_until_it_ends() {
        let d = dir("given-up");
        let state = unlocked_state(&d).await;
        let (_, a) = soft(1);
        add(&state, a.clone(), pin("1234"), "A", quiet())
            .await
            .unwrap();
        let shown = begin_code(&state).await.unwrap();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let e = with_key(&state, &a, Duration::from_millis(20), move |_| {
            let _ = wait.recv();
            Ok(())
        })
        .await
        .unwrap_err();
        assert_eq!(e, fido::Error::Timeout);
        let e = check(&state, a.clone(), pin("1234")).await.unwrap_err();
        assert!(e.contains("still in progress"), "{e}");
        // The commands that do not use the key work.
        confirm_code(&state, Some(&a), shown.rsplit('-').next().unwrap())
            .await
            .unwrap();
        lock(&state).await;
        crate::commands::unlock_with(&state, PASS.into(), Some(a.clone()))
            .await
            .unwrap_err();
        let e = finish_unlock(&state, a.clone(), pin("1234"))
            .await
            .unwrap_err();
        assert!(
            e.starts_with("KEY_BAD:") && e.contains("still in progress"),
            "{e}"
        );
        // The key is unplugged: the thread ends, and the file still waits for the key.
        drop(release);
        while state.key_thread.lock().unwrap().strong_count() > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        finish_unlock(&state, a, pin("1234")).await.unwrap();
        assert!(is_unlocked(&state).await);
    }

    #[tokio::test]
    async fn a_file_with_a_code_waits_longer_and_an_old_shown_code_says_so() {
        let d = dir("recovery-time");
        let state = unlocked_state(&d).await;
        let (_, a) = soft(1);
        add(&state, a.clone(), pin("1234"), "A", quiet())
            .await
            .unwrap();
        let shown = begin_code(&state).await.unwrap();
        let last = shown.rsplit('-').next().unwrap();
        let ago = |t: Duration| Instant::now().checked_sub(t);
        let (Some(hours), Some(minutes)) = (
            ago(PENDING_CODE_TTL * 2),
            ago(PENDING_TTL + Duration::from_secs(5)),
        ) else {
            // The monotonic clock of a computer started just now does not go that far back.
            return;
        };
        state.recovery_new.lock().unwrap().as_mut().unwrap().since = hours;
        let e = confirm_code(&state, Some(&a), last).await.unwrap_err();
        assert!(e.starts_with("CODE_EXPIRED:"), "{e}");
        for (with_code, waits) in [(false, false), (true, true)] {
            if with_code {
                new_code(&state, &a).await;
            }
            lock(&state).await;
            crate::commands::unlock_with(&state, PASS.into(), Some(a.clone()))
                .await
                .unwrap_err();
            state.pending_key.lock().unwrap().as_mut().unwrap().since = minutes;
            expire(&state);
            assert_eq!(state.pending_key.lock().unwrap().is_some(), waits);
            crate::commands::unlock_with(&state, PASS.into(), Some(a.clone()))
                .await
                .unwrap_err();
            finish_unlock(&state, a.clone(), pin("1234")).await.unwrap();
        }
        lock(&state).await;
        crate::commands::unlock_with(&state, PASS.into(), Some(a.clone()))
            .await
            .unwrap_err();
        state.pending_key.lock().unwrap().as_mut().unwrap().since = hours;
        expire(&state);
        assert!(state.pending_key.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn recovery_code_ends_with_its_removal_or_the_removal_of_a_key() {
        let d = dir("recovery-removal");
        let state = unlocked_state(&d).await;
        let (_, a) = soft(1);
        let (b_dev, b) = soft(2);
        add(&state, a.clone(), pin("1234"), "A", quiet())
            .await
            .unwrap();
        let two = add(&state, b.clone(), pin("1234"), "B", quiet())
            .await
            .unwrap();
        let e = remove(&state, a.clone(), CODE_ID, pin("1234"), quiet())
            .await
            .unwrap_err();
        assert!(e.contains("no recovery code"), "{e}");
        let old = new_code(&state, &a).await;

        // Removing the code: both keys confirm the new data key.
        let partial = remove(&state, a.clone(), CODE_ID, pin("1234"), quiet())
            .await
            .unwrap();
        assert!(partial.recovery);
        assert_eq!(
            partial.removal,
            Some(RemovalView {
                id: CODE_ID.into(),
                waiting: vec!["B".into()]
            })
        );
        let done = remove(&state, b.clone(), CODE_ID, pin("1234"), quiet())
            .await
            .unwrap();
        assert!(!done.recovery && done.removal.is_none());
        assert_eq!(names(&done), ["A", "B"]);

        // A new code after the old one; the old one no longer opens the file.
        let code = new_code(&state, &a).await;
        lock(&state).await;
        crate::commands::unlock_with(&state, PASS.into(), Some(a.clone()))
            .await
            .unwrap_err();
        let e = finish_recovery(&state, &old).await.unwrap_err();
        assert!(e.contains("does not match"), "{e}");
        finish_recovery(&state, &code).await.unwrap();

        // The key A is lost: B alone removes it, and the code goes away with it.
        let touches = b_dev.touches();
        let one = remove(&state, b.clone(), &two.keys[0].id, pin("1234"), quiet())
            .await
            .unwrap();
        assert_eq!(names(&one), ["B"]);
        assert!(!one.recovery);
        assert_eq!(b_dev.touches() - touches, 2);

        // All keys are lost: the code turns them off.
        let e = reset_keys(&state, None, &code).await.unwrap_err();
        assert!(e.contains("no recovery code"), "{e}");
        let last = new_code(&state, &b).await;
        let e = reset_keys(&state, None, &code).await.unwrap_err();
        assert!(e.contains("does not match"), "{e}");
        let e = reset_keys(&state, None, "").await.unwrap_err();
        assert!(e.contains("typo"), "{e}");
        assert_eq!(version(&state), vault::FORMAT_PROTECTED);
        let none = reset_keys(&state, None, &last).await.unwrap();
        assert!(none.keys.is_empty() && !none.recovery);
        assert_eq!(b_dev.touches() - touches, 2);
        assert_eq!(version(&state), vault::FORMAT_VERSION);
        Vault::open::<Document>(state.path.clone(), PASS).unwrap();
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
        // A spare key does not cut the older backups off, and a removed key does.
        let two = add(&state, b.clone(), pin("1234"), "B", quiet())
            .await
            .unwrap();
        crate::maintenance::read_backup(&state, 1, PASS.into())
            .await
            .unwrap();
        remove(&state, a.clone(), &two.keys[1].id, pin("1234"), quiet())
            .await
            .unwrap();
        // No. 1 is now the version with both keys.
        let e = crate::maintenance::read_backup(&state, 1, PASS.into())
            .await
            .unwrap_err();
        assert!(
            e.contains("before a security key or the recovery code was removed"),
            "{e}"
        );
    }
}
