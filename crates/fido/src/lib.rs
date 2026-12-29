//! FIDO2 security key as the source of a secret (the hmac-secret extension).
//!
//! The key stores a credential and for a given salt always returns the same 32-byte secret, which
//! cannot be taken out of it any other way. The `vault` crate wraps the data key of the hosts file
//! with this secret. Two implementations give the same secret for the same key:
//!
//! - Linux: the CTAP2 protocol over USB HID (`ctap-hid-fido2`), the program supplies the PIN,
//! - Windows: the system WebAuthn API (`webauthn.dll`), a system window asks for the PIN.
//!
//! Two things ensure compatibility between the systems. The salt goes through the transformation of
//! the PRF extension from WebAuthn (`prf_salt`) on both; on Windows a flag tells the system not to
//! apply it again. The key always verifies the user (PIN): hmac-secret has a separate secret
//! for operations with and without verification, so mixing the two modes would give different
//! results.

#![cfg_attr(not(windows), forbid(unsafe_code))]
#![cfg_attr(windows, deny(unsafe_code))]

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
mod linux;
pub mod soft;
#[cfg(windows)]
#[allow(unsafe_code)]
mod win;

/// Identifier of the relying party to which the credentials are bound. The colon at the end (after
/// the `ssh:` of OpenSSH) rules out a coincidence with the address of a website. Changing this
/// value invalidates all registered keys.
pub const RP_ID: &str = "mrmv:";
/// Name shown by the system when it asks for the key.
pub fn rp_name() -> &'static str {
    lang::pick("Hosts file", "Plik z hostami")
}
/// Length of the salt and of the secret.
pub const SECRET_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("{}", lang::tr!("no hardware key was found", "nie znaleziono klucza sprzętowego"))]
    NoDevice,
    #[error("{}", lang::tr!("more than one hardware key is connected", "podłączono więcej niż jeden klucz sprzętowy"))]
    ManyDevices,
    #[error("{}", lang::tr!("the key requires a PIN", "klucz wymaga PIN-u"))]
    PinRequired,
    #[error("{}", lang::tr!("wrong key PIN", "nieprawidłowy PIN klucza"))]
    PinInvalid {
        /// How many attempts are left, if the key reported it.
        retries: Option<u32>,
    },
    #[error("{}", lang::tr!("the key PIN is blocked", "PIN klucza jest zablokowany"))]
    PinBlocked,
    #[error("{}", lang::tr!("the key suspended PIN checks until it is inserted again", "klucz wstrzymał sprawdzanie PIN-u do ponownego włożenia"))]
    PinAuthBlocked,
    #[error("{}", lang::tr!("the key has no PIN set", "klucz nie ma ustawionego PIN-u"))]
    PinNotSet,
    #[error("{}", lang::tr!("this key is not registered", "ten klucz nie jest zarejestrowany"))]
    NotRegistered,
    #[error("{}", lang::tr!("this key is already registered", "ten klucz jest już zarejestrowany"))]
    AlreadyRegistered,
    #[error("{}", lang::tr!("operation cancelled", "operacja anulowana"))]
    Cancelled,
    #[error("{}", lang::tr!("the time to touch the key ran out", "minął czas na dotknięcie klucza"))]
    Timeout,
    #[error("{}", lang::tr!("the key or the system does not support this feature: {0}", "klucz albo system nie obsługuje tej funkcji: {0}", .0))]
    Unsupported(String),
    #[error("{}", lang::tr!("hardware key error: {0}", "błąd klucza sprzętowego: {0}", .0))]
    Other(String),
}

/// Who asks for the PIN of the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinEntry {
    /// The program: the PIN has to be passed in the call.
    App,
    /// The operating system in its own window: the PIN in the call is ignored.
    System,
}

/// Answer of the key: which credential answered and what secret it returned.
pub struct Secret {
    pub credential: Vec<u8>,
    pub secret: Zeroizing<[u8; SECRET_LEN]>,
}

/// Security key. The calls block until the key is touched, so they must not be made from the event
/// loop thread.
pub trait Authenticator: Send + Sync {
    fn pin_entry(&self) -> PinEntry;

    /// For the diagnostic log: the system interface and the code of its last answer. Empty when
    /// the errors say everything.
    fn details(&self) -> String {
        String::new()
    }

    /// Creates a credential with hmac-secret support on the key and returns its identifier. A key
    /// that already has a credential from the `exclude` list refuses (`AlreadyRegistered`).
    fn register(&self, pin: Option<&str>, exclude: &[Vec<u8>]) -> Result<Vec<u8>, Error>;

    /// Asks the key for the secret for a salt. The key that has one of the credentials from the
    /// list answers.
    fn secret(
        &self,
        credentials: &[Vec<u8>],
        salt: &[u8; SECRET_LEN],
        pin: Option<&str>,
    ) -> Result<Secret, Error>;
}

/// Security key supported on this system, or `None` when there is no such support. `window` is the
/// handle of the main window (Windows: `HWND`) above which the system will show its window.
pub fn platform(window: Option<isize>) -> Option<Box<dyn Authenticator>> {
    #[cfg(target_os = "linux")]
    {
        let _ = window;
        Some(Box::new(linux::HidKey))
    }
    #[cfg(windows)]
    {
        win::WinKey::new(window).map(|k| Box::new(k) as Box<dyn Authenticator>)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = window;
        None
    }
}

/// Salt in the form the key gets: the transformation of the PRF extension from WebAuthn,
/// `SHA-256("WebAuthn PRF" || 0x00 || salt)`. All implementations call this function, thanks to which
/// the same key gives the same secret on every system.
pub fn prf_salt(salt: &[u8; SECRET_LEN]) -> [u8; SECRET_LEN] {
    let mut h = Sha256::new();
    h.update(b"WebAuthn PRF");
    h.update([0u8]);
    h.update(salt);
    h.finalize().into()
}

/// Random challenge for the key. We do not check the signature under it: the proof is the secret
/// that unwraps the data key.
#[cfg(any(target_os = "linux", windows))]
fn challenge() -> Result<[u8; 32], Error> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).map_err(|e| Error::Other(e.to_string()))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prf_salt_matches_webauthn_definition() {
        // Value computed independently: sha256(b"WebAuthn PRF\x00" + bytes(range(32))).
        let salt: [u8; 32] = core::array::from_fn(|i| i as u8);
        let hex: String = prf_salt(&salt).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, EXPECTED);
        assert_ne!(prf_salt(&salt), prf_salt(&[0; 32]));
    }

    const EXPECTED: &str = "dc1f4f3b3d759586245d5de7e2e115d2a056a2df27109db7cef9b4b3a89bb106";
}
