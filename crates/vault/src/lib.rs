//! Encrypted file with the application data.
//!
//! Format (all numbers little-endian): `magic "MRMV" | version u8 | m_cost u32 | t_cost u32 |
//! p_cost u32 | salt[16] | nonce[24] | ciphertext`. The header (the bytes before the ciphertext) is
//! authenticated as AAD, so a modification of it is detected. The key is derived from the master
//! password with Argon2id, the cipher is XChaCha20-Poly1305.
//!
//! Version 2 starts the same way and has `flags u8 | extension_length u16 | extension` after the
//! nonce. It is written by a "protected" file (`Vault::set_protected`), that is one whose document
//! requires an additional factor when it is opened: a program from before version 2 will not open
//! such a file, so it will not skip that requirement or save the file without it. The flags and the
//! extension describe the encryption factors; a file with an unknown flag is rejected.
//!
//! Security keys (flag 1). The extension then has the form `challenge_salt[32] | count u8 |
//! entries`, and an entry is `id_length u16 | credential_id | nonce[24] | wrapped_key[48] |
//! name_length u8 | name`. The file has a random data key. Every registered security key returns
//! its own secret for the challenge salt (the hmac-secret extension of FIDO2), and the data key is
//! wrapped with that secret in the key's entry, so every key opens the file on its own. The key
//! that encrypts the content is derived from the password key and the data key (HKDF-SHA256), so
//! decryption needs both the password and one of the security keys. Changing the password does not
//! need a security key, adding another key does not need the other keys, and removing a key changes
//! the data key and the salt, so it needs the secrets of the keys that stay.
//!
//! Recovery code (flag 2, only together with flag 1). The entry `nonce[24] | wrapped_key[48]` after
//! the list of keys holds the same data key wrapped with a secret from the code (`RecoveryCode`),
//! so the code opens the file in place of a security key, still together with the password. Every
//! change of the data key drops the entry, so removing the code or a security key invalidates the
//! code. A program from before the recovery code rejects a file with this flag.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::Sha256;
use zeroize::Zeroizing;

mod days;
mod recovery;

pub use recovery::RecoveryCode;

pub use days::{DAYS, civil_date, day_file, day_files, keep_day};

const MAGIC: &[u8; 4] = b"MRMV";
/// Marker of a hosts export package. The header layout and the cipher are the same as in the hosts
/// file, but the different marker means that a package cannot be opened, restored or synchronized
/// as a hosts file, and a hosts file cannot be imported as a package.
const EXPORT_MAGIC: &[u8; 4] = b"MRMX";
/// Basic version of the file format (a file without an additional factor).
pub const FORMAT_VERSION: u8 = 1;
/// Version of the format of a file protected with an additional factor.
pub const FORMAT_PROTECTED: u8 = 2;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = 4 + 1 + 12 + SALT_LEN + NONCE_LEN;
/// Fixed part of the version 2 header after the nonce: the flags and the extension length.
const V2_TAIL: usize = 1 + 2;
/// Version 2 header flag: the extension holds the list of security keys.
const FLAG_KEYS: u8 = 1;
/// Version 2 header flag: the data key wrapped with the recovery code follows the list of keys.
const FLAG_RECOVERY: u8 = 2;
/// Length of the secret from a security key and of the challenge salt.
pub const KEY_SECRET_LEN: usize = 32;
/// Maximum number of registered security keys.
pub const MAX_KEYS: usize = 4;
/// Longest credential identifier of a security key.
const MAX_CREDENTIAL: usize = 1024;
/// Longest name of a security key (in bytes).
pub const MAX_KEY_NAME: usize = 64;
/// Wrapped data key: 32 bytes and the authentication tag.
const WRAP_LEN: usize = 32 + 16;
/// Upper limits of the Argon2id parameters accepted from the header (memory in KiB: 1 GiB). They
/// must stay well above `KdfParams::DEFAULT`, because the header may be crafted (import, sync
/// folder), and the limit protects against allocating gigabytes and minutes of computation.
const MAX_M_COST: u32 = 1024 * 1024;
const MAX_T_COST: u32 = 10;
const MAX_P_COST: u32 = 16;
/// Default number of backups kept.
pub const DEFAULT_BACKUPS: usize = 5;
/// Largest file the vault reads into memory. A real hosts file has from a few to a few hundred KiB;
/// a larger one (foreign or damaged, e.g. from the sync folder) is rejected before it is read.
pub const MAX_FILE: u64 = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{}", lang::tr!("I/O error: {}", "błąd wejścia/wyjścia: {}", .0))]
    Io(#[from] io::Error),
    #[error("{}", lang::tr!("this is not a hosts file (bad header)", "to nie jest plik z hostami (zły nagłówek)"))]
    BadMagic,
    #[error("{}", lang::tr!("this is not a hosts export file", "to nie jest plik eksportu hostów"))]
    NotExport,
    #[error("{}", lang::tr!("the file is damaged or truncated", "plik jest uszkodzony lub obcięty"))]
    Truncated,
    #[error("{}", lang::tr!("unsupported format version: {}", "nieobsługiwana wersja formatu: {}", .0))]
    UnsupportedVersion(u8),
    #[error("{}", lang::tr!("the file uses protection that this version of the program does not support", "plik używa zabezpieczeń, których ta wersja programu nie obsługuje"))]
    UnsupportedFeatures,
    #[error("{}", lang::tr!("the file is protected with a hardware key", "plik jest zabezpieczony kluczem sprzętowym"))]
    NeedsKey,
    #[error("{}", lang::tr!("this hardware key does not match the file", "ten klucz sprzętowy nie pasuje do pliku"))]
    KeyRejected,
    #[error("{}", lang::tr!("this recovery code does not match the file", "ten kod odzyskiwania nie pasuje do pliku"))]
    CodeRejected,
    #[error("{}", lang::tr!("the list of hardware keys in the file is damaged", "lista kluczy sprzętowych w pliku jest uszkodzona"))]
    BadKeys,
    #[error("{}", lang::tr!("cannot change hardware keys: {}", "nie można zmienić kluczy sprzętowych: {}", .0))]
    KeyRequest(&'static str),
    #[error("{}", lang::tr!("wrong master password or damaged file", "nieprawidłowe hasło główne albo uszkodzony plik"))]
    Decrypt,
    #[error("{}", lang::tr!("invalid KDF parameters", "nieprawidłowe parametry KDF"))]
    BadKdfParams,
    #[error("{}", lang::tr!("encryption error", "błąd szyfrowania"))]
    Encrypt,
    #[error("{}", serde_text(.0))]
    Serde(#[from] serde_json::Error),
    #[error("{}", lang::tr!("random generator error: {}", "błąd losowania: {}", .0))]
    Random(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Text of a serialization error. The message of `serde_json` quotes values from the decrypted
/// content (e.g. `invalid type: string "..."`), which could be a password, so only the kind of the
/// error and its place are given.
fn serde_text(e: &serde_json::Error) -> String {
    use serde_json::error::Category;
    let (en, pl) = match e.classify() {
        Category::Io => ("read error", "błąd odczytu"),
        Category::Syntax => ("damaged content", "uszkodzona treść"),
        Category::Data => ("unexpected content", "nieoczekiwana treść"),
        Category::Eof => ("truncated content", "ucięta treść"),
    };
    lang::tr!(
        "serialization error: {} (line {}, column {})",
        "błąd serializacji: {} (wiersz {}, kolumna {})",
        lang::pick(en, pl),
        e.line(),
        e.column()
    )
}

/// Argon2id parameters stored in the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// Default values (64 MiB, 3 passes, 1 thread). To be tuned with a benchmark on both platforms.
    pub const DEFAULT: Self = Self {
        m_cost: 64 * 1024,
        t_cost: 3,
        p_cost: 1,
    };
    /// Cheap parameters for tests only.
    pub const FAST_FOR_TESTS: Self = Self {
        m_cost: 8,
        t_cost: 1,
        p_cost: 1,
    };
}

/// Result of `Vault::verify_file`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verified {
    /// The same key, the file is authenticated.
    SameKey,
    /// A different salt (the master password was changed elsewhere): cannot be checked without the
    /// password.
    OtherKey,
}

/// Registered security key: the credential, the name and the data key wrapped with its secret.
#[derive(Clone, PartialEq, Eq)]
struct KeySlot {
    credential: Vec<u8>,
    name: String,
    nonce: [u8; NONCE_LEN],
    wrapped: [u8; WRAP_LEN],
}

/// The data key wrapped with the recovery code.
#[derive(Clone, PartialEq, Eq)]
struct RecoverySlot {
    nonce: [u8; NONCE_LEN],
    wrapped: [u8; WRAP_LEN],
}

/// List of security keys from the header: the shared challenge salt, the entries and the recovery
/// code.
#[derive(Clone)]
struct KeySection {
    salt: [u8; KEY_SECRET_LEN],
    slots: Vec<KeySlot>,
    recovery: Option<RecoverySlot>,
}

/// Whether both files have the same data key (or none). Adding a key or creating the recovery code
/// keeps the data key and the challenge salt, and everything that makes a new data key
/// (`rotate_data_key`, the first key) also draws a new salt, so the salt alone tells it. With the
/// same data key two versions can only differ by keys or a code added to one of them: a removal
/// always changes the salt.
fn same_data_key(a: Option<&KeySection>, b: Option<&KeySection>) -> bool {
    a.map(|k| k.salt) == b.map(|k| k.salt)
}

/// The keys and the recovery code of another version of the open file, whose data key is the same,
/// against the ones of the open file (`Vault::compare_keys`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyDiff {
    /// The other version lacks a security key or the recovery code of the open file.
    pub missing_there: bool,
    /// Both have a recovery code, but not the same one: only one of them can stay.
    pub other_code: bool,
    /// The keys of both versions together are more than `MAX_KEYS`.
    pub too_many: bool,
}

impl KeySection {
    fn has_key(&self, credential: &[u8]) -> bool {
        self.slots.iter().any(|s| s.credential == credential)
    }

    /// Keys of `other` that this list does not have.
    fn missing<'a>(&self, other: &'a KeySection) -> impl Iterator<Item = &'a KeySlot> {
        other.slots.iter().filter(|s| !self.has_key(&s.credential))
    }

    fn flags(&self) -> u8 {
        match self.recovery {
            Some(_) => FLAG_KEYS | FLAG_RECOVERY,
            None => FLAG_KEYS,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.salt);
        out.push(self.slots.len() as u8);
        for s in &self.slots {
            out.extend_from_slice(&(s.credential.len() as u16).to_le_bytes());
            out.extend_from_slice(&s.credential);
            out.extend_from_slice(&s.nonce);
            out.extend_from_slice(&s.wrapped);
            out.push(s.name.len() as u8);
            out.extend_from_slice(s.name.as_bytes());
        }
        if let Some(r) = &self.recovery {
            out.extend_from_slice(&r.nonce);
            out.extend_from_slice(&r.wrapped);
        }
        out
    }

    /// Reads the list from the header extension. The data comes from an untrusted file, so every
    /// length is checked and not a single byte may remain after the last entry. `recovery` says
    /// whether the entry of the recovery code follows the keys.
    fn parse(ext: &[u8], recovery: bool) -> Result<Self> {
        fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
            if rest.len() < n {
                return Err(Error::BadKeys);
            }
            let (head, tail) = rest.split_at(n);
            *rest = tail;
            Ok(head)
        }
        let mut rest = ext;
        let salt = take(&mut rest, KEY_SECRET_LEN)?.try_into().expect("salt");
        let count = usize::from(take(&mut rest, 1)?[0]);
        if count == 0 || count > MAX_KEYS {
            return Err(Error::BadKeys);
        }
        let mut slots = Vec::with_capacity(count);
        for _ in 0..count {
            let id_len = usize::from(u16::from_le_bytes(
                take(&mut rest, 2)?.try_into().expect("2 bytes"),
            ));
            if id_len == 0 || id_len > MAX_CREDENTIAL {
                return Err(Error::BadKeys);
            }
            let credential = take(&mut rest, id_len)?.to_vec();
            let nonce = take(&mut rest, NONCE_LEN)?.try_into().expect("nonce");
            let wrapped = take(&mut rest, WRAP_LEN)?.try_into().expect("key");
            let name_len = usize::from(take(&mut rest, 1)?[0]);
            if name_len > MAX_KEY_NAME {
                return Err(Error::BadKeys);
            }
            let name = std::str::from_utf8(take(&mut rest, name_len)?)
                .map_err(|_| Error::BadKeys)?
                .to_owned();
            if slots.iter().any(|s: &KeySlot| s.credential == credential) {
                return Err(Error::BadKeys);
            }
            slots.push(KeySlot {
                credential,
                name,
                nonce,
                wrapped,
            });
        }
        let recovery = if recovery {
            Some(RecoverySlot {
                nonce: take(&mut rest, NONCE_LEN)?.try_into().expect("nonce"),
                wrapped: take(&mut rest, WRAP_LEN)?.try_into().expect("key"),
            })
        } else {
            None
        };
        if !rest.is_empty() {
            return Err(Error::BadKeys);
        }
        Ok(Self {
            salt,
            slots,
            recovery,
        })
    }

    fn infos(&self) -> Vec<KeyInfo> {
        self.slots
            .iter()
            .map(|s| KeyInfo {
                credential: s.credential.clone(),
                name: s.name.clone(),
            })
            .collect()
    }
}

/// Registered security key as seen from outside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// Credential identifier by which the key recognises that the question is meant for it.
    pub credential: Vec<u8>,
    pub name: String,
}

/// Key that encrypts the content of a file with a security key: it depends on the password key and
/// the data key.
fn content_key(
    pass_key: &[u8; 32],
    data_key: &[u8; 32],
    salt: &[u8; SALT_LEN],
) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(pass_key);
    ikm[32..].copy_from_slice(data_key);
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), ikm.as_ref())
        .expand(b"mrm-content-key-v1", key.as_mut())
        .expect("32 bytes is a valid HKDF output length");
    key
}

/// Key that wraps the data key, derived from the secret of the security key.
fn wrapping_key(secret: &[u8; KEY_SECRET_LEN], salt: &[u8; KEY_SECRET_LEN]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), secret)
        .expand(b"mrm-key-wrap-v1", key.as_mut())
        .expect("32 bytes is a valid HKDF output length");
    key
}

/// Key that wraps the data key, derived from the recovery code. The code is random and long enough
/// for HKDF alone, without a slow function as for a password.
fn recovery_key(code: &RecoveryCode, salt: &[u8; KEY_SECRET_LEN]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), code.secret())
        .expand(b"mrm-recovery-wrap-v1", key.as_mut())
        .expect("32 bytes is a valid HKDF output length");
    key
}

/// AAD of the entry of the recovery code (an entry of a security key has its credential there).
const RECOVERY_AAD: &[u8] = b"mrm-recovery";

/// Wraps the data key with the key `by`. The `aad` binds an entry to its place: for a security key
/// it is the credential identifier, so an entry cannot be attached to a different credential.
fn wrap_data_key(
    by: &[u8; 32],
    aad: &[u8],
    data_key: &[u8; 32],
) -> Result<([u8; NONCE_LEN], [u8; WRAP_LEN])> {
    let nonce = random::<NONCE_LEN>()?;
    let cipher = XChaCha20Poly1305::new_from_slice(by).map_err(|_| Error::Encrypt)?;
    let wrapped = cipher
        .encrypt(&XNonce::from(nonce), Payload { msg: data_key, aad })
        .map_err(|_| Error::Encrypt)?;
    Ok((nonce, wrapped.try_into().map_err(|_| Error::Encrypt)?))
}

/// Unwraps the data key; `None` for a wrong key `by` (a different security key, PIN or code).
fn unwrap_data_key(
    by: &[u8; 32],
    aad: &[u8],
    nonce: &[u8; NONCE_LEN],
    wrapped: &[u8; WRAP_LEN],
) -> Option<Zeroizing<[u8; 32]>> {
    let cipher = XChaCha20Poly1305::new_from_slice(by).ok()?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(&XNonce::from(*nonce), Payload { msg: wrapped, aad })
            .ok()?,
    );
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&plain);
    Some(key)
}

impl KeySection {
    /// Data key unwrapped with the secret of the security key with the given credential.
    fn open_key(
        &self,
        credential: &[u8],
        secret: &[u8; KEY_SECRET_LEN],
    ) -> Option<Zeroizing<[u8; 32]>> {
        let slot = self.slots.iter().find(|s| s.credential == credential)?;
        let by = wrapping_key(secret, &self.salt);
        unwrap_data_key(&by, &slot.credential, &slot.nonce, &slot.wrapped)
    }

    /// Data key unwrapped with the recovery code.
    fn open_recovery(&self, code: &RecoveryCode) -> Option<Zeroizing<[u8; 32]>> {
        let slot = self.recovery.as_ref()?;
        let by = recovery_key(code, &self.salt);
        unwrap_data_key(&by, RECOVERY_AAD, &slot.nonce, &slot.wrapped)
    }
}

/// Open file: it holds the key, so saving does not need another KDF run.
pub struct Vault {
    path: PathBuf,
    /// Key that encrypts the content: the password key or, with a security key, a derivative of the
    /// password and the data key.
    key: Zeroizing<[u8; 32]>,
    /// Key derived from the password (Argon2id). Without a security key it equals `key`.
    pass_key: Zeroizing<[u8; 32]>,
    salt: [u8; SALT_LEN],
    kdf: KdfParams,
    backups: usize,
    /// Saving in version 2 of the format (the file requires an additional factor when it is
    /// opened).
    protected: bool,
    /// Registered security keys.
    keys: Option<KeySection>,
    /// Data key of a file with a security key (unwrapped when the file is opened).
    data_key: Option<Zeroizing<[u8; 32]>>,
}

/// Result of the first step of opening a file.
#[allow(clippy::large_enum_variant)]
pub enum Opened<T> {
    /// The password was enough.
    Ready(Vault, T),
    /// The file also requires a security key.
    NeedsKey(KeyChallenge),
}

/// File with a security key after the password was given: it knows what to ask the key and finishes
/// opening with its answer. Deliberately without `Debug`: it holds the key derived from the
/// password.
pub struct KeyChallenge {
    path: PathBuf,
    data: Vec<u8>,
    header: Header,
    pass_key: Zeroizing<[u8; 32]>,
}

impl KeyChallenge {
    fn section(&self) -> &KeySection {
        self.header
            .keys
            .as_ref()
            .expect("a challenge is created only for a file with keys")
    }

    /// Registered keys: each of them opens the file.
    pub fn keys(&self) -> Vec<KeyInfo> {
        self.section().infos()
    }

    /// Salt for which the security key is to return a secret.
    pub fn salt(&self) -> [u8; KEY_SECRET_LEN] {
        self.section().salt
    }

    /// Finishes opening with the secret returned by the key with the given credential.
    /// `KeyRejected` means that the key or its secret does not match the file, and `Decrypt` that
    /// the key matches but the password was wrong (without the security key the password cannot be
    /// checked) or the file is damaged.
    pub fn finish<T: DeserializeOwned>(
        &self,
        credential: &[u8],
        secret: &[u8; KEY_SECRET_LEN],
    ) -> Result<(Vault, T)> {
        let data_key = self
            .section()
            .open_key(credential, secret)
            .ok_or(Error::KeyRejected)?;
        self.open_with(data_key)
    }

    /// Whether the file can also be opened with a recovery code.
    pub fn has_recovery(&self) -> bool {
        self.section().recovery.is_some()
    }

    /// Finishes opening with the recovery code in place of a security key. `CodeRejected` means a
    /// code of another file or one that is no longer valid, and `Decrypt` as in `finish`.
    pub fn finish_recovery<T: DeserializeOwned>(&self, code: &RecoveryCode) -> Result<(Vault, T)> {
        let data_key = self
            .section()
            .open_recovery(code)
            .ok_or(Error::CodeRejected)?;
        self.open_with(data_key)
    }

    fn open_with<T: DeserializeOwned>(&self, data_key: Zeroizing<[u8; 32]>) -> Result<(Vault, T)> {
        let key = content_key(&self.pass_key, &data_key, &self.header.salt);
        let doc = decrypt(&key, &self.data, &self.header)?;
        Ok((
            Vault {
                path: self.path.clone(),
                key,
                pass_key: self.pass_key.clone(),
                salt: self.header.salt,
                kdf: self.header.kdf,
                backups: DEFAULT_BACKUPS,
                protected: true,
                keys: Some(self.section().clone()),
                data_key: Some(data_key),
            },
            doc,
        ))
    }
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| Error::Random(e.to_string()))?;
    Ok(buf)
}

/// Random bytes from the system generator (e.g. the TOTP secret and the backup codes in the
/// application).
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    random::<N>()
}

fn derive_key(password: &[u8], salt: &[u8], kdf: KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(kdf.m_cost, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|_| Error::BadKdfParams)?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, key.as_mut())
        .map_err(|_| Error::BadKdfParams)?;
    Ok(key)
}

fn encode_header(
    magic: &[u8; 4],
    version: u8,
    kdf: KdfParams,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
    keys: Option<&KeySection>,
) -> Vec<u8> {
    let mut h = Vec::with_capacity(HEADER_LEN + V2_TAIL);
    h.extend_from_slice(magic);
    h.push(version);
    h.extend_from_slice(&kdf.m_cost.to_le_bytes());
    h.extend_from_slice(&kdf.t_cost.to_le_bytes());
    h.extend_from_slice(&kdf.p_cost.to_le_bytes());
    h.extend_from_slice(salt);
    h.extend_from_slice(nonce);
    if version == FORMAT_PROTECTED {
        let ext = keys.map(KeySection::encode).unwrap_or_default();
        h.push(keys.map_or(0, KeySection::flags));
        h.extend_from_slice(&(ext.len() as u16).to_le_bytes());
        h.extend_from_slice(&ext);
    }
    h
}

/// Encrypts a document into the file form: a header with the `magic` marker and the ciphertext.
fn encrypt<T: Serialize>(
    magic: &[u8; 4],
    version: u8,
    key: &[u8; 32],
    kdf: KdfParams,
    salt: &[u8; SALT_LEN],
    keys: Option<&KeySection>,
    doc: &T,
) -> Result<Vec<u8>> {
    // Buffer for the plain JSON with a capacity known in advance: `to_vec` would grow through
    // reallocations, and the abandoned chunks with passwords would not be zeroed.
    let mut counter = Counter(0);
    serde_json::to_writer(&mut counter, doc)?;
    let mut plain = Zeroizing::new(Vec::with_capacity(counter.0));
    serde_json::to_writer(&mut *plain, doc)?;
    let nonce = random::<NONCE_LEN>()?;
    let header = encode_header(magic, version, kdf, salt, &nonce, keys);
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Encrypt)?;
    let ct = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &plain,
                aad: &header,
            },
        )
        .map_err(|_| Error::Encrypt)?;
    let mut out = header;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Byte counter that pretends to be `Write`: it gives the length of the serialization before the
/// real write.
struct Counter(usize);

impl Write for Counter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Unique name of a temporary file next to `path`: `.<name>.<random>.tmp`.
fn tmp_path(path: &Path) -> PathBuf {
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    let rnd = random::<8>().unwrap_or([0; 8]);
    let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    name.push(format!(".{}-{hex}.tmp", std::process::id()));
    path.with_file_name(name)
}

fn too_large() -> Error {
    Error::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        lang::pick(
            "the file is too large for a hosts file (over 64 MiB)",
            "plik jest za duży na plik z hostami (ponad 64 MiB)",
        ),
    ))
}

/// Reads the beginning of a file, enough for its whole header: for `protected_alike_bytes`, without
/// fetching the content of a copy that a cloud client keeps online only.
pub fn read_head(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    // The extension length is a u16, and `parse_header` wants the authentication tag too.
    const HEAD: u64 = (HEADER_LEN + V2_TAIL + u16::MAX as usize + 16) as u64;
    let file = fs::File::open(path)?;
    if file.metadata()?.len() > MAX_FILE {
        return Err(too_large());
    }
    let mut data = Vec::new();
    file.take(HEAD).read_to_end(&mut data)?;
    Ok(data)
}

/// Temporary files of interrupted saves next to the hosts file `path`, older than `age`: a process
/// killed between writing one and `rename` leaves it, and it is a whole version of the file. The
/// names are the ones of `tmp_path` here and in the `sync` crate, also for the copies of the file.
pub fn stale_tmp(path: &Path, age: std::time::Duration) -> Vec<PathBuf> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return Vec::new();
    };
    let prefix = format!(".{name}.");
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(io::Result::ok)
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(&prefix) && n.ends_with(".tmp"))
        })
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter(|e| {
            let modified = e.metadata().and_then(|m| m.modified());
            // A time in the future (another clock) is not old.
            modified.is_ok_and(|t| t.elapsed().is_ok_and(|past| past > age))
        })
        .map(|e| e.path())
        .collect()
}

/// `fs::rename` that waits a moment on Windows for a program that holds one of the files open (an
/// antivirus, a sync client): there the rename is refused until the file is closed.
fn rename(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(windows)]
    for wait in [50, 100, 150] {
        match fs::rename(from, to) {
            // ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION
            Err(e) if matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
                std::thread::sleep(std::time::Duration::from_millis(wait));
            }
            done => return done,
        }
    }
    fs::rename(from, to)
}

/// Reads the whole file if it is not larger than `MAX_FILE`. The read itself also enforces the
/// limit (`take`), because the file may have grown between the size check and the read.
fn read_limited(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    let file = fs::File::open(path)?;
    if file.metadata()?.len() > MAX_FILE {
        return Err(too_large());
    }
    let mut data = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_FILE {
        return Err(too_large());
    }
    Ok(data)
}

/// First half of an atomic save: a temporary file with a unique name in the same directory
/// (`create_new`, so without following a link and without sharing the file with another process;
/// mode 0600 on Unix) and `fsync`. Returns the path of the temporary file, which then goes to the
/// target place through `rename`. On error the temporary file is removed.
fn write_tmp(path: &Path, data: &[u8]) -> io::Result<PathBuf> {
    let mut last = None;
    for _ in 0..8 {
        let tmp = tmp_path(path);
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        match opts.open(&tmp) {
            Ok(mut f) => {
                let res = f.write_all(data).and_then(|()| f.sync_all());
                drop(f);
                return match res {
                    Ok(()) => Ok(tmp),
                    Err(e) => {
                        let _ = fs::remove_file(&tmp);
                        Err(e)
                    }
                };
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| {
        io::Error::other(lang::pick(
            "could not create a temporary file",
            "nie udało się utworzyć pliku tymczasowego",
        ))
    }))
}

/// Makes the directory entry durable after `rename` (Unix; an error is ignored, this is only extra
/// durability).
fn sync_dir(path: &Path) {
    #[cfg(unix)]
    {
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        let _ = fs::File::open(dir).and_then(|d| d.sync_all());
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn backup_path(path: &Path, n: usize) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(format!(".bak{n}"));
    PathBuf::from(p)
}

impl Vault {
    /// Creates a new file with the given document. Refuses to overwrite an existing file.
    pub fn create<T: Serialize>(
        path: impl Into<PathBuf>,
        password: &str,
        kdf: KdfParams,
        doc: &T,
    ) -> Result<Self> {
        let path = path.into();
        if path.exists() {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                lang::pick("the file already exists", "plik już istnieje"),
            )));
        }
        let salt = random::<SALT_LEN>()?;
        let key = derive_key(password.as_bytes(), &salt, kdf)?;
        let v = Self {
            path,
            pass_key: key.clone(),
            key,
            salt,
            kdf,
            backups: DEFAULT_BACKUPS,
            protected: false,
            keys: None,
            data_key: None,
        };
        v.write(doc, false)?;
        Ok(v)
    }

    /// Opens a file and decrypts the document with the password alone. A file with a security key
    /// gives `NeedsKey`; `open_step` is for such a file.
    pub fn open<T: DeserializeOwned>(
        path: impl Into<PathBuf>,
        password: &str,
    ) -> Result<(Self, T)> {
        let path = path.into();
        let data = read_limited(&path)?;
        let h = parse_header(&data)?;
        // A file with a security key is recognised before the KDF: the result would be rejected
        // anyway.
        if h.keys.is_some() {
            return Err(Error::NeedsKey);
        }
        match Self::open_data(path, data, h, password)? {
            Opened::Ready(vault, doc) => Ok((vault, doc)),
            Opened::NeedsKey(_) => Err(Error::NeedsKey),
        }
    }

    /// First step of opening: computes the key from the password. An ordinary file is decrypted
    /// right away, and a file with a security key returns a challenge that finishes opening with
    /// the answer of the key.
    pub fn open_step<T: DeserializeOwned>(
        path: impl Into<PathBuf>,
        password: &str,
    ) -> Result<Opened<T>> {
        let path = path.into();
        let data = read_limited(&path)?;
        let h = parse_header(&data)?;
        Self::open_data(path, data, h, password)
    }

    fn open_data<T: DeserializeOwned>(
        path: PathBuf,
        data: Vec<u8>,
        h: Header,
        password: &str,
    ) -> Result<Opened<T>> {
        let key = derive_key(password.as_bytes(), &h.salt, h.kdf)?;
        if h.keys.is_some() {
            return Ok(Opened::NeedsKey(KeyChallenge {
                path,
                data,
                header: h,
                pass_key: key,
            }));
        }
        let doc = decrypt(&key, &data, &h)?;
        Ok(Opened::Ready(
            Self {
                path,
                pass_key: key.clone(),
                key,
                salt: h.salt,
                kdf: h.kdf,
                backups: DEFAULT_BACKUPS,
                protected: h.version == FORMAT_PROTECTED,
                keys: None,
                data_key: None,
            },
            doc,
        ))
    }

    /// Registered security keys (an empty list when the file does not use them).
    pub fn keys(&self) -> Vec<KeyInfo> {
        self.keys
            .as_ref()
            .map(KeySection::infos)
            .unwrap_or_default()
    }

    /// Challenge salt of a file with security keys. A new key must return a secret for this salt.
    pub fn key_salt(&self) -> Option<[u8; KEY_SECRET_LEN]> {
        self.keys.as_ref().map(|k| k.salt)
    }

    /// New random challenge salt: for the first key and when a key is removed.
    pub fn new_key_salt() -> Result<[u8; KEY_SECRET_LEN]> {
        random::<KEY_SECRET_LEN>()
    }

    /// Registers a security key and saves the file. `secret` is the answer of that key to `salt`:
    /// for the first key the salt is new (`new_key_salt`), for the next ones it must be `key_salt`.
    /// The first key introduces a random data key; the next ones get the same data key in their own
    /// entry, so adding them does not need the other keys. The state in memory changes only after a
    /// successful save.
    pub fn add_key<T: Serialize>(
        &mut self,
        doc: &T,
        name: &str,
        credential: &[u8],
        salt: &[u8; KEY_SECRET_LEN],
        secret: &[u8; KEY_SECRET_LEN],
    ) -> Result<()> {
        let name = name.trim();
        if name.is_empty() || name.len() > MAX_KEY_NAME || name.chars().any(char::is_control) {
            return Err(Error::KeyRequest(lang::pick(
                "the key name must be 1 to 64 bytes long",
                "nazwa klucza musi mieć od 1 do 64 bajtów",
            )));
        }
        if credential.is_empty() || credential.len() > MAX_CREDENTIAL {
            return Err(Error::KeyRequest(lang::pick(
                "invalid credential identifier",
                "nieprawidłowy identyfikator poświadczenia",
            )));
        }
        let (mut section, data_key) = match (&self.keys, &self.data_key) {
            (Some(section), Some(data_key)) => {
                if section.salt != *salt {
                    return Err(Error::KeyRequest(lang::pick(
                        "the secret was computed for a different salt",
                        "sekret policzono dla innej soli",
                    )));
                }
                if section.slots.len() >= MAX_KEYS {
                    return Err(Error::KeyRequest(lang::pick(
                        "the key limit has been reached",
                        "osiągnięto limit kluczy",
                    )));
                }
                if section.slots.iter().any(|s| s.credential == credential) {
                    return Err(Error::KeyRequest(lang::pick(
                        "this key is already registered",
                        "ten klucz jest już zarejestrowany",
                    )));
                }
                (section.clone(), data_key.clone())
            }
            _ => (
                KeySection {
                    salt: *salt,
                    slots: Vec::new(),
                    recovery: None,
                },
                Zeroizing::new(random::<32>()?),
            ),
        };
        let (nonce, wrapped) = wrap_data_key(&wrapping_key(secret, salt), credential, &data_key)?;
        section.slots.push(KeySlot {
            credential: credential.to_vec(),
            name: name.to_owned(),
            nonce,
            wrapped,
        });
        let key = content_key(&self.pass_key, &data_key, &self.salt);
        self.write_state(&key, &self.salt, Some(&section), doc, true)?;
        self.key = key;
        self.keys = Some(section);
        self.data_key = Some(data_key);
        Ok(())
    }

    /// Removes a security key and saves the file. When other keys stay, the file gets a new data
    /// key and a new salt (the removed key will no longer unwrap anything that encrypts new
    /// versions), so `remaining` must hold, for every key that stays, its secret for `new_salt`.
    /// Removing the last key turns this factor off: the content key goes back to the key from the
    /// password. The recovery code stops working in both cases.
    pub fn remove_key<T: Serialize>(
        &mut self,
        doc: &T,
        credential: &[u8],
        new_salt: &[u8; KEY_SECRET_LEN],
        remaining: &[(Vec<u8>, [u8; KEY_SECRET_LEN])],
    ) -> Result<()> {
        let section = self.keys.as_ref().ok_or_else(|| {
            Error::KeyRequest(lang::pick(
                "the file has no hardware keys",
                "plik nie ma kluczy sprzętowych",
            ))
        })?;
        let kept: Vec<KeySlot> = section
            .slots
            .iter()
            .filter(|s| s.credential != credential)
            .cloned()
            .collect();
        if kept.len() == section.slots.len() {
            return Err(Error::KeyRequest(lang::pick(
                "no such key",
                "nie ma takiego klucza",
            )));
        }
        if kept.is_empty() {
            return self.remove_all_keys(doc);
        }
        self.rotate_data_key(doc, kept, new_salt, remaining)
    }

    /// Removes every security key together with the recovery code and saves the file: the master
    /// password alone opens it again. It needs no secrets, so the caller has to check that the user
    /// still has the factor (a key or the recovery code).
    pub fn remove_all_keys<T: Serialize>(&mut self, doc: &T) -> Result<()> {
        let key = self.pass_key.clone();
        self.write_state(&key, &self.salt, None, doc, true)?;
        self.key = key;
        self.keys = None;
        self.data_key = None;
        Ok(())
    }

    /// Saves the file with a new data key and a new challenge salt, wrapped for the keys `kept`.
    /// The recovery code is dropped: nobody but its owner can wrap the new data key with it.
    fn rotate_data_key<T: Serialize>(
        &mut self,
        doc: &T,
        kept: Vec<KeySlot>,
        new_salt: &[u8; KEY_SECRET_LEN],
        remaining: &[(Vec<u8>, [u8; KEY_SECRET_LEN])],
    ) -> Result<()> {
        if self.key_salt() == Some(*new_salt) {
            return Err(Error::KeyRequest(lang::pick(
                "the salt must be new",
                "sól musi być nowa",
            )));
        }
        let data_key = Zeroizing::new(random::<32>()?);
        let mut slots = Vec::with_capacity(kept.len());
        for slot in kept {
            let (_, secret) = remaining
                .iter()
                .find(|(c, _)| *c == slot.credential)
                .ok_or_else(|| {
                    Error::KeyRequest(lang::pick(
                        "the secret of a key that stays is missing",
                        "brak sekretu klucza, który zostaje",
                    ))
                })?;
            let (nonce, wrapped) =
                wrap_data_key(&wrapping_key(secret, new_salt), &slot.credential, &data_key)?;
            slots.push(KeySlot {
                nonce,
                wrapped,
                ..slot
            });
        }
        let section = KeySection {
            salt: *new_salt,
            slots,
            recovery: None,
        };
        let key = content_key(&self.pass_key, &data_key, &self.salt);
        self.write_state(&key, &self.salt, Some(&section), doc, true)?;
        self.key = key;
        self.keys = Some(section);
        self.data_key = Some(data_key);
        Ok(())
    }

    /// Whether a recovery code opens this file.
    pub fn has_recovery(&self) -> bool {
        self.keys.as_ref().is_some_and(|k| k.recovery.is_some())
    }

    /// Whether this recovery code opens the file.
    pub fn recovery_matches(&self, code: &RecoveryCode) -> bool {
        self.keys
            .as_ref()
            .and_then(|k| k.open_recovery(code))
            .is_some()
    }

    /// Adds a recovery code to a file with security keys and saves the file. Like adding a key, it
    /// keeps the data key and needs no keys. An existing code has to be removed first: replacing
    /// only the entry would leave the old code working for whoever has an older copy of the file.
    pub fn add_recovery<T: Serialize>(&mut self, doc: &T, code: &RecoveryCode) -> Result<()> {
        let (Some(section), Some(data_key)) = (&self.keys, &self.data_key) else {
            return Err(Error::KeyRequest(lang::pick(
                "the file has no hardware keys",
                "plik nie ma kluczy sprzętowych",
            )));
        };
        if section.recovery.is_some() {
            return Err(Error::KeyRequest(lang::pick(
                "the file already has a recovery code",
                "plik ma już kod odzyskiwania",
            )));
        }
        let (nonce, wrapped) =
            wrap_data_key(&recovery_key(code, &section.salt), RECOVERY_AAD, data_key)?;
        let mut section = section.clone();
        section.recovery = Some(RecoverySlot { nonce, wrapped });
        self.write_state(&self.key, &self.salt, Some(&section), doc, true)?;
        self.keys = Some(section);
        Ok(())
    }

    /// Removes the recovery code and saves the file. The file gets a new data key, so that the code
    /// together with an older copy does not open new versions; as in `remove_key`, `remaining` must
    /// hold the secret of every security key for `new_salt`.
    pub fn remove_recovery<T: Serialize>(
        &mut self,
        doc: &T,
        new_salt: &[u8; KEY_SECRET_LEN],
        remaining: &[(Vec<u8>, [u8; KEY_SECRET_LEN])],
    ) -> Result<()> {
        let kept = match &self.keys {
            Some(section) if section.recovery.is_some() => section.slots.clone(),
            _ => {
                return Err(Error::KeyRequest(lang::pick(
                    "the file has no recovery code",
                    "plik nie ma kodu odzyskiwania",
                )));
            }
        };
        self.rotate_data_key(doc, kept, new_salt, remaining)
    }

    /// Decrypts another file with the given password, e.g. a backup. A file without security keys
    /// needs only the password. A file with the data key of the open one (also from before another
    /// key was added) uses the one from memory, so the key does not have to be touched. A file with
    /// another data key gives `NeedsKey`.
    pub fn open_sibling<T: DeserializeOwned>(&self, path: &Path, password: &str) -> Result<T> {
        let data = read_limited(path)?;
        let h = parse_header(&data)?;
        let pass_key = derive_key(password.as_bytes(), &h.salt, h.kdf)?;
        let key = match (&h.keys, &self.keys, &self.data_key) {
            (None, _, _) => pass_key,
            (Some(theirs), ours, Some(data_key)) if same_data_key(Some(theirs), ours.as_ref()) => {
                content_key(&pass_key, data_key, &h.salt)
            }
            _ => return Err(Error::NeedsKey),
        };
        decrypt(&key, &data, &h)
    }

    /// Whether nothing opens the file that would not open this one too. `false` means a copy from
    /// before the password changed, a key or the code was removed or the first key was added, which
    /// still opens with what protected the file then. A copy from before another key was added or
    /// the code was created counts as the same. An error means a file that cannot be opened at all.
    /// The header is enough (`read_head`); it is not authenticated here.
    pub fn protected_alike(&self, file: &Path) -> Result<bool> {
        self.protected_alike_bytes(&read_head(file)?)
    }

    /// `protected_alike` for file content already read into memory.
    pub fn protected_alike_bytes(&self, data: &[u8]) -> Result<bool> {
        let h = parse_header(data)?;
        let nothing_more = match (&h.keys, &self.keys) {
            (None, None) => true,
            (Some(theirs), Some(ours)) => {
                theirs.salt == ours.salt
                    && ours.missing(theirs).next().is_none()
                    && (theirs.recovery.is_none() || theirs.recovery == ours.recovery)
            }
            _ => false,
        };
        Ok(h.salt == self.salt && nothing_more)
    }

    /// The list of security keys of another version of this file, when its header can be trusted:
    /// the whole file passes the authentication with the content key from memory and has the same
    /// data key. Without that anyone who can write the file could add an entry of their own.
    fn sibling_keys(&self, data: &[u8]) -> Option<KeySection> {
        let theirs = parse_header(data).ok()?.keys?;
        let same = same_data_key(Some(&theirs), self.keys.as_ref());
        (same && self.verify_bytes(data).ok()? == Verified::SameKey).then_some(theirs)
    }

    /// Compares the security keys and the recovery code of another version of this file with the
    /// ones of this vault. `None` when the version has another data key (a key or the code was
    /// removed on one side), another password, no keys at all while this one has them, or does not
    /// pass the authentication. Two versions without keys have no difference.
    pub fn compare_keys(&self, data: &[u8]) -> Option<KeyDiff> {
        let Some(ours) = &self.keys else {
            let plain = parse_header(data).ok()?.keys.is_none();
            let same = plain && self.verify_bytes(data).ok()? == Verified::SameKey;
            return same.then(KeyDiff::default);
        };
        let theirs = self.sibling_keys(data)?;
        Some(KeyDiff {
            missing_there: theirs.missing(ours).next().is_some()
                || (ours.recovery.is_some() && theirs.recovery.is_none()),
            other_code: ours.recovery.is_some()
                && theirs.recovery.is_some()
                && ours.recovery != theirs.recovery,
            too_many: ours.slots.len() + ours.missing(&theirs).count() > MAX_KEYS,
        })
    }

    /// Saves the document that replaces another version of this file (`other`) and takes over what
    /// that version has besides the keys of this one: security keys added there and a recovery code
    /// created there. They wrap the same data key, so without this a decision to keep this version
    /// would make them useless without a word. Only an authenticated version with the same data key
    /// counts (`compare_keys`), so neither a planted entry nor a removed key or code comes in. When
    /// both have a code, the one of this vault stays, and keys above `MAX_KEYS` are not taken.
    /// Returns whether anything was taken over. The state in memory changes only after a successful
    /// save.
    pub fn save_adopting<T: Serialize>(&mut self, doc: &T, other: &[u8]) -> Result<bool> {
        let (Some(ours), Some(theirs)) = (&self.keys, self.sibling_keys(other)) else {
            self.save(doc)?;
            return Ok(false);
        };
        let mut joined = ours.clone();
        let added: Vec<KeySlot> = ours.missing(&theirs).cloned().collect();
        if joined.slots.len() + added.len() <= MAX_KEYS {
            joined.slots.extend(added);
        }
        if joined.recovery.is_none() {
            joined.recovery = theirs.recovery;
        }
        let taken = joined.slots.len() > ours.slots.len() || joined.recovery != ours.recovery;
        self.write_state(&self.key, &self.salt, Some(&joined), doc, true)?;
        self.keys = Some(joined);
        Ok(taken)
    }

    /// Whether the given password is the current master password. Compares the key derived from the
    /// password with the key in memory, so it also works for a file with a security key, which
    /// cannot be opened with the password alone.
    pub fn check_password(&self, password: &str) -> Result<bool> {
        let key = derive_key(password.as_bytes(), &self.salt, self.kdf)?;
        let diff = key
            .iter()
            .zip(self.pass_key.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        Ok(diff == 0)
    }

    /// Whether the secret of the key with the given credential unwraps the data key of this file,
    /// that is whether this security key would open the file.
    pub fn key_matches(&self, credential: &[u8], secret: &[u8; KEY_SECRET_LEN]) -> bool {
        let (Some(section), Some(data_key)) = (&self.keys, &self.data_key) else {
            return false;
        };
        section
            .open_key(credential, secret)
            .is_some_and(|unwrapped| *unwrapped == **data_key)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Content key that can check a file with the header `h`, or `None` when there is nothing to
    /// check it with. The same salt and the same data key mean the content key from memory (also when
    /// a key or the recovery code was added to only one of them). The same salt and a file without
    /// security keys (e.g. a version from before a key was added, which keeps the salt) mean the
    /// key from the password alone, also in memory. A different salt or another data key: nothing
    /// to check it with.
    fn key_for(&self, h: &Header) -> Option<&[u8; 32]> {
        if h.salt != self.salt {
            return None;
        }
        if same_data_key(h.keys.as_ref(), self.keys.as_ref()) {
            Some(&self.key)
        } else if h.keys.is_none() {
            Some(&self.pass_key)
        } else {
            None
        }
    }

    /// Checks another file with the key from memory, without asking for the password. When the salt
    /// and the KDF parameters in its header are the same as in this vault, it authenticates the
    /// whole file (the header with the KDF parameters is the AAD, so different parameters with the
    /// same salt mean damage) and returns `SameKey` or an error; the same goes for a file with the
    /// same salt and without security keys (checked with the key from the password). A different
    /// salt (the master password was changed elsewhere) or another data key (a security key or the
    /// recovery code was removed) gives `OtherKey` without an error, because there is nothing to
    /// check it with. The decrypted content is zeroed and does not leave the function.
    pub fn verify_file(&self, path: &Path) -> Result<Verified> {
        self.verify_bytes(&read_limited(path)?)
    }

    /// `verify_file` for file content already read into memory.
    pub fn verify_bytes(&self, data: &[u8]) -> Result<Verified> {
        let h = parse_header(data)?;
        let Some(key) = self.key_for(&h) else {
            return Ok(Verified::OtherKey);
        };
        let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Decrypt)?;
        let _plain = Zeroizing::new(
            cipher
                .decrypt(
                    &XNonce::from(h.nonce),
                    Payload {
                        msg: &data[h.len..],
                        aad: &data[..h.len],
                    },
                )
                .map_err(|_| Error::Decrypt)?,
        );
        Ok(Verified::SameKey)
    }

    /// Decrypts another file with the key from memory, without asking for the password (e.g. the
    /// file from the sync folder, to show the differences). The key is chosen as in `verify_file`:
    /// the result is `Some(document)`, and damage or different KDF parameters give an error. A
    /// different salt (the master password changed elsewhere) or another data key gives `None`,
    /// because there is nothing to decrypt it with.
    pub fn read_file<T: DeserializeOwned>(&self, path: &Path) -> Result<Option<T>> {
        self.read_bytes(&read_limited(path)?)
    }

    /// `read_file` for file content already read into memory.
    pub fn read_bytes<T: DeserializeOwned>(&self, data: &[u8]) -> Result<Option<T>> {
        let h = parse_header(data)?;
        let Some(key) = self.key_for(&h) else {
            return Ok(None);
        };
        decrypt(key, data, &h).map(Some)
    }

    /// Whether the file is saved in version 2 of the format.
    pub fn protected(&self) -> bool {
        self.protected
    }

    /// Chooses the format version for the next saves: `true` when the document requires an
    /// additional factor on opening (version 2, which an older program will not open), `false` for
    /// an ordinary file (version 1, readable by an older program too).
    pub fn set_protected(&mut self, protected: bool) {
        self.protected = protected;
    }

    pub fn set_backup_count(&mut self, n: usize) {
        self.backups = n;
    }

    /// Saves the document; before overwriting it rotates the backups `.bak1` (the newest) ...
    /// `.bakN`.
    pub fn save<T: Serialize>(&self, doc: &T) -> Result<()> {
        self.write(doc, true)
    }

    /// Changes the master password: a new salt, a new key, a save of the whole document. The key in
    /// memory changes only after a successful save, so a failed change leaves the old password in
    /// force. With a security key the data key stays the same, so changing the password does not
    /// need the key.
    pub fn change_password<T: Serialize>(&mut self, new_password: &str, doc: &T) -> Result<()> {
        let salt = random::<SALT_LEN>()?;
        let pass_key = derive_key(new_password.as_bytes(), &salt, self.kdf)?;
        let key = match &self.data_key {
            Some(data_key) => content_key(&pass_key, data_key, &salt),
            None => pass_key.clone(),
        };
        self.write_state(&key, &salt, self.keys.as_ref(), doc, true)?;
        self.key = key;
        self.pass_key = pass_key;
        self.salt = salt;
        Ok(())
    }

    fn write<T: Serialize>(&self, doc: &T, rotate: bool) -> Result<()> {
        self.write_state(&self.key, &self.salt, self.keys.as_ref(), doc, rotate)
    }

    /// Save: encryption, a temporary file with `fsync`, and only then the rotation of backups and
    /// `rename`. An error before the rotation (encryption, the temporary file) touches neither the
    /// file nor the `.bakN` backups. An error of `rename` itself happens after the rotation: the
    /// file stays unchanged, the backups are shifted, and `.bak1` is a copy of the current file.
    /// The next attempt then sees the same content in `.bak1` and does not rotate again, so
    /// repeated failures do not push the older backups out.
    fn write_state<T: Serialize>(
        &self,
        key: &[u8; 32],
        salt: &[u8; SALT_LEN],
        keys: Option<&KeySection>,
        doc: &T,
        rotate: bool,
    ) -> Result<()> {
        // The list of security keys exists only in version 2 of the format.
        let version = if self.protected || keys.is_some() {
            FORMAT_PROTECTED
        } else {
            FORMAT_VERSION
        };
        let out = encrypt(MAGIC, version, key, self.kdf, salt, keys, doc)?;
        let tmp = write_tmp(&self.path, &out)?;
        let committed = (|| -> io::Result<()> {
            if rotate && self.backups > 0 && self.path.exists() {
                days::keep_day(&self.path)?;
                self.rotate_backups()?;
            }
            rename(&tmp, &self.path)
        })();
        if let Err(e) = committed {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        sync_dir(&self.path);
        Ok(())
    }

    fn rotate_backups(&self) -> io::Result<()> {
        // Encryption with a random nonce gives different bytes every time, so a `.bak1` equal to
        // the current file is left only by a failed `rename` of the previous save.
        if self.newest_backup_is_current() {
            return Ok(());
        }
        // The backups move only up to the first free number: the ones past a gap stay where they
        // are, and the oldest one is removed only when every number is taken.
        let gap = (1..=self.backups)
            .find(|&n| !backup_path(&self.path, n).exists())
            .unwrap_or(self.backups);
        let last = backup_path(&self.path, gap);
        if last.exists() {
            fs::remove_file(&last)?;
        }
        for n in (1..gap).rev() {
            rename(&backup_path(&self.path, n), &backup_path(&self.path, n + 1))?;
        }
        // A hard link keeps the current file as the newest backup without copying it and without a
        // half-written backup after a failure: the file is always replaced through `rename`, never
        // written in place. A file system without links gets a copy.
        let bak1 = backup_path(&self.path, 1);
        if fs::hard_link(&self.path, &bak1).is_err() {
            fs::copy(&self.path, &bak1)?;
        }
        Ok(())
    }

    /// Whether `.bak1` has exactly the same content as the current file. A read error (e.g. `.bak1`
    /// opened by another process without sharing on Windows) means "no", not a failed save: the
    /// rotation will then move the backup through `rename`, as before this check.
    fn newest_backup_is_current(&self) -> bool {
        let bak1 = backup_path(&self.path, 1);
        let (Ok(a), Ok(b)) = (fs::metadata(&self.path), fs::metadata(&bak1)) else {
            return false;
        };
        if a.len() != b.len() {
            return false;
        }
        match (fs::read(&self.path), fs::read(&bak1)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    }
}

/// Checks without the password that the file has the structure of an MRMV file in a supported
/// version: the magic, the version, a complete header with KDF parameters within the allowed bounds
/// (upper and lower) and a ciphertext at least as long as the authentication tag. It does not check
/// whether the password matches.
pub fn validate_file(path: &Path) -> Result<()> {
    validate_bytes(&read_limited(path)?)
}

/// `validate_file` for file content already read into memory.
pub fn validate_bytes(data: &[u8]) -> Result<()> {
    parse_header(data).map(|_| ())
}

/// Parsed file header.
#[derive(Clone)]
struct Header {
    version: u8,
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    /// Length of the whole header: that many bytes are the AAD, the ciphertext starts at this
    /// point.
    len: usize,
    /// List of security keys (only version 2 with the keys flag).
    keys: Option<KeySection>,
}

fn parse_header(data: &[u8]) -> Result<Header> {
    parse_header_as(MAGIC, data)
}

fn parse_header_as(magic: &[u8; 4], data: &[u8]) -> Result<Header> {
    if data.len() < 4 || &data[..4] != magic {
        return Err(Error::BadMagic);
    }
    if data.len() < HEADER_LEN + 16 {
        return Err(Error::Truncated);
    }
    let version = data[4];
    let (len, keys) = match version {
        FORMAT_VERSION => (HEADER_LEN, None),
        FORMAT_PROTECTED => {
            if data.len() < HEADER_LEN + V2_TAIL + 16 {
                return Err(Error::Truncated);
            }
            let flags = data[HEADER_LEN];
            let ext = usize::from(u16::from_le_bytes([
                data[HEADER_LEN + 1],
                data[HEADER_LEN + 2],
            ]));
            // An unknown flag describes an encryption factor that this version does not know:
            // opening such a file would be wrong, and saving it would lose that data.
            if flags & !(FLAG_KEYS | FLAG_RECOVERY) != 0 {
                return Err(Error::UnsupportedFeatures);
            }
            let start = HEADER_LEN + V2_TAIL;
            if data.len() < start + ext + 16 {
                return Err(Error::Truncated);
            }
            let keys = if flags & FLAG_KEYS != 0 {
                let recovery = flags & FLAG_RECOVERY != 0;
                Some(KeySection::parse(&data[start..start + ext], recovery)?)
            } else if ext != 0 || flags != 0 {
                // An extension without a flag that would describe it, or a recovery code without
                // the keys it stands in for.
                return Err(Error::UnsupportedFeatures);
            } else {
                None
            };
            (start + ext, keys)
        }
        other => return Err(Error::UnsupportedVersion(other)),
    };
    let u32_at = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().expect("4 bytes"));
    let kdf = KdfParams {
        m_cost: u32_at(5),
        t_cost: u32_at(9),
        p_cost: u32_at(13),
    };
    // The header is authenticated only after the key is computed, so the parameters from an
    // untrusted file (e.g. from the sync folder) are limited before the KDF, so as not to allocate
    // terabytes of memory.
    if kdf.m_cost > MAX_M_COST || kdf.t_cost > MAX_T_COST || kdf.p_cost > MAX_P_COST {
        return Err(Error::BadKdfParams);
    }
    // The lower bounds (t_cost = 0, p_cost = 0, too little memory) are rejected only by Argon2:
    // they are checked here so that a file that cannot be opened does not pass the check before a
    // download.
    Params::new(kdf.m_cost, kdf.t_cost, kdf.p_cost, Some(32)).map_err(|_| Error::BadKdfParams)?;
    let salt = data[17..17 + SALT_LEN].try_into().expect("salt");
    let nonce = data[17 + SALT_LEN..HEADER_LEN].try_into().expect("nonce");
    Ok(Header {
        version,
        kdf,
        salt,
        nonce,
        len,
        keys,
    })
}

fn decrypt<T: DeserializeOwned>(key: &[u8; 32], data: &[u8], header: &Header) -> Result<T> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Decrypt)?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(header.nonce),
                Payload {
                    msg: &data[header.len..],
                    aad: &data[..header.len],
                },
            )
            .map_err(|_| Error::Decrypt)?,
    );
    Ok(serde_json::from_slice(&plain)?)
}

/// Reads the document from a backup (e.g. when restoring) with the same password. A backup with a
/// security key gives `NeedsKey`; from an open file it is read by `Vault::open_sibling`.
pub fn open_backup<T: DeserializeOwned>(backup: &Path, password: &str) -> Result<T> {
    let data = read_limited(backup)?;
    let h = parse_header(&data)?;
    if h.keys.is_some() {
        return Err(Error::NeedsKey);
    }
    let key = derive_key(password.as_bytes(), &h.salt, h.kdf)?;
    decrypt(&key, &data, &h)
}

/// Encrypts an export package with the password given at export (its own salt, Argon2id as in the
/// hosts file). Returns the finished file content; writing it is up to the caller.
pub fn seal_export<T: Serialize>(password: &str, kdf: KdfParams, doc: &T) -> Result<Vec<u8>> {
    let salt = random::<SALT_LEN>()?;
    let key = derive_key(password.as_bytes(), &salt, kdf)?;
    encrypt(EXPORT_MAGIC, FORMAT_VERSION, &key, kdf, &salt, None, doc)
}

/// Decrypts an export package. Data without the package marker (a hosts file too) gives
/// `NotExport`, a wrong password or damage gives `Decrypt`. The KDF parameters from the header go
/// through the same bounds as for the hosts file, because the package comes from outside.
pub fn open_export<T: DeserializeOwned>(data: &[u8], password: &str) -> Result<T> {
    let h = parse_header_as(EXPORT_MAGIC, data).map_err(|e| match e {
        Error::BadMagic => Error::NotExport,
        e => e,
    })?;
    // An export package has no security keys: only the file password protects it.
    if h.keys.is_some() {
        return Err(Error::UnsupportedFeatures);
    }
    let key = derive_key(password.as_bytes(), &h.salt, h.kdf)?;
    decrypt(&key, data, &h)
}

/// Whether the data starts like a hosts file (for a clear message when files are mixed up).
pub fn looks_like_vault(data: &[u8]) -> bool {
    data.len() >= 4 && &data[..4] == MAGIC
}

/// Whether the data starts with the marker of a hosts export package (for the message shown when
/// someone points to an export package where the program expects a hosts file).
pub fn looks_like_export(data: &[u8]) -> bool {
    data.starts_with(EXPORT_MAGIC)
}

/// Path of the backup with the number `n` (1 = the newest).
pub fn backup_file(path: &Path, n: usize) -> PathBuf {
    backup_path(path, n)
}

/// Opening factors visible in the file header, without the password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderInfo {
    /// The file requires a security key (a list of keys in the header).
    pub hardware_key: bool,
    /// The file has version 2 of the format (a security key or an additional factor in the
    /// document). A file in version 1 stores only a document without an additional factor.
    pub protected: bool,
    /// Challenge salt of the security keys (`None` without keys).
    pub key_salt: Option<[u8; KEY_SECRET_LEN]>,
    /// Credential identifiers of the registered security keys.
    pub credentials: Vec<Vec<u8>>,
    /// The entry of the recovery code, only to tell whether two files have the same code.
    pub recovery: Option<Vec<u8>>,
}

/// Reads from the header which factors are needed to open the file (the structure as in
/// `validate_bytes`).
pub fn header_info(data: &[u8]) -> Result<HeaderInfo> {
    let h = parse_header(data)?;
    Ok(HeaderInfo {
        hardware_key: h.keys.is_some(),
        protected: h.version == FORMAT_PROTECTED,
        key_salt: h.keys.as_ref().map(|k| k.salt),
        credentials: h
            .keys
            .as_ref()
            .map(|k| k.slots.iter().map(|s| s.credential.clone()).collect())
            .unwrap_or_default(),
        recovery: h
            .keys
            .as_ref()
            .and_then(|k| k.recovery.as_ref())
            .map(|r| r.wrapped.to_vec()),
    })
}

/// Sets the file `backup` as the main file `path` (when the file is missing or damaged). The backup
/// must have the structure of a hosts file and stays in place. An existing main file is not
/// removed: it gets the name `<file>.damaged-<time>`, which the function returns. The backup
/// goes into place through a temporary file and `rename`, so an interrupted operation does not
/// leave half a file.
pub fn promote_backup(path: &Path, backup: &Path) -> Result<Option<PathBuf>> {
    let data = read_limited(backup)?;
    validate_bytes(&data)?;
    let tmp = write_tmp(path, &data)?;
    let aside = if path.exists() {
        let aside = aside_name(path, "damaged");
        if let Err(e) = rename(path, &aside) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        Some(aside)
    } else {
        None
    };
    if let Err(e) = rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    sync_dir(path);
    Ok(aside)
}

/// Free name `<file>.<label>-<time>` (with the suffix `-<n>` when such a name already exists) for a
/// file that is set aside.
fn aside_name(path: &Path, label: &str) -> PathBuf {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{label}-{secs}"));
    let mut aside = PathBuf::from(&name);
    let mut k = 1;
    while aside.exists() {
        let mut next = name.clone();
        next.push(format!("-{k}"));
        aside = PathBuf::from(next);
        k += 1;
    }
    aside
}

/// Sets the file `path` aside under the name `<file>.rejected-<time>` and returns it. It removes
/// nothing: it is for withdrawing a file accepted by `adopt_bytes` that could not be unlocked.
pub fn set_aside(path: &Path) -> Result<PathBuf> {
    let aside = aside_name(path, "rejected");
    rename(path, &aside)?;
    sync_dir(path);
    Ok(aside)
}

/// Writes ready content of a hosts file (e.g. moved from another computer) as `path` when there is
/// no file there yet. The content must have the structure of a hosts file (`validate_bytes`) and
/// fit in `MAX_FILE`; the function does not know the password, so only unlocking will check it. It
/// does not replace an existing file. The write goes through a temporary file and `rename`, like
/// every other one.
pub fn adopt_bytes(path: &Path, data: &[u8]) -> Result<()> {
    if data.len() as u64 > MAX_FILE {
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            lang::pick(
                "the file is too large for a hosts file (over 64 MiB)",
                "plik jest za duży na plik z hostami (ponad 64 MiB)",
            ),
        )));
    }
    validate_bytes(data)?;
    let exists = || {
        Error::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            lang::pick("the file already exists", "plik już istnieje"),
        ))
    };
    if path.exists() {
        return Err(exists());
    }
    let tmp = write_tmp(path, data)?;
    // Second check right before `rename`, which would replace a file created in the meantime.
    if path.exists() {
        let _ = fs::remove_file(&tmp);
        return Err(exists());
    }
    if let Err(e) = rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    sync_dir(path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Serialize, Deserialize, PartialEq, Debug, Clone)]
    struct Doc {
        hosts: Vec<String>,
    }

    fn doc(n: usize) -> Doc {
        Doc {
            hosts: (0..n).map(|i| format!("h{i}")).collect(),
        }
    }

    /// Path of a file in a separate temporary directory that disappears together with the value.
    struct Tmp {
        dir: PathBuf,
        file: PathBuf,
    }

    impl std::ops::Deref for Tmp {
        type Target = PathBuf;
        fn deref(&self) -> &PathBuf {
            &self.file
        }
    }

    impl AsRef<Path> for Tmp {
        fn as_ref(&self) -> &Path {
            &self.file
        }
    }

    impl From<&Tmp> for PathBuf {
        fn from(t: &Tmp) -> PathBuf {
            t.file.clone()
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn tmp(name: &str) -> Tmp {
        let dir = std::env::temp_dir().join(format!("mrm-vault-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Tmp {
            file: dir.join("hosts.mrm"),
            dir,
        }
    }

    /// Takes the file's directory away for a moment, so the save fails before `rename` and before
    /// the rotation.
    fn block_dir(p: &Tmp) -> PathBuf {
        let moved = p.dir.with_extension("moved");
        fs::rename(&p.dir, &moved).unwrap();
        moved
    }

    fn unblock_dir(p: &Tmp, moved: PathBuf) {
        fs::rename(moved, &p.dir).unwrap();
    }

    fn leftovers(p: &Tmp) -> usize {
        fs::read_dir(&p.dir)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".tmp")
            })
            .count()
    }

    #[test]
    fn round_trip() {
        let p = tmp("rt");
        Vault::create(&p, "hidden", KdfParams::FAST_FOR_TESTS, &doc(3)).unwrap();
        let (_, d): (_, Doc) = Vault::open(&p, "hidden").unwrap();
        assert_eq!(d, doc(3));
    }

    #[test]
    fn wrong_password() {
        let p = tmp("pw");
        Vault::create(&p, "hidden", KdfParams::FAST_FOR_TESTS, &doc(1)).unwrap();
        assert!(matches!(
            Vault::open::<Doc>(&p, "other-pass"),
            Err(Error::Decrypt)
        ));
    }

    #[test]
    fn corrupted_byte_in_body_and_header() {
        let p = tmp("corrupt");
        Vault::create(&p, "x", KdfParams::FAST_FOR_TESTS, &doc(2)).unwrap();
        let orig = fs::read(&p).unwrap();
        for idx in [orig.len() - 1, 5 + 4 /* t_cost */ + 1, 20] {
            let mut bad = orig.clone();
            bad[idx] ^= 1;
            fs::write(&p, &bad).unwrap();
            assert!(Vault::open::<Doc>(&p, "x").is_err(), "byte {idx}");
        }
    }

    #[test]
    fn bad_magic_truncated_and_future_version() {
        let p = tmp("hdr");
        fs::write(&p, b"not a file").unwrap();
        assert!(matches!(Vault::open::<Doc>(&p, "x"), Err(Error::BadMagic)));
        fs::write(&p, b"MRMV\x01abc").unwrap();
        assert!(matches!(Vault::open::<Doc>(&p, "x"), Err(Error::Truncated)));
        let q = tmp("v2b");
        Vault::create(&q, "x", KdfParams::FAST_FOR_TESTS, &doc(0)).unwrap();
        let mut d = fs::read(&q).unwrap();
        d[4] = 99;
        fs::write(&q, d).unwrap();
        assert!(matches!(
            Vault::open::<Doc>(&q, "x"),
            Err(Error::UnsupportedVersion(99))
        ));
    }

    #[test]
    fn save_changes_nonce_and_rotates_backups() {
        let p = tmp("bak");
        let mut v = Vault::create(&p, "x", KdfParams::FAST_FOR_TESTS, &doc(0)).unwrap();
        v.set_backup_count(2);
        let first = fs::read(&p).unwrap();
        for n in 1..=3 {
            v.save(&doc(n)).unwrap();
        }
        assert_ne!(
            first[17 + SALT_LEN..HEADER_LEN],
            fs::read(&p).unwrap()[17 + SALT_LEN..HEADER_LEN]
        );
        assert!(backup_file(&p, 1).exists() && backup_file(&p, 2).exists());
        assert!(!backup_file(&p, 3).exists());
        let b1: Doc = open_backup(&backup_file(&p, 1), "x").unwrap();
        let b2: Doc = open_backup(&backup_file(&p, 2), "x").unwrap();
        assert_eq!((b1, b2), (doc(2), doc(1)));
    }

    #[test]
    fn rotation_stops_at_the_first_free_number() {
        let p = tmp("bak-gap");
        let mut v = Vault::create(&p, "x", KdfParams::FAST_FOR_TESTS, &doc(0)).unwrap();
        v.set_backup_count(3);
        for n in 1..=3 {
            v.save(&doc(n)).unwrap();
        }
        // bak1 = doc(2), bak2 = doc(1), bak3 = doc(0); a gap at 2 is made by hand.
        fs::remove_file(backup_file(&p, 2)).unwrap();
        v.save(&doc(4)).unwrap();
        let read = |n| open_backup::<Doc>(&backup_file(&p, n), "x").unwrap();
        // The oldest backup past the gap was not removed.
        assert_eq!((read(1), read(2), read(3)), (doc(3), doc(2), doc(0)));
        // The newest backup is a separate file from the current one after the next save.
        v.save(&doc(5)).unwrap();
        assert_eq!(read(1), doc(4));
        assert_eq!(Vault::open::<Doc>(&p, "x").unwrap().1, doc(5));
    }

    #[test]
    fn change_password() {
        let p = tmp("chpw");
        let mut v = Vault::create(&p, "old-pass", KdfParams::FAST_FOR_TESTS, &doc(2)).unwrap();
        v.change_password("new-pass", &doc(2)).unwrap();
        assert!(Vault::open::<Doc>(&p, "old-pass").is_err());
        assert_eq!(Vault::open::<Doc>(&p, "new-pass").unwrap().1, doc(2));
    }

    #[test]
    fn failed_password_change_keeps_old_password() {
        let p = tmp("chpw-fail");
        let mut v = Vault::create(&p, "old-pass", KdfParams::FAST_FOR_TESTS, &doc(1)).unwrap();
        let blocker = block_dir(&p);
        assert!(v.change_password("new-pass", &doc(1)).is_err());
        unblock_dir(&p, blocker);
        // The next ordinary save still uses the old password.
        v.save(&doc(2)).unwrap();
        assert_eq!(Vault::open::<Doc>(&p, "old-pass").unwrap().1, doc(2));
        assert!(Vault::open::<Doc>(&p, "new-pass").is_err());
    }

    #[test]
    fn failed_save_does_not_rotate_backups() {
        let p = tmp("bak-fail");
        let mut v = Vault::create(&p, "x", KdfParams::FAST_FOR_TESTS, &doc(0)).unwrap();
        v.set_backup_count(3);
        v.save(&doc(1)).unwrap();
        let blocker = block_dir(&p);
        for _ in 0..3 {
            assert!(v.save(&doc(9)).is_err());
        }
        unblock_dir(&p, blocker);
        assert!(
            !backup_file(&p, 2).exists(),
            "failed saves do not rotate the backups"
        );
        let b1: Doc = open_backup(&backup_file(&p, 1), "x").unwrap();
        assert_eq!(b1, doc(0));
        assert_eq!(Vault::open::<Doc>(&p, "x").unwrap().1, doc(1));
    }

    #[test]
    fn validate_file_checks_structure_without_password() {
        let p = tmp("validate");
        Vault::create(&p, "x", KdfParams::FAST_FOR_TESTS, &doc(0)).unwrap();
        validate_file(&p).unwrap();
        let data = fs::read(&p).unwrap();
        fs::write(&p, &data[..30]).unwrap();
        assert!(matches!(validate_file(&p), Err(Error::Truncated)));
        fs::write(&p, &data[..HEADER_LEN + 15]).unwrap();
        assert!(matches!(validate_file(&p), Err(Error::Truncated)));
        fs::write(&p, b"not mrmv, but longer than the header and the tag").unwrap();
        assert!(matches!(validate_file(&p), Err(Error::BadMagic)));
        let mut bad = data.clone();
        bad[4] = 9;
        fs::write(&p, &bad).unwrap();
        assert!(matches!(
            validate_file(&p),
            Err(Error::UnsupportedVersion(9))
        ));
        assert!(validate_file(&p.with_extension("missing")).is_err());
    }

    #[test]
    fn verify_file_same_key_corrupted_and_other_key() {
        let p = tmp("verify");
        let v = Vault::create(&p, "x", KdfParams::FAST_FOR_TESTS, &doc(20)).unwrap();
        assert_eq!(v.verify_file(&p).unwrap(), Verified::SameKey);
        // A save changes the nonce but not the salt: the file still uses the same key.
        v.save(&doc(21)).unwrap();
        assert_eq!(v.verify_file(&p).unwrap(), Verified::SameKey);
        let data = fs::read(&p).unwrap();
        // Truncated in the middle of the ciphertext.
        let cut = p.with_extension("truncated");
        fs::write(&cut, &data[..HEADER_LEN + (data.len() - HEADER_LEN) / 2]).unwrap();
        assert!(matches!(v.verify_file(&cut), Err(Error::Decrypt)));
        // A changed byte of the ciphertext.
        let mut bad = data.clone();
        *bad.last_mut().unwrap() ^= 1;
        fs::write(&cut, &bad).unwrap();
        assert!(matches!(v.verify_file(&cut), Err(Error::Decrypt)));
        // A different password (a different salt): cannot be checked, but without an error.
        let other = p.with_extension("other");
        Vault::create(&other, "y", KdfParams::FAST_FOR_TESTS, &doc(1)).unwrap();
        assert_eq!(v.verify_file(&other).unwrap(), Verified::OtherKey);
        // A damaged structure is still an error.
        fs::write(&cut, &data[..30]).unwrap();
        assert!(matches!(v.verify_file(&cut), Err(Error::Truncated)));
    }

    #[test]
    fn absurd_kdf_params_are_rejected_before_kdf() {
        let p = tmp("kdf-limit");
        Vault::create(&p, "x", KdfParams::FAST_FOR_TESTS, &doc(0)).unwrap();
        let mut data = fs::read(&p).unwrap();
        data[5..9].copy_from_slice(&u32::MAX.to_le_bytes());
        fs::write(&p, &data).unwrap();
        assert!(matches!(
            Vault::open::<Doc>(&p, "x"),
            Err(Error::BadKdfParams)
        ));
        // 2 GiB of memory is more than the limit.
        let mut data = fs::read(&p).unwrap();
        data[5..9].copy_from_slice(&(2u32 * 1024 * 1024).to_le_bytes());
        fs::write(&p, &data).unwrap();
        assert!(matches!(validate_file(&p), Err(Error::BadKdfParams)));
    }

    #[test]
    fn default_kdf_fits_limits() {
        let d = KdfParams::DEFAULT;
        assert!(d.m_cost <= MAX_M_COST && d.t_cost <= MAX_T_COST && d.p_cost <= MAX_P_COST);
    }

    #[test]
    fn invalid_kdf_params_are_rejected_before_download() {
        let p = tmp("kdf-low");
        let v = Vault::create(&p, "x", KdfParams::FAST_FOR_TESTS, &doc(0)).unwrap();
        let orig = fs::read(&p).unwrap();
        // t_cost = 0, p_cost = 0 and m_cost < 8 * p_cost.
        for (range, val) in [(9..13, 0u32), (13..17, 0), (5..9, 7)] {
            let mut bad = orig.clone();
            bad[range].copy_from_slice(&val.to_le_bytes());
            fs::write(&p, &bad).unwrap();
            assert!(matches!(validate_file(&p), Err(Error::BadKdfParams)));
            assert!(matches!(v.verify_file(&p), Err(Error::BadKdfParams)));
        }
    }

    #[test]
    fn verify_file_same_salt_other_kdf_is_corruption() {
        let p = tmp("verify-kdf");
        let v = Vault::create(&p, "x", KdfParams::FAST_FOR_TESTS, &doc(2)).unwrap();
        let mut data = fs::read(&p).unwrap();
        data[5..9].copy_from_slice(&16u32.to_le_bytes());
        fs::write(&p, &data).unwrap();
        validate_file(&p).unwrap();
        assert!(matches!(v.verify_file(&p), Err(Error::Decrypt)));
    }

    #[test]
    fn write_does_not_follow_symlinks_and_leaves_no_temp_files() {
        let p = tmp("tmp-names");
        let v = Vault::create(&p, "x", KdfParams::FAST_FOR_TESTS, &doc(1)).unwrap();
        #[cfg(unix)]
        {
            // The former fixed name of the temporary file must not redirect the save.
            let victim = p.dir.join("victim.txt");
            fs::write(&victim, b"untouched").unwrap();
            std::os::unix::fs::symlink(&victim, p.dir.join("hosts.mrm.tmp")).unwrap();
            v.save(&doc(2)).unwrap();
            assert_eq!(fs::read(&victim).unwrap(), b"untouched");
            assert_eq!(Vault::open::<Doc>(&p, "x").unwrap().1, doc(2));
            fs::remove_file(p.dir.join("hosts.mrm.tmp")).unwrap();
        }
        assert_eq!(leftovers(&p), 0);
        let blocker = block_dir(&p);
        assert!(v.save(&doc(3)).is_err());
        unblock_dir(&p, blocker);
        assert_eq!(leftovers(&p), 0);
    }

    #[cfg(unix)]
    #[test]
    fn file_and_backups_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let p = tmp("mode");
        let v = Vault::create(&p, "x", KdfParams::FAST_FOR_TESTS, &doc(0)).unwrap();
        v.save(&doc(1)).unwrap();
        for f in [p.to_path_buf(), backup_file(&p, 1)] {
            let mode = fs::metadata(&f).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{}", f.display());
        }
    }

    #[test]
    fn protected_file_uses_version_2_and_round_trips() {
        let p = tmp("v2");
        let mut v = Vault::create(&p, "main-pass", KdfParams::FAST_FOR_TESTS, &doc(1)).unwrap();
        assert!(!v.protected());
        assert_eq!(fs::read(&p).unwrap()[4], FORMAT_VERSION);
        // Protected file: version 2, empty flags and extension, the content readable with the same
        // password.
        v.set_protected(true);
        v.save(&doc(2)).unwrap();
        let data = fs::read(&p).unwrap();
        assert_eq!(data[4], FORMAT_PROTECTED);
        assert_eq!(&data[HEADER_LEN..HEADER_LEN + V2_TAIL], &[0, 0, 0]);
        validate_file(&p).unwrap();
        assert_eq!(v.verify_file(&p).unwrap(), Verified::SameKey);
        assert_eq!(v.read_file::<Doc>(&p).unwrap(), Some(doc(2)));
        let (reopened, back) = Vault::open::<Doc>(&p, "main-pass").unwrap();
        assert_eq!(back, doc(2));
        assert!(reopened.protected());
        // A backup from before the protection (version 1) still reads, the new one is in version 2.
        assert_eq!(
            open_backup::<Doc>(&backup_file(&p, 1), "main-pass").unwrap(),
            doc(1)
        );
        v.save(&doc(3)).unwrap();
        assert_eq!(fs::read(backup_file(&p, 1)).unwrap()[4], FORMAT_PROTECTED);
        assert_eq!(
            open_backup::<Doc>(&backup_file(&p, 1), "main-pass").unwrap(),
            doc(2)
        );
        // Changing the password keeps the protection, removing the protection goes back to version
        // 1.
        v.change_password("new-pass", &doc(3)).unwrap();
        assert_eq!(fs::read(&p).unwrap()[4], FORMAT_PROTECTED);
        assert_eq!(Vault::open::<Doc>(&p, "new-pass").unwrap().1, doc(3));
        v.set_protected(false);
        v.save(&doc(4)).unwrap();
        assert_eq!(fs::read(&p).unwrap()[4], FORMAT_VERSION);
        assert!(!Vault::open::<Doc>(&p, "new-pass").unwrap().0.protected());
    }

    #[test]
    fn version_2_tail_is_authenticated_and_unknown_features_are_refused() {
        let p = tmp("v2-tail");
        let mut v = Vault::create(&p, "main-pass", KdfParams::FAST_FOR_TESTS, &doc(1)).unwrap();
        v.set_protected(true);
        v.save(&doc(2)).unwrap();
        let good = fs::read(&p).unwrap();
        // An unknown flag and a non-empty extension: the file requires a newer program.
        let mut flagged = good.clone();
        flagged[HEADER_LEN] = 2;
        fs::write(&p, &flagged).unwrap();
        assert!(matches!(
            Vault::open::<Doc>(&p, "main-pass"),
            Err(Error::UnsupportedFeatures)
        ));
        assert!(matches!(validate_file(&p), Err(Error::UnsupportedFeatures)));
        let mut extended = good.clone();
        extended[HEADER_LEN + 1] = 4;
        fs::write(&p, &extended).unwrap();
        assert!(matches!(
            Vault::open::<Doc>(&p, "main-pass"),
            Err(Error::UnsupportedFeatures)
        ));
        // Changing the version number alone (2 to 1 or 1 to 2) breaks the authentication: the
        // protection cannot be "removed" from a file without the password, nor forged.
        let mut downgraded = good.clone();
        downgraded[4] = FORMAT_VERSION;
        fs::write(&p, &downgraded).unwrap();
        assert!(matches!(
            Vault::open::<Doc>(&p, "main-pass"),
            Err(Error::Decrypt)
        ));
        // Truncation within the tail of the header.
        fs::write(&p, &good[..HEADER_LEN + V2_TAIL + 15]).unwrap();
        assert!(matches!(
            Vault::open::<Doc>(&p, "main-pass"),
            Err(Error::Truncated)
        ));
        // A version unknown to both formats.
        let mut future = good.clone();
        future[4] = 3;
        fs::write(&p, &future).unwrap();
        assert!(matches!(
            Vault::open::<Doc>(&p, "main-pass"),
            Err(Error::UnsupportedVersion(3))
        ));
        // An export package stays in version 1.
        let sealed = seal_export("export-pass", KdfParams::FAST_FOR_TESTS, &doc(1)).unwrap();
        assert_eq!(sealed[4], FORMAT_VERSION);
    }

    #[test]
    fn read_file_decrypts_same_key_and_declines_other_key() {
        let p = tmp("read-file");
        let v = Vault::create(&p, "main-pass", KdfParams::FAST_FOR_TESTS, &doc(1)).unwrap();
        // Copy of the file with later content (the same key, like the file from the sync folder).
        let other = p.dir.join("remote.mrm");
        v.save(&doc(3)).unwrap();
        fs::copy(&*p, &other).unwrap();
        v.save(&doc(1)).unwrap();
        assert_eq!(v.read_file::<Doc>(&other).unwrap(), Some(doc(3)));
        // A damaged byte of the content: an error, not an empty result.
        let mut bytes = fs::read(&other).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        let broken = p.dir.join("damaged.mrm");
        fs::write(&broken, &bytes).unwrap();
        assert!(matches!(v.read_file::<Doc>(&broken), Err(Error::Decrypt)));
        // A file with a different password (a different salt): cannot be read without the password.
        let foreign = p.dir.join("foreign.mrm");
        Vault::create(&foreign, "other-pass", KdfParams::FAST_FOR_TESTS, &doc(2)).unwrap();
        assert_eq!(v.read_file::<Doc>(&foreign).unwrap(), None);
        // This is not a hosts file.
        let junk = p.dir.join("junk.mrm");
        fs::write(&junk, b"anything").unwrap();
        assert!(matches!(v.read_file::<Doc>(&junk), Err(Error::BadMagic)));
        assert!(matches!(
            v.read_file::<Doc>(&p.dir.join("missing.mrm")),
            Err(Error::Io(_))
        ));
    }

    #[test]
    fn export_round_trip_and_separation_from_vault_files() {
        let doc = doc(2);
        let sealed = seal_export("export-pass", KdfParams::FAST_FOR_TESTS, &doc).unwrap();
        assert_eq!(&sealed[..4], b"MRMX");
        assert!(!looks_like_vault(&sealed));
        let back: Doc = open_export(&sealed, "export-pass").unwrap();
        assert_eq!(back, doc);
        // Every export has its own salt and nonce.
        let again = seal_export("export-pass", KdfParams::FAST_FOR_TESTS, &doc).unwrap();
        assert_ne!(sealed, again);
        // A wrong password, a damaged byte of the content and of the header.
        assert!(matches!(
            open_export::<Doc>(&sealed, "other-pass"),
            Err(Error::Decrypt)
        ));
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(matches!(
            open_export::<Doc>(&bad, "export-pass"),
            Err(Error::Decrypt)
        ));
        let mut bad = sealed.clone();
        bad[20] ^= 1;
        assert!(matches!(
            open_export::<Doc>(&bad, "export-pass"),
            Err(Error::Decrypt)
        ));
        assert!(matches!(
            open_export::<Doc>(&sealed[..30], "export-pass"),
            Err(Error::Truncated)
        ));
        // A package is not a hosts file: it will not open or pass validation.
        let path = tmp("export-as-vault");
        fs::write(&path, &sealed).unwrap();
        assert!(matches!(validate_file(&path), Err(Error::BadMagic)));
        assert!(matches!(
            Vault::open::<Doc>(&path, "export-pass"),
            Err(Error::BadMagic)
        ));
        // And a hosts file is not a package, even with the same password.
        let path = tmp("vault-as-export");
        Vault::create(&path, "export-pass", KdfParams::FAST_FOR_TESTS, &doc).unwrap();
        let data = fs::read(&*path).unwrap();
        assert!(looks_like_vault(&data));
        assert!(matches!(
            open_export::<Doc>(&data, "export-pass"),
            Err(Error::NotExport)
        ));
    }

    /// Pretend security key: the secret depends on the device key, the credential and the salt,
    /// just like the hmac-secret answer of a real key.
    fn device_secret(
        device: u8,
        credential: &[u8],
        salt: &[u8; KEY_SECRET_LEN],
    ) -> [u8; KEY_SECRET_LEN] {
        use sha2::Digest;
        let mut h = Sha256::new();
        h.update([device]);
        h.update(credential);
        h.update(salt);
        h.finalize().into()
    }

    /// Opens the file with the password and the key with the given device and credential.
    fn open_with_key(
        p: &Tmp,
        password: &str,
        device: u8,
        credential: &[u8],
    ) -> Result<(Vault, Doc)> {
        match Vault::open_step::<Doc>(p, password)? {
            Opened::Ready(..) => panic!("the file does not require a key"),
            Opened::NeedsKey(ch) => {
                let secret = device_secret(device, credential, &ch.salt());
                ch.finish(credential, &secret)
            }
        }
    }

    #[test]
    fn hardware_key_is_required_together_with_password() {
        let p = tmp("key");
        let mut v = Vault::create(&p, "main-pass", KdfParams::FAST_FOR_TESTS, &doc(1)).unwrap();
        assert!(v.keys().is_empty());
        assert_eq!(v.key_salt(), None);
        let salt = Vault::new_key_salt().unwrap();
        v.add_key(
            &doc(2),
            " Blue ",
            b"cred-a",
            &salt,
            &device_secret(1, b"cred-a", &salt),
        )
        .unwrap();
        assert_eq!(v.key_salt(), Some(salt));
        assert_eq!(
            v.keys(),
            vec![KeyInfo {
                credential: b"cred-a".to_vec(),
                name: "Blue".into()
            }]
        );
        // The file has version 2 with the keys flag, and neither the secret nor the data key lies
        // in it in the clear.
        let data = fs::read(&p).unwrap();
        assert_eq!(data[4], FORMAT_PROTECTED);
        assert_eq!(data[HEADER_LEN], FLAG_KEYS);
        let secret = device_secret(1, b"cred-a", &salt);
        assert!(!data.windows(32).any(|w| w == secret));
        // The password alone is not enough, neither through `open` nor through a backup.
        assert!(matches!(
            Vault::open::<Doc>(&p, "main-pass"),
            Err(Error::NeedsKey)
        ));
        assert!(matches!(
            open_backup::<Doc>(&p, "main-pass"),
            Err(Error::NeedsKey)
        ));
        validate_file(&p).unwrap();
        // The password and the key open the file, and a save keeps the list of keys.
        let (reopened, back) = open_with_key(&p, "main-pass", 1, b"cred-a").unwrap();
        assert_eq!(back, doc(2));
        assert_eq!(reopened.keys(), v.keys());
        assert!(reopened.protected());
        reopened.save(&doc(3)).unwrap();
        assert_eq!(
            open_with_key(&p, "main-pass", 1, b"cred-a").unwrap().1,
            doc(3)
        );
        // A different device with the same credential, an unknown credential and a wrong secret.
        assert!(matches!(
            open_with_key(&p, "main-pass", 2, b"cred-a"),
            Err(Error::KeyRejected)
        ));
        assert!(matches!(
            open_with_key(&p, "main-pass", 1, b"cred-x"),
            Err(Error::KeyRejected)
        ));
        // A good key and a wrong password: the key matches, but the content does not decrypt.
        assert!(matches!(
            open_with_key(&p, "wrong-pass", 1, b"cred-a"),
            Err(Error::Decrypt)
        ));
        // Checking the key and the password on an open file.
        assert!(reopened.key_matches(b"cred-a", &secret));
        assert!(!reopened.key_matches(b"cred-a", &device_secret(2, b"cred-a", &salt)));
        assert!(!reopened.key_matches(b"cred-x", &secret));
        assert!(reopened.check_password("main-pass").unwrap());
        assert!(!reopened.check_password("other-pass").unwrap());
        // The challenge can be used again after a failed attempt.
        let Opened::NeedsKey(ch) = Vault::open_step::<Doc>(&p, "main-pass").unwrap() else {
            panic!("the file requires a key");
        };
        assert_eq!(ch.keys().len(), 1);
        assert!(matches!(
            ch.finish::<Doc>(b"cred-a", &[0; KEY_SECRET_LEN]),
            Err(Error::KeyRejected)
        ));
        let good = device_secret(1, b"cred-a", &ch.salt());
        assert_eq!(ch.finish::<Doc>(b"cred-a", &good).unwrap().1, doc(3));
    }

    #[test]
    fn second_key_password_change_and_key_removal() {
        let p = tmp("keys");
        let mut v = Vault::create(&p, "main-pass", KdfParams::FAST_FOR_TESTS, &doc(1)).unwrap();
        let salt = Vault::new_key_salt().unwrap();
        v.add_key(
            &doc(1),
            "A",
            b"cred-a",
            &salt,
            &device_secret(1, b"cred-a", &salt),
        )
        .unwrap();
        // Second key: a secret for the same salt, without the first key taking part.
        let other = Vault::new_key_salt().unwrap();
        assert!(matches!(
            v.add_key(
                &doc(1),
                "B",
                b"cred-b",
                &other,
                &device_secret(2, b"cred-b", &other)
            ),
            Err(Error::KeyRequest(_))
        ));
        v.add_key(
            &doc(1),
            "B",
            b"cred-b",
            &salt,
            &device_secret(2, b"cred-b", &salt),
        )
        .unwrap();
        assert_eq!(v.keys().len(), 2);
        assert_eq!(
            open_with_key(&p, "main-pass", 1, b"cred-a").unwrap().1,
            doc(1)
        );
        assert_eq!(
            open_with_key(&p, "main-pass", 2, b"cred-b").unwrap().1,
            doc(1)
        );
        // A repeated registration, a bad name and an empty credential are rejected without a save.
        let before = fs::read(&p).unwrap();
        for (name, cred) in [("A2", &b"cred-a"[..]), ("", b"cred-c"), ("C", b"")] {
            assert!(matches!(
                v.add_key(&doc(1), name, cred, &salt, &device_secret(3, cred, &salt)),
                Err(Error::KeyRequest(_))
            ));
        }
        assert_eq!(fs::read(&p).unwrap(), before);

        // Changing the password needs no key; the old password stops working with every key.
        v.change_password("new-pass", &doc(2)).unwrap();
        assert_eq!(
            open_with_key(&p, "new-pass", 1, b"cred-a").unwrap().1,
            doc(2)
        );
        assert_eq!(
            open_with_key(&p, "new-pass", 2, b"cred-b").unwrap().1,
            doc(2)
        );
        assert!(matches!(
            open_with_key(&p, "main-pass", 1, b"cred-a"),
            Err(Error::Decrypt)
        ));
        v.save(&doc(3)).unwrap();
        assert_eq!(
            open_with_key(&p, "new-pass", 2, b"cred-b").unwrap().1,
            doc(3)
        );

        // Removing key A: a new salt and the secret of key B for it.
        let new_salt = Vault::new_key_salt().unwrap();
        assert!(matches!(
            v.remove_key(
                &doc(3),
                b"cred-a",
                &salt,
                &[(b"cred-b".to_vec(), device_secret(2, b"cred-b", &salt))]
            ),
            Err(Error::KeyRequest(_))
        ));
        assert!(matches!(
            v.remove_key(&doc(3), b"cred-a", &new_salt, &[]),
            Err(Error::KeyRequest(_))
        ));
        assert!(matches!(
            v.remove_key(&doc(3), b"cred-x", &new_salt, &[]),
            Err(Error::KeyRequest(_))
        ));
        let old_file = fs::read(&p).unwrap();
        v.remove_key(
            &doc(4),
            b"cred-a",
            &new_salt,
            &[(b"cred-b".to_vec(), device_secret(2, b"cred-b", &new_salt))],
        )
        .unwrap();
        assert_eq!(v.keys().len(), 1);
        assert_eq!(v.key_salt(), Some(new_salt));
        assert_eq!(
            open_with_key(&p, "new-pass", 2, b"cred-b").unwrap().1,
            doc(4)
        );
        assert!(matches!(
            open_with_key(&p, "new-pass", 1, b"cred-a"),
            Err(Error::KeyRejected)
        ));
        // The data key changed: the removed key unwraps the old data key from the old backup, but
        // it will not decrypt the new version of the file (a new content key).
        let old_copy = tmp("keys-old-backup");
        fs::write(&old_copy, &old_file).unwrap();
        let (old_vault, _) = open_with_key(&old_copy, "new-pass", 1, b"cred-a").unwrap();
        assert_eq!(old_vault.verify_file(&p).unwrap(), Verified::OtherKey);
        assert_eq!(old_vault.read_file::<Doc>(&p).unwrap(), None);
        // Saving after the removal still works.
        v.save(&doc(5)).unwrap();
        assert_eq!(
            open_with_key(&p, "new-pass", 2, b"cred-b").unwrap().1,
            doc(5)
        );

        // Removing the last key: the password alone and version 1 come back.
        v.remove_key(&doc(6), b"cred-b", &Vault::new_key_salt().unwrap(), &[])
            .unwrap();
        assert!(v.keys().is_empty());
        assert_eq!(fs::read(&p).unwrap()[4], FORMAT_VERSION);
        assert_eq!(Vault::open::<Doc>(&p, "new-pass").unwrap().1, doc(6));
        assert!(matches!(
            v.remove_key(&doc(6), b"cred-b", &new_salt, &[]),
            Err(Error::KeyRequest(_))
        ));
    }

    #[test]
    fn key_limit_sibling_files_and_sync_checks() {
        let p = tmp("keys-files");
        let mut v = Vault::create(&p, "main-pass", KdfParams::FAST_FOR_TESTS, &doc(1)).unwrap();
        v.save(&doc(2)).unwrap();
        // The backup from before the keys under its own name: the next saves shift the backup
        // numbers.
        let plain_backup = p.dir.join("before-keys.mrm");
        fs::copy(backup_file(&p, 1), &plain_backup).unwrap();
        let salt = Vault::new_key_salt().unwrap();
        for i in 0..MAX_KEYS as u8 {
            let cred = [b'c', i];
            v.add_key(
                &doc(3),
                &format!("K{i}"),
                &cred,
                &salt,
                &device_secret(i, &cred, &salt),
            )
            .unwrap();
        }
        assert!(matches!(
            v.add_key(
                &doc(3),
                "too many",
                b"zz",
                &salt,
                &device_secret(9, b"zz", &salt)
            ),
            Err(Error::KeyRequest(_))
        ));
        // A backup from before the keys reads with the password alone, a backup with the same list
        // of keys without touching the key, and after the list of keys changes an older backup
        // requires the key.
        assert_eq!(
            v.open_sibling::<Doc>(&plain_backup, "main-pass").unwrap(),
            doc(1)
        );
        v.save(&doc(4)).unwrap();
        let keyed_backup = backup_file(&p, 1);
        assert_eq!(
            v.open_sibling::<Doc>(&keyed_backup, "main-pass").unwrap(),
            doc(3)
        );
        assert!(matches!(
            v.open_sibling::<Doc>(&keyed_backup, "other-pass"),
            Err(Error::Decrypt)
        ));
        // The same file in the sync folder: the same list of keys gives a full check.
        let remote = p.dir.join("remote.mrm");
        fs::copy(&*p, &remote).unwrap();
        assert_eq!(v.verify_file(&remote).unwrap(), Verified::SameKey);
        assert_eq!(v.read_file::<Doc>(&remote).unwrap(), Some(doc(4)));
        let mut broken = fs::read(&remote).unwrap();
        *broken.last_mut().unwrap() ^= 1;
        let bad = p.dir.join("broken.mrm");
        fs::write(&bad, &broken).unwrap();
        assert!(matches!(v.verify_file(&bad), Err(Error::Decrypt)));
        // After a key is removed the remote copy has a different list of keys: it cannot be checked
        // without the key.
        let new_salt = Vault::new_key_salt().unwrap();
        let remaining: Vec<_> = (1..MAX_KEYS as u8)
            .map(|i| {
                let cred = vec![b'c', i];
                let secret = device_secret(i, &cred, &new_salt);
                (cred, secret)
            })
            .collect();
        v.remove_key(&doc(5), &[b'c', 0], &new_salt, &remaining)
            .unwrap();
        assert_eq!(v.keys().len(), MAX_KEYS - 1);
        assert_eq!(v.verify_file(&remote).unwrap(), Verified::OtherKey);
        assert_eq!(v.read_file::<Doc>(&remote).unwrap(), None);
        assert!(matches!(
            v.open_sibling::<Doc>(&keyed_backup, "main-pass"),
            Err(Error::NeedsKey)
        ));
    }

    #[test]
    fn key_section_in_header_is_validated_and_authenticated() {
        let p = tmp("keys-header");
        let mut v = Vault::create(&p, "main-pass", KdfParams::FAST_FOR_TESTS, &doc(1)).unwrap();
        let salt = Vault::new_key_salt().unwrap();
        v.add_key(
            &doc(1),
            "Key",
            b"cred-a",
            &salt,
            &device_secret(1, b"cred-a", &salt),
        )
        .unwrap();
        let good = fs::read(&p).unwrap();
        let ext_at = HEADER_LEN + V2_TAIL;
        let ext_len = usize::from(u16::from_le_bytes([
            good[HEADER_LEN + 1],
            good[HEADER_LEN + 2],
        ]));
        let write = |bytes: &[u8]| fs::write(&p, bytes).unwrap();
        let open = || Vault::open_step::<Doc>(&p, "main-pass").map(|_| ());
        // Changing the name of a key in the header breaks the authentication of the content.
        let mut renamed = good.clone();
        renamed[ext_at + ext_len - 1] ^= 1;
        write(&renamed);
        assert!(matches!(
            open_with_key(&p, "main-pass", 1, b"cred-a"),
            Err(Error::Decrypt)
        ));
        // A key count of zero or above the limit, a truncated extension, an extra byte.
        let mut zero = good.clone();
        zero[ext_at + KEY_SECRET_LEN] = 0;
        write(&zero);
        assert!(matches!(open(), Err(Error::BadKeys)));
        let mut many = good.clone();
        many[ext_at + KEY_SECRET_LEN] = MAX_KEYS as u8 + 1;
        write(&many);
        assert!(matches!(open(), Err(Error::BadKeys)));
        let mut short = good.clone();
        short[HEADER_LEN + 1..HEADER_LEN + 3]
            .copy_from_slice(&((ext_len - 1) as u16).to_le_bytes());
        write(&short);
        assert!(matches!(open(), Err(Error::BadKeys)));
        let mut long = good.clone();
        long[HEADER_LEN + 1..HEADER_LEN + 3].copy_from_slice(&((ext_len + 1) as u16).to_le_bytes());
        write(&long);
        assert!(matches!(open(), Err(Error::BadKeys)));
        // An extension longer than the file.
        let mut huge = good.clone();
        huge[HEADER_LEN + 1..HEADER_LEN + 3].copy_from_slice(&u16::MAX.to_le_bytes());
        write(&huge);
        assert!(matches!(open(), Err(Error::Truncated)));
        assert!(matches!(validate_file(&p), Err(Error::Truncated)));
        // An extension without the keys flag and an unknown flag next to the keys flag.
        let mut unflagged = good.clone();
        unflagged[HEADER_LEN] = 0;
        write(&unflagged);
        assert!(matches!(open(), Err(Error::UnsupportedFeatures)));
        let mut future = good.clone();
        future[HEADER_LEN] = FLAG_KEYS | 4;
        write(&future);
        assert!(matches!(open(), Err(Error::UnsupportedFeatures)));
        // The flag of the recovery code without its entry.
        future[HEADER_LEN] = FLAG_KEYS | FLAG_RECOVERY;
        write(&future);
        assert!(matches!(open(), Err(Error::BadKeys)));
        // An export package with a list of keys is rejected.
        let mut as_export = good.clone();
        as_export[..4].copy_from_slice(EXPORT_MAGIC);
        assert!(matches!(
            open_export::<Doc>(&as_export, "main-pass"),
            Err(Error::UnsupportedFeatures)
        ));
        // A correct file still opens.
        write(&good);
        assert_eq!(
            open_with_key(&p, "main-pass", 1, b"cred-a").unwrap().1,
            doc(1)
        );
    }

    /// File with one key ("cred-a" on device 1) and a recovery code.
    fn with_recovery(p: &Tmp) -> (Vault, RecoveryCode) {
        let mut v = Vault::create(p, "main-pass", KdfParams::FAST_FOR_TESTS, &doc(1)).unwrap();
        let code = RecoveryCode::generate().unwrap();
        assert!(matches!(
            v.add_recovery(&doc(1), &code),
            Err(Error::KeyRequest(_))
        ));
        let salt = Vault::new_key_salt().unwrap();
        let secret = device_secret(1, b"cred-a", &salt);
        v.add_key(&doc(1), "Key", b"cred-a", &salt, &secret)
            .unwrap();
        assert!(!v.has_recovery() && !v.recovery_matches(&code));
        v.add_recovery(&doc(2), &code).unwrap();
        (v, code)
    }

    fn open_with_code(p: &Tmp, password: &str, code: &RecoveryCode) -> Result<(Vault, Doc)> {
        match Vault::open_step::<Doc>(p, password)? {
            Opened::Ready(..) => panic!("the file does not require a key"),
            Opened::NeedsKey(ch) => ch.finish_recovery(code),
        }
    }

    #[test]
    fn recovery_code_opens_the_file_in_place_of_a_key() {
        let p = tmp("recovery");
        let (mut v, code) = with_recovery(&p);
        assert!(v.has_recovery() && v.recovery_matches(&code));
        // The password alone is not enough, and neither is the code with a wrong password.
        assert!(matches!(
            Vault::open::<Doc>(&p, "main-pass"),
            Err(Error::NeedsKey)
        ));
        assert!(matches!(
            open_with_code(&p, "other-pass", &code),
            Err(Error::Decrypt)
        ));
        let other = RecoveryCode::generate().unwrap();
        assert!(!v.recovery_matches(&other));
        assert!(matches!(
            open_with_code(&p, "main-pass", &other),
            Err(Error::CodeRejected)
        ));
        // The typed code works like the generated one, and the key still opens the file.
        let typed = RecoveryCode::parse(&code.text()).unwrap();
        let (by_code, read) = open_with_code(&p, "main-pass", &typed).unwrap();
        assert_eq!(read, doc(2));
        assert_eq!(
            open_with_key(&p, "main-pass", 1, b"cred-a").unwrap().1,
            doc(2)
        );
        // A second code needs the first one removed.
        assert!(matches!(
            v.add_recovery(&doc(2), &other),
            Err(Error::KeyRequest(_))
        ));
        // A vault opened with the code saves a file that keeps both ways in, and so does a change
        // of the password or a new key.
        by_code.save(&doc(3)).unwrap();
        let (mut v, _) = open_with_key(&p, "main-pass", 1, b"cred-a").unwrap();
        v.change_password("new-pass", &doc(4)).unwrap();
        let salt = v.key_salt().unwrap();
        let secret = device_secret(2, b"cred-b", &salt);
        v.add_key(&doc(5), "Second", b"cred-b", &salt, &secret)
            .unwrap();
        assert_eq!(open_with_code(&p, "new-pass", &code).unwrap().1, doc(5));
        assert_eq!(
            open_with_key(&p, "new-pass", 2, b"cred-b").unwrap().1,
            doc(5)
        );
    }

    #[test]
    fn removing_the_code_or_a_key_invalidates_the_code() {
        let p = tmp("recovery-removal");
        let (mut v, code) = with_recovery(&p);
        let old_data_key = v.data_key.clone().unwrap();
        let salt = Vault::new_key_salt().unwrap();
        let secret = |device, cred: &[u8], salt| (cred.to_vec(), device_secret(device, cred, salt));
        // Every key that stays has to give its secret for a new salt; a failure changes nothing.
        assert!(matches!(
            v.remove_recovery(&doc(3), &salt, &[]),
            Err(Error::KeyRequest(_))
        ));
        let same = v.key_salt().unwrap();
        assert!(matches!(
            v.remove_recovery(&doc(3), &same, &[secret(1, b"cred-a", &same)]),
            Err(Error::KeyRequest(_))
        ));
        assert!(v.recovery_matches(&code));
        v.remove_recovery(&doc(3), &salt, &[secret(1, b"cred-a", &salt)])
            .unwrap();
        assert!(!v.has_recovery());
        assert!(*v.data_key.clone().unwrap() != *old_data_key);
        assert!(matches!(
            open_with_code(&p, "main-pass", &code),
            Err(Error::CodeRejected)
        ));
        assert_eq!(
            open_with_key(&p, "main-pass", 1, b"cred-a").unwrap().1,
            doc(3)
        );
        assert!(matches!(
            v.remove_recovery(&doc(3), &same, &[]),
            Err(Error::KeyRequest(_))
        ));

        // Removing a key while another one stays.
        let b = device_secret(2, b"cred-b", &salt);
        v.add_key(&doc(4), "Second", b"cred-b", &salt, &b).unwrap();
        v.add_recovery(&doc(4), &code).unwrap();
        let salt = Vault::new_key_salt().unwrap();
        let stays = [secret(2, b"cred-b", &salt)];
        v.remove_key(&doc(5), b"cred-a", &salt, &stays).unwrap();
        assert!(!v.has_recovery() && !v.recovery_matches(&code));
        assert!(matches!(
            open_with_code(&p, "main-pass", &code),
            Err(Error::CodeRejected)
        ));

        // Turning the keys off removes the code as well.
        v.add_recovery(&doc(6), &code).unwrap();
        v.remove_all_keys(&doc(7)).unwrap();
        assert!(v.keys().is_empty() && !v.has_recovery());
        assert_eq!(Vault::open::<Doc>(&p, "main-pass").unwrap().1, doc(7));
        assert_eq!(fs::read(&p).unwrap()[4], FORMAT_VERSION);
    }

    #[test]
    fn files_with_and_without_the_code_are_recognised() {
        let p = tmp("recovery-files");
        let (mut v, _) = with_recovery(&p);
        // The copy from before the code has the same data key: it reads with the key from memory,
        // and nothing more opens it than the current file.
        let before = p.dir.join("before.mrm");
        fs::copy(backup_file(&p, 1), &before).unwrap();
        let with_code = p.dir.join("with-code.mrm");
        fs::copy(&*p, &with_code).unwrap();
        assert_eq!(v.verify_file(&before).unwrap(), Verified::SameKey);
        assert_eq!(v.read_file::<Doc>(&before).unwrap(), Some(doc(1)));
        assert_eq!(v.open_sibling::<Doc>(&before, "main-pass").unwrap(), doc(1));
        assert!(v.protected_alike(&before).unwrap() && v.protected_alike(&with_code).unwrap());
        // Seen from the vault without the code, the file with a code has one more way in.
        let earlier = Tmp {
            dir: p.dir.join("earlier"),
            file: before,
        };
        let (older, _) = open_with_key(&earlier, "main-pass", 1, b"cred-a").unwrap();
        assert!(!older.protected_alike(&with_code).unwrap());
        assert_eq!(older.read_file::<Doc>(&with_code).unwrap(), Some(doc(2)));
        // After the code is removed the copies that still open with it are outdated.
        let salt = Vault::new_key_salt().unwrap();
        let stays = [(b"cred-a".to_vec(), device_secret(1, b"cred-a", &salt))];
        v.remove_recovery(&doc(3), &salt, &stays).unwrap();
        assert!(!v.protected_alike(&with_code).unwrap());
        // Changing the entry of the code breaks the authentication of the content, and a flag of
        // the code without keys is refused.
        let good = fs::read(&with_code).unwrap();
        let ext_len = usize::from(u16::from_le_bytes([
            good[HEADER_LEN + 1],
            good[HEADER_LEN + 2],
        ]));
        let mut changed = good.clone();
        changed[HEADER_LEN + V2_TAIL + ext_len - 1] ^= 1;
        fs::write(&p, &changed).unwrap();
        assert!(matches!(
            open_with_key(&p, "main-pass", 1, b"cred-a"),
            Err(Error::Decrypt)
        ));
        let mut alone = good.clone();
        alone[HEADER_LEN] = FLAG_RECOVERY;
        assert!(matches!(
            validate_bytes(&alone),
            Err(Error::UnsupportedFeatures)
        ));
    }

    /// A second computer with its own copy of the file `p`, opened with the key "cred-a".
    fn elsewhere(p: &Tmp, name: &str) -> (Tmp, Vault) {
        let dir = p.dir.join(name);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("hosts.mrm");
        fs::copy(&**p, &file).unwrap();
        let there = Tmp { dir, file };
        let (v, _) = open_with_key(&there, "main-pass", 1, b"cred-a").unwrap();
        (there, v)
    }

    fn add(v: &mut Vault, device: u8, credential: &[u8]) {
        let salt = v.key_salt().unwrap();
        let secret = device_secret(device, credential, &salt);
        let name = String::from_utf8(credential.to_vec()).unwrap();
        v.add_key(&doc(1), &name, credential, &salt, &secret)
            .unwrap();
    }

    #[test]
    fn a_spare_key_does_not_cut_off_the_earlier_copies() {
        let p = tmp("spare-key");
        let (mut v, _) = with_recovery(&p);
        v.save(&doc(3)).unwrap();
        add(&mut v, 2, b"cred-b");
        let before = p.dir.join("before.mrm");
        fs::copy(backup_file(&p, 1), &before).unwrap();
        assert_eq!(v.open_sibling::<Doc>(&before, "main-pass").unwrap(), doc(3));
        assert_eq!(v.verify_file(&before).unwrap(), Verified::SameKey);
        assert!(v.protected_alike(&before).unwrap());
        // Seen from the earlier version, the file with the spare key has one more way in.
        let earlier = Tmp {
            dir: p.dir.join("earlier"),
            file: before.clone(),
        };
        let (older, _) = open_with_key(&earlier, "main-pass", 1, b"cred-a").unwrap();
        assert!(!older.protected_alike(&p).unwrap());
        assert_eq!(older.read_file::<Doc>(&p).unwrap(), Some(doc(1)));
        // After a removal the copies with the old data key are cut off, as before.
        let salt = Vault::new_key_salt().unwrap();
        let stays = [(b"cred-a".to_vec(), device_secret(1, b"cred-a", &salt))];
        v.remove_key(&doc(4), b"cred-b", &salt, &stays).unwrap();
        assert!(matches!(
            v.open_sibling::<Doc>(&before, "main-pass"),
            Err(Error::NeedsKey)
        ));
        assert!(!v.protected_alike(&before).unwrap());
        // A list with the current salt that was not written with the data key is damage, not
        // another key.
        let mut planted = fs::read(&before).unwrap();
        let at = HEADER_LEN + V2_TAIL;
        planted[at..at + KEY_SECRET_LEN].copy_from_slice(&salt);
        assert!(matches!(v.verify_bytes(&planted), Err(Error::Decrypt)));
        assert_eq!(v.compare_keys(&planted), None);
    }

    #[test]
    fn a_replaced_version_leaves_its_keys_and_its_code() {
        let p = tmp("adopt-keys");
        let mut a = Vault::create(&p, "main-pass", KdfParams::FAST_FOR_TESTS, &doc(1)).unwrap();
        assert_eq!(
            a.compare_keys(&fs::read(&p).unwrap()),
            Some(KeyDiff::default())
        );
        let salt = Vault::new_key_salt().unwrap();
        let secret = device_secret(1, b"cred-a", &salt);
        a.add_key(&doc(1), "Key", b"cred-a", &salt, &secret)
            .unwrap();
        let old = fs::read(&p).unwrap();

        // The other computer adds a key and the code, this one changes the content.
        let (pb, mut b) = elsewhere(&p, "b");
        let code = RecoveryCode::generate().unwrap();
        add(&mut b, 2, b"cred-b");
        b.add_recovery(&doc(1), &code).unwrap();
        let theirs = fs::read(&pb).unwrap();
        a.save(&doc(2)).unwrap();
        assert_eq!(a.compare_keys(&theirs), Some(KeyDiff::default()));
        let missing = KeyDiff {
            missing_there: true,
            ..Default::default()
        };
        assert_eq!(b.compare_keys(&fs::read(&p).unwrap()), Some(missing));

        // A changed entry does not come in, and neither does anything when the save fails.
        let mut broken = theirs.clone();
        broken[HEADER_LEN + V2_TAIL + KEY_SECRET_LEN + 40] ^= 1;
        assert_eq!(a.compare_keys(&broken), None);
        assert!(!a.save_adopting(&doc(2), &broken).unwrap());
        assert!(!a.has_recovery() && a.keys().len() == 1);
        let moved = p.dir.with_extension("away");
        fs::rename(&p.dir, &moved).unwrap();
        assert!(a.save_adopting(&doc(2), &theirs).is_err());
        assert!(!a.has_recovery() && a.keys().len() == 1);
        fs::rename(&moved, &p.dir).unwrap();

        assert!(a.save_adopting(&doc(2), &theirs).unwrap());
        assert_eq!(open_with_code(&p, "main-pass", &code).unwrap().1, doc(2));
        for (device, cred) in [(1, b"cred-a"), (2, b"cred-b")] {
            assert_eq!(
                open_with_key(&p, "main-pass", device, cred).unwrap().1,
                doc(2)
            );
        }
        // The later saves keep them, and there is nothing more to take.
        a.save(&doc(3)).unwrap();
        assert!(!a.save_adopting(&doc(3), &theirs).unwrap());
        assert_eq!(open_with_code(&p, "main-pass", &code).unwrap().1, doc(3));

        // Removed on purpose: no earlier version brings the code or the key back.
        let salt = Vault::new_key_salt().unwrap();
        let stays = [(b"cred-a".to_vec(), device_secret(1, b"cred-a", &salt))];
        a.remove_key(&doc(3), b"cred-b", &salt, &stays).unwrap();
        for version in [&old, &theirs] {
            assert_eq!(a.compare_keys(version), None);
            assert!(!a.save_adopting(&doc(4), version).unwrap());
        }
        assert!(!a.has_recovery() && a.keys().len() == 1);
    }

    #[test]
    fn two_codes_and_too_many_keys_are_reported() {
        let p = tmp("adopt-limits");
        let mut a = Vault::create(&p, "main-pass", KdfParams::FAST_FOR_TESTS, &doc(1)).unwrap();
        let salt = Vault::new_key_salt().unwrap();
        let secret = device_secret(1, b"cred-a", &salt);
        a.add_key(&doc(1), "Key", b"cred-a", &salt, &secret)
            .unwrap();
        let (pb, mut b) = elsewhere(&p, "b");
        let codes = [(); 2].map(|()| RecoveryCode::generate().unwrap());
        a.add_recovery(&doc(1), &codes[0]).unwrap();
        b.add_recovery(&doc(1), &codes[1]).unwrap();
        let diff = a.compare_keys(&fs::read(&pb).unwrap()).unwrap();
        assert!(diff.other_code && !diff.missing_there && !diff.too_many);
        for i in 0..2 {
            add(&mut a, 3, &[b'x', b'0' + i]);
            add(&mut b, 4, &[b'y', b'0' + i]);
        }
        let theirs = fs::read(&pb).unwrap();
        assert!(a.compare_keys(&theirs).unwrap().too_many);
        // The own code and keys stay.
        assert!(!a.save_adopting(&doc(2), &theirs).unwrap());
        assert!(a.recovery_matches(&codes[0]) && !a.recovery_matches(&codes[1]));
        assert_eq!(a.keys().len(), 3);
    }

    #[test]
    fn only_old_temporary_files_of_this_file_are_stale() {
        use std::time::Duration;
        let p = tmp("stale");
        fs::write(&p, b"x").unwrap();
        let names = [
            ".v.mrm.1-ab.tmp",
            ".v.mrm.sync-base.2-3-4.tmp",
            ".other.mrm.1-ab.tmp",
            ".v.mrm.notes",
        ];
        let file = p.file_name().unwrap().to_str().unwrap().to_owned();
        for n in names {
            fs::write(p.dir.join(n.replace("v.mrm", &file)), b"y").unwrap();
        }
        assert!(stale_tmp(&p, Duration::from_secs(3600)).is_empty());
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(stale_tmp(&p, Duration::ZERO).len(), 2);
    }

    #[test]
    fn repeated_rotation_after_failed_rename_keeps_older_backups() {
        let p = tmp("bak-rename");
        let mut v = Vault::create(&p, "x", KdfParams::FAST_FOR_TESTS, &doc(0)).unwrap();
        v.set_backup_count(3);
        v.save(&doc(1)).unwrap();
        v.save(&doc(2)).unwrap();
        // A rotation before a `rename` that failed (the file is busy): `.bak1` is a copy of the
        // current file. The next attempts do not rotate again, so the oldest backup stays.
        for _ in 0..3 {
            v.rotate_backups().unwrap();
        }
        let read = |n| open_backup::<Doc>(&backup_file(&p, n), "x").unwrap();
        assert_eq!((read(1), read(2), read(3)), (doc(2), doc(1), doc(0)));
        // A successful save after such an attempt does not duplicate the backup of the current
        // version.
        v.save(&doc(3)).unwrap();
        assert_eq!((read(1), read(2), read(3)), (doc(2), doc(1), doc(0)));
        // Ordinary saves keep rotating.
        v.save(&doc(4)).unwrap();
        assert_eq!((read(1), read(2), read(3)), (doc(3), doc(2), doc(1)));
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_newest_backup_does_not_fail_save() {
        use std::os::unix::fs::PermissionsExt;
        let p = tmp("bak-unreadable");
        let mut v = Vault::create(&p, "x", KdfParams::FAST_FOR_TESTS, &doc(0)).unwrap();
        v.set_backup_count(3);
        v.save(&doc(1)).unwrap();
        // `.bak1` of the same length as the file, but without read permission (like a busy file on
        // Windows).
        let bak1 = backup_file(&p, 1);
        fs::copy(&*p, &bak1).unwrap();
        fs::set_permissions(&bak1, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&bak1).is_ok() {
            // The administrator reads despite the permissions: this case cannot be reproduced here.
            return;
        }
        assert!(!v.newest_backup_is_current());
        v.save(&doc(2)).unwrap();
        assert_eq!(
            open_backup::<Doc>(&backup_file(&p, 1), "x").unwrap(),
            doc(1)
        );
        // The unreadable backup moved on through `rename`.
        let mode = fs::metadata(backup_file(&p, 2))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0);
    }

    #[test]
    fn serialization_errors_do_not_quote_the_content() {
        let e = serde_json::from_str::<u16>(r#""secret-password""#).unwrap_err();
        let text = Error::Serde(e).to_string();
        assert!(!text.contains("secret"), "{text}");
        assert!(text.contains("unexpected content"), "{text}");
    }

    #[test]
    fn same_salt_file_without_keys_is_verified_with_password_key() {
        let p = tmp("no-keys-same-salt");
        let mut v = Vault::create(&p, "main-pass", KdfParams::FAST_FOR_TESTS, &doc(1)).unwrap();
        let before = p.dir.join("before-key.mrm");
        fs::copy(&*p, &before).unwrap();
        let info = header_info(&fs::read(&before).unwrap()).unwrap();
        assert_eq!(
            info,
            HeaderInfo {
                hardware_key: false,
                protected: false,
                key_salt: None,
                credentials: Vec::new(),
                recovery: None,
            }
        );
        let salt = Vault::new_key_salt().unwrap();
        v.add_key(
            &doc(2),
            "K",
            b"cred",
            &salt,
            &device_secret(1, b"cred", &salt),
        )
        .unwrap();
        let info = header_info(&fs::read(&p).unwrap()).unwrap();
        assert!(info.hardware_key);
        assert_eq!(info.key_salt, Some(salt));
        assert_eq!(info.credentials, vec![b"cred".to_vec()]);
        // The version from before the key was added has the same salt: the key from the password
        // checks it.
        assert_eq!(v.verify_file(&before).unwrap(), Verified::SameKey);
        assert_eq!(v.read_file::<Doc>(&before).unwrap(), Some(doc(1)));
        // Damage in the ciphertext of such a version is detected, not let through.
        let mut broken = fs::read(&before).unwrap();
        let mid = broken.len() - 20;
        broken[mid] ^= 1;
        let bad = p.dir.join("broken.mrm");
        fs::write(&bad, &broken).unwrap();
        assert!(matches!(v.verify_file(&bad), Err(Error::Decrypt)));
        assert!(matches!(v.read_file::<Doc>(&bad), Err(Error::Decrypt)));
    }

    #[test]
    fn oversized_file_is_refused_before_reading() {
        let p = tmp("too-big");
        let v = Vault::create(&p, "x", KdfParams::FAST_FOR_TESTS, &doc(0)).unwrap();
        let big = p.dir.join("big.mrm");
        let f = fs::File::create(&big).unwrap();
        f.set_len(MAX_FILE + 1).unwrap();
        drop(f);
        for e in [
            validate_file(&big).unwrap_err(),
            v.verify_file(&big).unwrap_err(),
            v.read_file::<Doc>(&big).unwrap_err(),
            open_backup::<Doc>(&big, "x").unwrap_err(),
        ] {
            assert!(e.to_string().contains("too large"), "{e}");
        }
    }

    #[test]
    fn promote_backup_replaces_damaged_or_missing_file_and_keeps_it() {
        let p = tmp("rescue");
        let v = Vault::create(&p, "x", KdfParams::FAST_FOR_TESTS, &doc(1)).unwrap();
        v.save(&doc(2)).unwrap();
        drop(v);
        // The damaged main file goes away under its own name, backup number 1 takes its place.
        fs::write(&*p, b"MRMV broken").unwrap();
        let aside = promote_backup(&p, &backup_path(&p, 1))
            .unwrap()
            .expect("the damaged file is kept");
        assert_eq!(fs::read(&aside).unwrap(), b"MRMV broken");
        assert!(
            aside
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("hosts.mrm.damaged-")
        );
        assert_eq!(Vault::open::<Doc>(&p, "x").unwrap().1, doc(1));
        assert!(backup_file(&p, 1).exists(), "the backup stays in place");
        // No main file: the backup comes back without setting anything aside.
        fs::remove_file(&*p).unwrap();
        assert_eq!(promote_backup(&p, &backup_path(&p, 1)).unwrap(), None);
        assert_eq!(Vault::open::<Doc>(&p, "x").unwrap().1, doc(1));
        // A backup without the structure of a hosts file is not restored, the main file stays.
        fs::write(backup_file(&p, 2), b"something else").unwrap();
        let before = fs::read(&*p).unwrap();
        assert!(matches!(
            promote_backup(&p, &backup_path(&p, 2)),
            Err(Error::BadMagic)
        ));
        assert_eq!(fs::read(&*p).unwrap(), before);
        assert!(
            promote_backup(&p, &backup_path(&p, 4)).is_err(),
            "no such backup"
        );
        assert_eq!(leftovers(&p), 0);
    }

    #[test]
    fn adopt_bytes_places_a_valid_file_only_where_none_exists() {
        // A file from another computer: the same bytes, the same password.
        let src = tmp("adopt-source");
        drop(Vault::create(&src, "x", KdfParams::FAST_FOR_TESTS, &doc(3)).unwrap());
        let data = fs::read(&*src).unwrap();
        let p = tmp("adopt");
        adopt_bytes(&p, &data).unwrap();
        assert_eq!(fs::read(&*p).unwrap(), data);
        assert_eq!(Vault::open::<Doc>(&p, "x").unwrap().1, doc(3));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&*p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // It does not replace an existing file, even with correct content.
        let other = tmp("adopt-other");
        drop(Vault::create(&other, "y", KdfParams::FAST_FOR_TESTS, &doc(1)).unwrap());
        let e = adopt_bytes(&p, &fs::read(&*other).unwrap()).unwrap_err();
        assert!(matches!(e, Error::Io(ref io) if io.kind() == io::ErrorKind::AlreadyExists));
        assert_eq!(fs::read(&*p).unwrap(), data);
        // Content without the structure of a hosts file, or truncated, does not reach the disk.
        let q = tmp("adopt-bad");
        assert!(matches!(
            adopt_bytes(&q, b"something else"),
            Err(Error::BadMagic)
        ));
        assert!(matches!(
            adopt_bytes(&q, &data[..20]),
            Err(Error::Truncated)
        ));
        assert!(adopt_bytes(&q, &[]).is_err());
        assert!(!q.exists());
        assert_eq!(leftovers(&p) + leftovers(&q), 0);
        // Withdrawing an accepted file removes nothing: the file gets a different name and the
        // place becomes free.
        let aside = set_aside(&p).unwrap();
        assert!(!p.exists());
        assert_eq!(fs::read(&aside).unwrap(), data);
        assert!(
            aside
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("hosts.mrm.rejected-")
        );
        adopt_bytes(&p, &data).unwrap();
        let second = set_aside(&p).unwrap();
        assert_ne!(
            second, aside,
            "the second version set aside does not replace the first"
        );
        assert!(set_aside(&p).is_err(), "nothing to set aside");
    }

    #[test]
    fn create_refuses_overwrite() {
        let p = tmp("ow");
        Vault::create(&p, "x", KdfParams::FAST_FOR_TESTS, &doc(0)).unwrap();
        assert!(Vault::create(&p, "x", KdfParams::FAST_FOR_TESTS, &doc(0)).is_err());
    }
}
