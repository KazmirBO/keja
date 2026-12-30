//! FIDO2 key through the system WebAuthn API (`webauthn.dll`). The only module of this crate with
//! `unsafe`: the API calls and the reading of the structures that the API returns.
//!
//! The system itself shows the window asking for the PIN and a touch of the key, so the program
//! does not see the PIN. The structure versions are matched to the oldest API that knows the needed
//! fields (the `webauthn.h` header): registration options in version 3 (API 1, the hmac-secret
//! extension as `BOOL`) or 6 (API 6, the explicit switch of PRF), read options in version 6 and the
//! result in version 3 (API 4, the salts and the hmac-secret secret). A system older than API 4
//! cannot return the secret, so `WinKey::new` returns `None` then.

use std::ffi::c_void;
use std::ptr::{from_mut, null, null_mut};
use std::sync::atomic::{AtomicU32, Ordering};

use windows_sys::Win32::Foundation::{
    HWND, NTE_DEVICE_NOT_FOUND, NTE_EXISTS, NTE_NOT_FOUND, NTE_NOT_SUPPORTED, NTE_USER_CANCELLED,
};
use windows_sys::Win32::Networking::WindowsWebServices::{
    WEBAUTHN_ASSERTION, WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS, WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG,
    WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS, WEBAUTHN_CLIENT_DATA,
    WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256, WEBAUTHN_COSE_CREDENTIAL_PARAMETER,
    WEBAUTHN_COSE_CREDENTIAL_PARAMETERS, WEBAUTHN_CREDENTIAL, WEBAUTHN_CREDENTIAL_ATTESTATION,
    WEBAUTHN_CREDENTIAL_EX, WEBAUTHN_CREDENTIAL_LIST, WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
    WEBAUTHN_CREDENTIALS, WEBAUTHN_EXTENSION, WEBAUTHN_EXTENSIONS,
    WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET, WEBAUTHN_HASH_ALGORITHM_SHA_256,
    WEBAUTHN_HMAC_SECRET_SALT, WEBAUTHN_HMAC_SECRET_SALT_VALUES, WEBAUTHN_RP_ENTITY_INFORMATION,
    WEBAUTHN_USER_ENTITY_INFORMATION, WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
    WebAuthNAuthenticatorGetAssertion, WebAuthNAuthenticatorMakeCredential, WebAuthNFreeAssertion,
    WebAuthNFreeCredentialAttestation, WebAuthNGetApiVersionNumber,
};
use windows_sys::core::{BOOL, HRESULT, PCWSTR};
use zeroize::Zeroizing;

use crate::{Authenticator, Error, PinEntry, RP_ID, SECRET_LEN, Secret, prf_salt, rp_name};

/// Oldest API version that accepts hmac-secret salts and returns the secret.
const MIN_API: u32 = 4;
/// Structure versions that correspond to the fields we use.
const MAKE_OPTIONS_VERSION: u32 = 3;
/// Registration options with `bEnablePrf`, and the oldest API that knows them.
const MAKE_OPTIONS_WITH_PRF: u32 = 6;
const API_WITH_PRF: u32 = 6;
const GET_OPTIONS_VERSION: u32 = 6;
const ASSERTION_WITH_HMAC_SECRET: u32 = 3;
const ATTESTATION_WITH_EXTENSIONS: u32 = 2;
const ATTESTATION_WITH_PRF: u32 = 5;
/// `WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE`: we do not check the attestation of the
/// manufacturer.
const ATTESTATION_NONE: u32 = 1;
/// Time for the PIN and the touch of the key.
const TIMEOUT_MS: u32 = 120_000;
/// `HRESULT_FROM_WIN32(ERROR_CANCELLED)` and `HRESULT_FROM_WIN32(ERROR_TIMEOUT)`.
const E_CANCELLED: HRESULT = 0x800704C7_u32 as HRESULT;
const E_TIMEOUT: HRESULT = 0x800705B4_u32 as HRESULT;
/// `E_ABORT`: a cancelled window in a remote desktop session whose client redirects the key with
/// the IronRDP library (Keja up to 0.2.2-rc12 among them).
const E_ABORT: HRESULT = 0x80004004_u32 as HRESULT;
/// `NTE_TOKEN_KEYSET_STORAGE_FULL`: no room for another credential on the key.
const E_KEY_FULL: HRESULT = 0x80090023_u32 as HRESULT;
/// The hmac-secret extension turned on, in the authenticator data of a registration: the CBOR text
/// "hmac-secret" (11 bytes) and the value `true`.
const HMAC_SECRET_ON: &[u8] = b"\x6bhmac-secret\xf5";
/// The "user verified" bit in the authenticator data (the flags byte after the RP ID hash).
const FLAG_UV: u8 = 0x04;

pub struct WinKey {
    /// `HWND` of the main window as a number, so that the type is `Send + Sync`.
    hwnd: isize,
    api: u32,
    /// `HRESULT` of the last operation, for `details`.
    last: AtomicU32,
}

impl WinKey {
    pub fn new(window: Option<isize>) -> Option<Self> {
        let hwnd = window.filter(|h| *h != 0)?;
        // SAFETY: a function without arguments, returns the API version number.
        let api = unsafe { WebAuthNGetApiVersionNumber() };
        (api >= MIN_API).then_some(Self {
            hwnd,
            api,
            last: AtomicU32::new(0),
        })
    }

    fn hwnd(&self) -> HWND {
        self.hwnd as HWND
    }

    fn check(&self, hr: HRESULT) -> Result<(), Error> {
        self.last.store(hr as u32, Ordering::Relaxed);
        if hr == 0 { Ok(()) } else { Err(map_hr(hr)) }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Client data whose hash the key signs. We do not check the signature, so a correct shape with a
/// random challenge is enough.
fn client_data(kind: &str) -> Result<Vec<u8>, Error> {
    let challenge: String = crate::challenge()?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(format!(r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{RP_ID}"}}"#).into_bytes())
}

fn map_hr(hr: HRESULT) -> Error {
    match hr {
        NTE_USER_CANCELLED | E_CANCELLED | E_ABORT => Error::Cancelled,
        E_TIMEOUT => Error::Timeout,
        NTE_NOT_FOUND => Error::NotRegistered,
        NTE_EXISTS => Error::AlreadyRegistered,
        NTE_DEVICE_NOT_FOUND => Error::NoDevice,
        NTE_NOT_SUPPORTED => Error::Unsupported(
            lang::pick(
                "the system or the key rejected the operation",
                "system albo klucz odrzucił operację",
            )
            .into(),
        ),
        E_KEY_FULL => Error::Other(
            lang::pick(
                "the key has no room for another passkey",
                "na kluczu nie ma miejsca na kolejny klucz dostępu",
            )
            .into(),
        ),
        other => Error::Other(lang::tr!(
            "WebAuthn returned code 0x{:08X}",
            "WebAuthn zwrócił kod 0x{:08X}",
            other as u32
        )),
    }
}

/// List of credentials in the form the API expects. The returned structures point to the buffers in
/// `ids`, so `ids` must live until the end of the API call.
fn credential_list(ids: &mut [Vec<u8>]) -> Vec<WEBAUTHN_CREDENTIAL> {
    ids.iter_mut()
        .map(|id| WEBAUTHN_CREDENTIAL {
            dwVersion: 1,
            cbId: id.len() as u32,
            pbId: id.as_mut_ptr(),
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        })
        .collect()
}

/// Copies a buffer returned by the API.
///
/// # Safety
/// `ptr` must point to `len` readable bytes or be empty.
unsafe fn copy(ptr: *const u8, len: u32) -> Vec<u8> {
    if ptr.is_null() || len == 0 {
        return Vec::new();
    }
    // SAFETY: the condition from the description of the function.
    unsafe { std::slice::from_raw_parts(ptr, len as usize) }.to_vec()
}

/// Whether the result of a registration confirms a credential with hmac-secret.
///
/// # Safety
/// `extensions` must come from an API result that has not been freed yet.
unsafe fn hmac_secret_enabled(extensions: &WEBAUTHN_EXTENSIONS) -> bool {
    if extensions.pExtensions.is_null() {
        return false;
    }
    let wanted = wide("hmac-secret");
    for i in 0..extensions.cExtensions as usize {
        // SAFETY: the API returns an array of `cExtensions` elements.
        let ext = unsafe { &*extensions.pExtensions.add(i) };
        if ext.pwszExtensionIdentifier.is_null() || ext.pvExtension.is_null() {
            continue;
        }
        // SAFETY: the identifier is a zero-terminated string; we read at most as many characters as
        // the pattern has and stop at the first difference (also at the terminating zero).
        let same = wanted
            .iter()
            .enumerate()
            .all(|(n, w)| unsafe { *ext.pwszExtensionIdentifier.add(n) } == *w);
        if same && ext.cbExtension as usize >= size_of::<BOOL>() {
            // SAFETY: for hmac-secret the result is a `BOOL` (the description in `webauthn.h`).
            return unsafe { *(ext.pvExtension as *const BOOL) } != 0;
        }
    }
    false
}

impl Authenticator for WinKey {
    fn pin_entry(&self) -> PinEntry {
        PinEntry::System
    }

    fn details(&self) -> String {
        format!(
            "Windows WebAuthn API {}, code 0x{:08X}",
            self.api,
            self.last.load(Ordering::Relaxed)
        )
    }

    fn register(&self, _pin: Option<&str>, exclude: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
        let rp_id = wide(RP_ID);
        let rp_name = wide(rp_name());
        let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
            dwVersion: 1,
            pwszId: rp_id.as_ptr(),
            pwszName: rp_name.as_ptr(),
            pwszIcon: null(),
        };
        // The user identifier means nothing: the protocol requires it to be there.
        let mut user_id = crate::challenge()?;
        let user = WEBAUTHN_USER_ENTITY_INFORMATION {
            dwVersion: 1,
            cbId: 16,
            pbId: user_id.as_mut_ptr(),
            pwszName: rp_name.as_ptr(),
            pwszIcon: null(),
            pwszDisplayName: rp_name.as_ptr(),
        };
        let mut alg = WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
            dwVersion: 1,
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            lAlg: WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
        };
        let algs = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
            cCredentialParameters: 1,
            pCredentialParameters: &mut alg,
        };
        let mut json = client_data("webauthn.create")?;
        let client = WEBAUTHN_CLIENT_DATA {
            dwVersion: 1,
            cbClientDataJSON: json.len() as u32,
            pbClientDataJSON: json.as_mut_ptr(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        };
        let mut hmac_on: BOOL = 1;
        let mut ext = WEBAUTHN_EXTENSION {
            pwszExtensionIdentifier: WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET,
            cbExtension: size_of::<BOOL>() as u32,
            pvExtension: (&mut hmac_on as *mut BOOL).cast::<c_void>(),
        };
        let mut exclude_ids = exclude.to_vec();
        let mut excluded = credential_list(&mut exclude_ids);
        // SAFETY: a structure of numbers and pointers only; zeros are valid "none" values.
        let mut options: WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS =
            unsafe { std::mem::zeroed() };
        options.dwVersion = if self.api >= API_WITH_PRF {
            options.bEnablePrf = 1;
            MAKE_OPTIONS_WITH_PRF
        } else {
            MAKE_OPTIONS_VERSION
        };
        options.dwTimeoutMilliseconds = TIMEOUT_MS;
        // In a registration this list is the excluded credentials: a key that has one of them
        // refuses.
        options.CredentialList = WEBAUTHN_CREDENTIALS {
            cCredentials: excluded.len() as u32,
            pCredentials: if excluded.is_empty() {
                null_mut()
            } else {
                excluded.as_mut_ptr()
            },
        };
        options.Extensions = WEBAUTHN_EXTENSIONS {
            cExtensions: 1,
            pExtensions: &mut ext,
        };
        options.dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM;
        // The system leaves hmac-secret out, without an error, unless the credential is to be
        // stored on the key (a comment in `winhello.c` of libfido2 says the same).
        options.bRequireResidentKey = 1;
        options.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;
        options.dwAttestationConveyancePreference = ATTESTATION_NONE;

        let mut out: *mut WEBAUTHN_CREDENTIAL_ATTESTATION = null_mut();
        // SAFETY: all the pointers point to local variables that live until the end of the call,
        // and `dwVersion` describes which fields of the options structure the system may read.
        let hr = unsafe {
            WebAuthNAuthenticatorMakeCredential(
                self.hwnd(),
                &rp,
                &user,
                &algs,
                &client,
                &options,
                &mut out,
            )
        };
        self.check(hr)?;
        if out.is_null() {
            return Err(Error::Other(
                lang::pick(
                    "the system did not return a credential",
                    "system nie zwrócił poświadczenia",
                )
                .into(),
            ));
        }
        // SAFETY: after a success `out` points to a structure allocated by the API; we read only
        // the fields present in its version and free it exactly once.
        let (id, enabled) = unsafe {
            let att = &*out;
            let id = copy(att.pbCredentialId, att.cbCredentialId);
            // The answer of the key itself counts too: in a remote desktop session the system
            // gets nothing but it.
            let auth_data = copy(att.pbAuthenticatorData, att.cbAuthenticatorData);
            let enabled = (att.dwVersion >= ATTESTATION_WITH_EXTENSIONS
                && hmac_secret_enabled(&att.Extensions))
                || (att.dwVersion >= ATTESTATION_WITH_PRF && att.bPrfEnabled != 0)
                || auth_data
                    .windows(HMAC_SECRET_ON.len())
                    .any(|part| part == HMAC_SECRET_ON);
            WebAuthNFreeCredentialAttestation(out);
            (id, enabled)
        };
        if !enabled {
            return Err(Error::Unsupported(
                lang::pick(
                    "hmac-secret was not turned on: the key does not support it or the remote desktop client does not pass it on",
                    "hmac-secret nie został włączony: klucz go nie obsługuje albo klient pulpitu zdalnego go nie przekazuje",
                )
                .into(),
            ));
        }
        if id.is_empty() {
            return Err(Error::Other(
                lang::pick(
                    "the system did not return a credential",
                    "system nie zwrócił poświadczenia",
                )
                .into(),
            ));
        }
        Ok(id)
    }

    fn secret(
        &self,
        credentials: &[Vec<u8>],
        salt: &[u8; SECRET_LEN],
        _pin: Option<&str>,
    ) -> Result<Secret, Error> {
        if credentials.is_empty() {
            return Err(Error::NotRegistered);
        }
        let rp_id = wide(RP_ID);
        let mut json = client_data("webauthn.get")?;
        let client = WEBAUTHN_CLIENT_DATA {
            dwVersion: 1,
            cbClientDataJSON: json.len() as u32,
            pbClientDataJSON: json.as_mut_ptr(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        };
        let mut allowed_ids = credentials.to_vec();
        let mut allowed: Vec<WEBAUTHN_CREDENTIAL_EX> = allowed_ids
            .iter_mut()
            .map(|id| WEBAUTHN_CREDENTIAL_EX {
                dwVersion: 1,
                cbId: id.len() as u32,
                pbId: id.as_mut_ptr(),
                pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                dwTransports: 0,
            })
            .collect();
        let mut pointers: Vec<*mut WEBAUTHN_CREDENTIAL_EX> =
            allowed.iter_mut().map(from_mut).collect();
        let mut list = WEBAUTHN_CREDENTIAL_LIST {
            cCredentials: pointers.len() as u32,
            ppCredentials: pointers.as_mut_ptr(),
        };
        // The credentials and the salt go in the same form as in a sign-in redirected through RDP
        // (`webauthn_win` in `rdp-worker`): one key was not recognized with the older credential
        // list and a salt for the system to transform, although it worked through RDP. The flag
        // says that the salt is already after the PRF transformation, so the secret stays the same.
        let mut salt_in = prf_salt(salt);
        let mut hmac_salt = WEBAUTHN_HMAC_SECRET_SALT {
            cbFirst: SECRET_LEN as u32,
            pbFirst: salt_in.as_mut_ptr(),
            cbSecond: 0,
            pbSecond: null_mut(),
        };
        let mut salts = WEBAUTHN_HMAC_SECRET_SALT_VALUES {
            pGlobalHmacSalt: &mut hmac_salt,
            cCredWithHmacSecretSaltList: 0,
            pCredWithHmacSecretSaltList: null_mut(),
        };
        // SAFETY: a structure of numbers and pointers only; zeros are valid "none" values.
        let mut options: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS =
            unsafe { std::mem::zeroed() };
        options.dwVersion = GET_OPTIONS_VERSION;
        options.dwTimeoutMilliseconds = TIMEOUT_MS;
        options.pAllowCredentialList = &mut list;
        options.dwFlags = WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG;
        options.dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM;
        options.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;
        options.pHmacSecretSaltValues = &mut salts;

        let mut out: *mut WEBAUTHN_ASSERTION = null_mut();
        let rp: PCWSTR = rp_id.as_ptr();
        // SAFETY: all the pointers point to local variables that live until the end of the call,
        // and `dwVersion` describes which fields of the options structure the system may read.
        let hr = unsafe {
            WebAuthNAuthenticatorGetAssertion(self.hwnd(), rp, &client, &options, &mut out)
        };
        self.check(hr)?;
        if out.is_null() {
            return Err(Error::Other(
                lang::pick(
                    "the system did not return the key response",
                    "system nie zwrócił odpowiedzi klucza",
                )
                .into(),
            ));
        }
        // SAFETY: after a success `out` points to a structure allocated by the API; we read only
        // the fields present in its version, copy the data and free it exactly once.
        let (credential, auth_data, secret) = unsafe {
            let a = &*out;
            let credential = copy(a.Credential.pbId, a.Credential.cbId);
            let auth_data = copy(a.pbAuthenticatorData, a.cbAuthenticatorData);
            let mut secret = None;
            if a.dwVersion >= ASSERTION_WITH_HMAC_SECRET && !a.pHmacSecret.is_null() {
                let hs = &*a.pHmacSecret;
                if hs.cbFirst as usize == SECRET_LEN && !hs.pbFirst.is_null() {
                    let mut buf = Zeroizing::new([0u8; SECRET_LEN]);
                    buf.copy_from_slice(std::slice::from_raw_parts(hs.pbFirst, SECRET_LEN));
                    secret = Some(buf);
                }
            }
            WebAuthNFreeAssertion(out);
            (credential, auth_data, secret)
        };
        let secret = secret.ok_or_else(|| {
            Error::Unsupported(
                lang::pick(
                    "the key did not return the hmac-secret secret",
                    "klucz nie zwrócił sekretu hmac-secret",
                )
                .into(),
            )
        })?;
        // The secret from an operation without user verification is different from the one with the
        // PIN.
        if auth_data.get(32).is_none_or(|flags| flags & FLAG_UV == 0) {
            return Err(Error::Other(
                lang::pick(
                    "the key did not confirm the PIN",
                    "klucz nie potwierdził PIN-u",
                )
                .into(),
            ));
        }
        // The key may leave the identifier out when the question concerned a single credential.
        let credential = match credentials {
            [only] if credential.is_empty() => only.clone(),
            _ => credential,
        };
        if !credentials.contains(&credential) {
            return Err(Error::Other(
                lang::pick(
                    "the key answered with an unknown credential",
                    "klucz odpowiedział nieznanym poświadczeniem",
                )
                .into(),
            ));
        }
        Ok(Secret { credential, secret })
    }
}
