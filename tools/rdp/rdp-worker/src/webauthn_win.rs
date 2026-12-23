//! Executor of redirected key operations on Windows. It adds to the one of `ironrdp-rdpewa-native`
//! the only thing Keja needs beyond it: a sign-in with the hmac-secret extension
//! (`webauthn_hmac`); everything else goes to that crate unchanged. `unsafe`: the calls of
//! `webauthn.dll` and the reading of the structures it returns.

use std::sync::{Arc, Mutex, PoisonError};
use std::{ptr, slice, thread};

use ironrdp_rdpewa::{
    CredentialMetadata, DeviceInfo, E_BUSY, E_FAIL, E_INVALIDARG, RdpewaClientHandler,
    RdpewaHandlerError, RdpewaResponse, RdpewaResponseSender, RdpewaResult, S_OK, WebAuthnDispatch,
    WebAuthnOperationRequest,
};
use ironrdp_rdpewa_native::{WindowsRdpewaBackend, WindowsRdpewaSessionState};
use windows::Win32::Foundation::HWND;
use windows::Win32::Networking::WindowsWebServices::{
    WEBAUTHN_ASSERTION, WEBAUTHN_ASSERTION_VERSION_3, WEBAUTHN_ASSERTION_VERSION_4,
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6,
    WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG, WEBAUTHN_CLIENT_DATA,
    WEBAUTHN_CLIENT_DATA_CURRENT_VERSION, WEBAUTHN_CREDENTIAL_EX,
    WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION, WEBAUTHN_CREDENTIAL_LIST,
    WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, WEBAUTHN_HASH_ALGORITHM_SHA_256,
    WEBAUTHN_HMAC_SECRET_SALT, WEBAUTHN_HMAC_SECRET_SALT_VALUES, WebAuthNAuthenticatorGetAssertion,
    WebAuthNCancelCurrentOperation, WebAuthNFreeAssertion, WebAuthNGetApiVersionNumber,
    WebAuthNGetCancellationId,
};
use windows::core::{Error, GUID, PCWSTR};

use crate::webauthn_hmac::{Pair, SECRET_LEN, Salts, SignIn, Signed};

/// The oldest API of Windows that takes the salts and returns the secrets.
const MIN_API: u32 = 4;
/// Time for the PIN and the touch when the server gives none, like in `ironrdp-rdpewa-native`.
const DEFAULT_TIMEOUT_MS: u32 = 60_000;

/// Shared by all the openings of the channel in a session: the server opens it anew for every
/// operation, and a cancellation may come through another opening.
#[derive(Default)]
pub(crate) struct State {
    native: Arc<WindowsRdpewaSessionState>,
    /// The sign-in with hmac-secret in progress.
    running: Mutex<Option<GUID>>,
}

impl State {
    fn running(&self) -> Option<GUID> {
        *self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_running(&self, id: Option<GUID>) {
        *self.running.lock().unwrap_or_else(PoisonError::into_inner) = id;
    }
}

pub(crate) struct Backend {
    native: WindowsRdpewaBackend,
    /// The main window of the application (`HWND`), the parent of the system window; 0 without one.
    window: isize,
    state: Arc<State>,
}

impl Backend {
    pub(crate) fn new(window: isize, state: Arc<State>) -> Self {
        Self {
            native: WindowsRdpewaBackend::new_with_session_state(window, Arc::clone(&state.native)),
            window,
            state,
        }
    }

    /// The sign-in and its salts, when this module has to perform the operation. Without a window,
    /// on an older Windows or without the client data the other crate decides, as before.
    fn with_salts(&self, request: &WebAuthnOperationRequest) -> Option<(SignIn, Pair)> {
        // SAFETY: a function without arguments that returns a number.
        let api = unsafe { WebAuthNGetApiVersionNumber() };
        if self.window == 0 || api < MIN_API || request.client_data_json.is_empty() {
            return None;
        }
        let mut sign_in = SignIn::parse(&request.raw_request)?;
        match std::mem::replace(&mut sign_in.salts, Salts::None) {
            Salts::Global(salts) => Some((sign_in, salts)),
            Salts::None | Salts::Unsupported => None,
        }
    }
}

impl RdpewaClientHandler for Backend {
    fn api_version(&mut self) -> RdpewaResult<u32> {
        self.native.api_version()
    }

    fn is_uvpaa(&mut self) -> RdpewaResult<bool> {
        self.native.is_uvpaa()
    }

    fn cancel_current_operation(&mut self, cancellation_id: &[u8]) -> RdpewaResult<()> {
        match guid(cancellation_id) {
            Some(id) if self.state.running() == Some(id) => {
                // SAFETY: the pointer is to a local variable that lives until the end of the call.
                unsafe { WebAuthNCancelCurrentOperation(&raw const id) }.map_err(|e| {
                    RdpewaHandlerError::new(code(&e), "WebAuthNCancelCurrentOperation failed")
                })
            }
            _ => self.native.cancel_current_operation(cancellation_id),
        }
    }

    fn begin_webauthn(
        &mut self,
        request: WebAuthnOperationRequest,
        mut reply: RdpewaResponseSender,
    ) -> RdpewaResult<WebAuthnDispatch> {
        if self.state.running().is_some() {
            return Err(RdpewaHandlerError::new(
                E_BUSY,
                "a WebAuthn operation is already in progress",
            ));
        }
        let Some((sign_in, salts)) = self.with_salts(&request) else {
            return self.native.begin_webauthn(request, reply);
        };
        let id = match request.para.cancellation_id.as_deref() {
            Some(id) => guid(id).ok_or_else(|| {
                RdpewaHandlerError::new(E_INVALIDARG, "invalid WebAuthn cancellation ID")
            })?,
            // SAFETY: a function without arguments that returns an identifier.
            None => unsafe { WebAuthNGetCancellationId() }.map_err(|e| {
                RdpewaHandlerError::new(code(&e), "WebAuthNGetCancellationId failed")
            })?,
        };
        let (window, state) = (self.window, Arc::clone(&self.state));
        state.set_running(Some(id));
        let started = thread::Builder::new()
            .name("webauthn-hmac".to_owned())
            .spawn(move || {
                let answer = sign_in_with(window, &request, sign_in, salts, id);
                state.set_running(None);
                reply.send(match answer {
                    Ok(payload) => RdpewaResponse::with_payload(S_OK, payload),
                    Err(hresult) => RdpewaResponse::from_hresult(hresult),
                });
            });
        if started.is_err() {
            self.state.set_running(None);
            return Err(RdpewaHandlerError::fail(
                "failed to start the WebAuthn thread",
            ));
        }
        Ok(WebAuthnDispatch::Async)
    }

    fn get_credentials(&mut self, rp_id: &str) -> RdpewaResult<Vec<CredentialMetadata>> {
        self.native.get_credentials(rp_id)
    }
}

/// The `HRESULT` as the protocol carries it.
fn code(error: &Error) -> u32 {
    error.code().0.cast_unsigned()
}

fn guid(bytes: &[u8]) -> Option<GUID> {
    let bytes: [u8; 16] = bytes.try_into().ok()?;
    let [a, b, c, d, e, f, g, h, rest @ ..] = bytes;
    Some(GUID {
        data1: u32::from_le_bytes([a, b, c, d]),
        data2: u16::from_le_bytes([e, f]),
        data3: u16::from_le_bytes([g, h]),
        data4: rest,
    })
}

fn len(bytes: &[u8]) -> Result<u32, u32> {
    u32::try_from(bytes.len()).map_err(|_| E_INVALIDARG)
}

/// Shows the system window and returns the content of the response, or the `HRESULT` of the failure.
fn sign_in_with(
    window: isize,
    request: &WebAuthnOperationRequest,
    mut sign_in: SignIn,
    mut salts: Pair,
    mut cancellation: GUID,
) -> Result<Vec<u8>, u32> {
    let rp_id: Vec<u16> = sign_in.rp_id.encode_utf16().chain([0]).collect();
    let mut json = request.client_data_json.clone();
    let client = WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: len(&json)?,
        pbClientDataJSON: json.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };
    let mut allowed = Vec::with_capacity(sign_in.credentials.len());
    for id in &mut sign_in.credentials {
        allowed.push(WEBAUTHN_CREDENTIAL_EX {
            dwVersion: WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION,
            cbId: len(id)?,
            pbId: id.as_mut_ptr(),
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            dwTransports: 0,
        });
    }
    let mut pointers: Vec<*mut WEBAUTHN_CREDENTIAL_EX> =
        allowed.iter_mut().map(ptr::from_mut).collect();
    let mut list = WEBAUTHN_CREDENTIAL_LIST {
        cCredentials: u32::try_from(pointers.len()).map_err(|_| E_INVALIDARG)?,
        ppCredentials: pointers.as_mut_ptr(),
    };
    let secret_len = SECRET_LEN as u32;
    let mut global = WEBAUTHN_HMAC_SECRET_SALT {
        cbFirst: secret_len,
        pbFirst: salts.first.as_mut_ptr(),
        ..Default::default()
    };
    if let Some(second) = &mut salts.second {
        global.cbSecond = secret_len;
        global.pbSecond = second.as_mut_ptr();
    }
    let mut values = WEBAUTHN_HMAC_SECRET_SALT_VALUES {
        pGlobalHmacSalt: &raw mut global,
        ..Default::default()
    };
    let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
        dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6,
        dwTimeoutMilliseconds: match request.timeout_ms {
            0 => DEFAULT_TIMEOUT_MS,
            ms => ms,
        },
        // The numbers of the protocol are the ones of the API.
        dwAuthenticatorAttachment: request.para.attachment.as_u32(),
        dwUserVerificationRequirement: request.para.user_verification.as_u32(),
        // The remote Windows has already applied the PRF transformation: without this flag the
        // local one would apply it again and the key would return another secret.
        dwFlags: WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG,
        pCancellationId: &raw mut cancellation,
        pAllowCredentialList: if pointers.is_empty() {
            ptr::null_mut()
        } else {
            &raw mut list
        },
        pHmacSecretSaltValues: &raw mut values,
        ..Default::default()
    };

    let parent = HWND(ptr::with_exposed_provenance_mut(window.cast_unsigned()));
    // SAFETY: all the pointers are to local variables that live until the end of the call, and
    // `dwVersion` says which fields of the structures the system may read.
    let assertion = unsafe {
        WebAuthNAuthenticatorGetAssertion(
            parent,
            PCWSTR(rp_id.as_ptr()),
            &raw const client,
            Some(&raw const options),
        )
    }
    .map_err(|e| code(&e))?;
    if assertion.is_null() {
        return Err(E_FAIL);
    }
    // SAFETY: after a success the pointer is to a structure allocated by the API; it is read once,
    // copied and freed once.
    let (signed, transports) = unsafe {
        let read = read(&*assertion);
        WebAuthNFreeAssertion(assertion);
        read
    };
    if signed.secrets.is_none() {
        crate::log("WebAuthn: the key returned no hmac-secret result");
    }
    let device = DeviceInfo {
        max_msg_size: 2048,
        manufacturer: "Microsoft".to_owned(),
        product: "Windows WebAuthn".to_owned(),
        transports,
        ..Default::default()
    };
    signed.encode(&device).map_err(|_| E_FAIL)
}

/// Copies the answer and the transport out of the structure of the API.
///
/// # Safety
/// `a` must be a result of the API that has not been freed yet.
unsafe fn read(a: &WEBAUTHN_ASSERTION) -> (Signed, u32) {
    // SAFETY: the API describes every buffer with its length, and the fields added later are read
    // only when the version of the structure has them.
    unsafe {
        let secrets = if a.dwVersion >= WEBAUTHN_ASSERTION_VERSION_3 && !a.pHmacSecret.is_null() {
            let s = &*a.pHmacSecret;
            copy(s.pbFirst, s.cbFirst)
                .try_into()
                .ok()
                .map(|first| Pair {
                    first,
                    second: copy(s.pbSecond, s.cbSecond).try_into().ok(),
                })
        } else {
            None
        };
        let signed = Signed {
            credential: copy(a.Credential.pbId, a.Credential.cbId),
            auth_data: copy(a.pbAuthenticatorData, a.cbAuthenticatorData),
            signature: copy(a.pbSignature, a.cbSignature),
            user: copy(a.pbUserId, a.cbUserId),
            secrets,
        };
        let transports = if a.dwVersion >= WEBAUTHN_ASSERTION_VERSION_4 {
            a.dwUsedTransport
        } else {
            0
        };
        (signed, transports)
    }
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
    unsafe { slice::from_raw_parts(ptr, len as usize) }.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancellation_id_has_the_layout_of_windows() {
        let bytes: Vec<u8> = (1..=16).collect();
        assert_eq!(
            guid(&bytes),
            Some(GUID::from_u128(0x0403_0201_0605_0807_090A_0B0C_0D0E_0F10))
        );
        assert_eq!(guid(&bytes[1..]), None);
    }
}
