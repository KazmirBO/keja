//! Executor of redirected key operations on Windows, in three ways:
//!
//! - whole to the handler of the channel in `webauthn.dll`, as in the Remote Desktop client of
//!   Windows, whenever the request may go there (`webauthn_system`);
//! - a sign-in with the hmac-secret extension through the public functions of that library: this way
//!   is known to open a hosts file of Keja with a real key. A registration with it, when the
//!   handler cannot be used (`webauthn_hmac`);
//! - everything else through `ironrdp-rdpewa-native`.
//!
//! `unsafe`: the calls of `webauthn.dll` and the reading of the structures it returns.

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::{ptr, slice, thread};

use ironrdp_dvc_com_plugin::process_webauthn_dll_request;
use ironrdp_rdpewa::{
    CredentialMetadata, DeviceInfo, E_ABORT, E_BUSY, E_FAIL, E_INVALIDARG, RdpewaClientHandler,
    RdpewaHandlerError, RdpewaResponse, RdpewaResponseSender, RdpewaResult, S_OK, WebAuthnDispatch,
    WebAuthnOperationRequest,
};
use ironrdp_rdpewa_native::{WindowsRdpewaBackend, WindowsRdpewaSessionState};
use windows::Win32::Foundation::HWND;
use windows::Win32::Networking::WindowsWebServices::{
    WEBAUTHN_ASSERTION, WEBAUTHN_ASSERTION_VERSION_3, WEBAUTHN_ASSERTION_VERSION_4,
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6,
    WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG, WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS,
    WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_5,
    WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_6, WEBAUTHN_CLIENT_DATA,
    WEBAUTHN_CLIENT_DATA_CURRENT_VERSION, WEBAUTHN_COSE_CREDENTIAL_PARAMETER,
    WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION, WEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
    WEBAUTHN_CREDENTIAL_ATTESTATION, WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_3,
    WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_4, WEBAUTHN_CREDENTIAL_EX,
    WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION, WEBAUTHN_CREDENTIAL_LIST,
    WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, WEBAUTHN_EXTENSION, WEBAUTHN_EXTENSIONS,
    WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET, WEBAUTHN_HASH_ALGORITHM_SHA_256,
    WEBAUTHN_HMAC_SECRET_SALT, WEBAUTHN_HMAC_SECRET_SALT_VALUES, WEBAUTHN_RP_ENTITY_INFORMATION,
    WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION, WEBAUTHN_USER_ENTITY_INFORMATION,
    WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION, WebAuthNAuthenticatorGetAssertion,
    WebAuthNAuthenticatorMakeCredential, WebAuthNCancelCurrentOperation, WebAuthNFreeAssertion,
    WebAuthNFreeCredentialAttestation, WebAuthNGetApiVersionNumber, WebAuthNGetCancellationId,
};
use windows::core::{BOOL, Error, GUID, PCWSTR};

use crate::webauthn_hmac::{Pair, Registered, Registration, SECRET_LEN, Salts, SignIn, Signed};
use crate::webauthn_system::takes_whole;

/// The oldest API of Windows that takes the salts and returns the secrets.
const MIN_API: u32 = 4;
/// The oldest API with the explicit switch of PRF in a registration (`bEnablePrf`).
const API_WITH_PRF: u32 = 6;
/// Time for the PIN and the touch when the server gives none, like in `ironrdp-rdpewa-native`.
const DEFAULT_TIMEOUT_MS: u32 = 60_000;

/// Shared by all the openings of the channel in a session: the server opens it anew for every
/// operation, and a cancellation may come through another opening.
#[derive(Default)]
pub(crate) struct State {
    native: Arc<WindowsRdpewaSessionState>,
    /// The operation this module performs, also when the system has it whole.
    running: Mutex<Option<GUID>>,
    /// A failure of the handler of Windows is in the log already.
    failure_logged: AtomicBool,
}

impl State {
    fn running(&self) -> Option<GUID> {
        *self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn start(&self, id: GUID) {
        *self.running.lock().unwrap_or_else(PoisonError::into_inner) = Some(id);
    }

    /// The operation is over. After a cancellation the next one may already be in its place.
    fn finish(&self, id: GUID) {
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        if *running == Some(id) {
            *running = None;
        }
    }
}

pub(crate) struct Backend {
    native: WindowsRdpewaBackend,
    /// The main window of the application (`HWND`), the parent of the system window; 0 without one.
    window: isize,
    state: Arc<State>,
}

/// An operation this module performs itself.
enum Operation {
    SignIn(SignIn, Pair),
    Register(Registration),
}

impl Backend {
    pub(crate) fn new(window: isize, state: Arc<State>) -> Self {
        Self {
            native: WindowsRdpewaBackend::new_with_session_state(window, Arc::clone(&state.native)),
            window,
            state,
        }
    }

    /// The operation, when this module has to perform it: one with hmac-secret. Without a window,
    /// on an older Windows or without the client data the other crate decides, as before.
    fn with_hmac_secret(&self, request: &WebAuthnOperationRequest) -> Option<Operation> {
        if self.window == 0 || api_version() < MIN_API || request.client_data_json.is_empty() {
            return None;
        }
        if let Some(registration) = Registration::parse(&request.raw_request) {
            return registration
                .hmac_secret
                .then_some(Operation::Register(registration));
        }
        let mut sign_in = SignIn::parse(&request.raw_request)?;
        match std::mem::replace(&mut sign_in.salts, Salts::None) {
            Salts::Global(salts) => Some(Operation::SignIn(sign_in, salts)),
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
                })?;
                // Like in the other crate: the server starts the next operation at once, before
                // the thread of this one is back from the system.
                self.state.finish(id);
                Ok(())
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
        let operation = self.with_hmac_secret(&request);
        let whole =
            !matches!(operation, Some(Operation::SignIn(..))) && takes_whole(&request.raw_request);
        if operation.is_none() && !whole {
            return self.native.begin_webauthn(request, reply);
        }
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
        let mut native = WindowsRdpewaBackend::new_with_session_state(
            self.window,
            Arc::clone(&self.state.native),
        );
        state.start(id);
        let started = thread::Builder::new()
            .name("webauthn".to_owned())
            .spawn(move || {
                if whole {
                    match process_webauthn_dll_request(&request.raw_request) {
                        Ok(answer) => {
                            state.finish(id);
                            reply.send_raw(answer);
                            return;
                        }
                        // The handler could not be started or gave no answer.
                        Err(e) => {
                            if !state.failure_logged.swap(true, Ordering::Relaxed) {
                                crate::log(format!(
                                    "WebAuthn: the channel handler of Windows failed ({e}), trying the public functions"
                                ));
                            }
                        }
                    }
                    // Cancelled in the meantime: no other window for it.
                    if state.running() != Some(id) {
                        reply.send(RdpewaResponse::from_hresult(E_ABORT));
                        return;
                    }
                }
                let answer = match operation {
                    Some(Operation::SignIn(sign_in, salts)) => {
                        sign_in_with(window, &request, sign_in, salts, id)
                    }
                    Some(Operation::Register(registration)) => {
                        register_with(window, &request, registration, id)
                    }
                    None => {
                        state.finish(id);
                        begin_native(&mut native, request, reply);
                        return;
                    }
                };
                state.finish(id);
                reply.send(match answer {
                    Ok(payload) => RdpewaResponse::with_payload(S_OK, payload),
                    Err(hresult) => RdpewaResponse::from_hresult(hresult),
                });
            });
        if started.is_err() {
            self.state.finish(id);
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

/// Hands the operation over to the other crate from a thread of this module: a refusal comes back
/// here as a value, and the server has to get it as an answer.
fn begin_native(
    native: &mut WindowsRdpewaBackend,
    request: WebAuthnOperationRequest,
    reply: RdpewaResponseSender,
) {
    let reply = Arc::new(Mutex::new(reply));
    let later = Arc::clone(&reply);
    let sender = RdpewaResponseSender::new(move |answer| {
        later
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .send_raw(answer);
    });
    if let Err(e) = native.begin_webauthn(request, sender) {
        reply
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .send(RdpewaResponse::from_hresult(e.hresult));
    }
}

fn api_version() -> u32 {
    // SAFETY: a function without arguments that returns a number.
    unsafe { WebAuthNGetApiVersionNumber() }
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

fn count<T>(items: &[T]) -> Result<u32, u32> {
    u32::try_from(items.len()).map_err(|_| E_INVALIDARG)
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// The client data in the form of the API; the structure points to `json`.
fn client_data(json: &mut [u8]) -> Result<WEBAUTHN_CLIENT_DATA, u32> {
    Ok(WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: len(json)?,
        pbClientDataJSON: json.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    })
}

/// Credentials in the form of the API; the structures point to `ids`.
fn credentials(ids: &mut [Vec<u8>]) -> Result<Vec<WEBAUTHN_CREDENTIAL_EX>, u32> {
    ids.iter_mut()
        .map(|id| {
            Ok(WEBAUTHN_CREDENTIAL_EX {
                dwVersion: WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION,
                cbId: len(id)?,
                pbId: id.as_mut_ptr(),
                pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                dwTransports: 0,
            })
        })
        .collect()
}

fn timeout(request: &WebAuthnOperationRequest) -> u32 {
    match request.timeout_ms {
        0 => DEFAULT_TIMEOUT_MS,
        ms => ms,
    }
}

/// The device as `ironrdp-rdpewa-native` describes it.
fn device(transports: u32, resident_key: Option<bool>) -> DeviceInfo {
    DeviceInfo {
        max_msg_size: 2048,
        manufacturer: "Microsoft".to_owned(),
        product: "Windows WebAuthn".to_owned(),
        transports,
        resident_key,
        ..Default::default()
    }
}

/// Shows the system window and returns the content of the response, or the `HRESULT` of the failure.
fn register_with(
    window: isize,
    request: &WebAuthnOperationRequest,
    mut registration: Registration,
    mut cancellation: GUID,
) -> Result<Vec<u8>, u32> {
    let rp_id = wide(&registration.rp_id);
    let rp_name = wide(
        registration
            .rp_name
            .as_deref()
            .unwrap_or(&registration.rp_id),
    );
    let user_name = wide(&registration.user_name);
    let user_display_name = wide(&registration.user_display_name);
    let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
        dwVersion: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
        pwszId: PCWSTR(rp_id.as_ptr()),
        pwszName: PCWSTR(rp_name.as_ptr()),
        pwszIcon: PCWSTR::null(),
    };
    let user = WEBAUTHN_USER_ENTITY_INFORMATION {
        dwVersion: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
        cbId: len(&registration.user_id)?,
        pbId: registration.user_id.as_mut_ptr(),
        pwszName: PCWSTR(user_name.as_ptr()),
        pwszIcon: PCWSTR::null(),
        pwszDisplayName: PCWSTR(user_display_name.as_ptr()),
    };
    let mut algorithms: Vec<WEBAUTHN_COSE_CREDENTIAL_PARAMETER> = registration
        .algorithms
        .iter()
        .map(|alg| WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
            dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            lAlg: *alg,
        })
        .collect();
    let algorithms = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
        cCredentialParameters: count(&algorithms)?,
        pCredentialParameters: algorithms.as_mut_ptr(),
    };
    let mut json = request.client_data_json.clone();
    let client = client_data(&mut json)?;
    let mut excluded = credentials(&mut registration.excluded)?;
    let mut pointers: Vec<*mut WEBAUTHN_CREDENTIAL_EX> =
        excluded.iter_mut().map(ptr::from_mut).collect();
    let mut list = WEBAUTHN_CREDENTIAL_LIST {
        cCredentials: count(&pointers)?,
        ppCredentials: pointers.as_mut_ptr(),
    };
    let mut hmac_secret = BOOL::from(true);
    let mut extension = WEBAUTHN_EXTENSION {
        pwszExtensionIdentifier: WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET,
        cbExtension: size_of::<BOOL>() as u32,
        pvExtension: (&raw mut hmac_secret).cast::<c_void>(),
    };
    let prf = api_version() >= API_WITH_PRF;
    let options = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
        dwVersion: if prf {
            WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_6
        } else {
            WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_5
        },
        dwTimeoutMilliseconds: timeout(request),
        Extensions: WEBAUTHN_EXTENSIONS {
            cExtensions: 1,
            pExtensions: &raw mut extension,
        },
        // The numbers of the protocol are the ones of the API.
        dwAuthenticatorAttachment: request.para.attachment.as_u32(),
        bRequireResidentKey: (registration.resident_key || request.para.require_resident_key)
            .into(),
        dwUserVerificationRequirement: request.para.user_verification.as_u32(),
        dwAttestationConveyancePreference: request.para.attestation.as_u32(),
        pCancellationId: &raw mut cancellation,
        pExcludeCredentialList: if pointers.is_empty() {
            ptr::null_mut()
        } else {
            &raw mut list
        },
        bPreferResidentKey: request.para.prefer_resident_key.into(),
        bEnablePrf: prf.into(),
        ..Default::default()
    };

    let parent = HWND(ptr::with_exposed_provenance_mut(window.cast_unsigned()));
    // SAFETY: all the pointers are to local variables that live until the end of the call, and
    // `dwVersion` says which fields of the structures the system may read.
    let attestation = unsafe {
        WebAuthNAuthenticatorMakeCredential(
            parent,
            &raw const rp,
            &raw const user,
            &raw const algorithms,
            &raw const client,
            Some(&raw const options),
        )
    }
    .map_err(|e| code(&e))?;
    if attestation.is_null() {
        return Err(E_FAIL);
    }
    // SAFETY: after a success the pointer is to a structure allocated by the API; it is read once,
    // copied and freed once.
    let (registered, device) = unsafe {
        let read = read_attestation(&*attestation);
        WebAuthNFreeCredentialAttestation(Some(attestation));
        read
    };
    if !registered.has_hmac_secret() {
        crate::log("WebAuthn: the key did not turn hmac-secret on for the new credential");
    }
    registered.encode(&device).map_err(|_| E_FAIL)
}

/// Copies the answer and the description of the device out of the structure of the API.
///
/// # Safety
/// `a` must be a result of the API that has not been freed yet.
unsafe fn read_attestation(a: &WEBAUTHN_CREDENTIAL_ATTESTATION) -> (Registered, DeviceInfo) {
    // SAFETY: the API describes every buffer with its length and ends the format name with a zero.
    let registered = unsafe {
        Registered {
            format: if a.pwszFormatType.is_null() {
                "none".to_owned()
            } else {
                String::from_utf16_lossy(a.pwszFormatType.as_wide())
            },
            auth_data: copy(a.pbAuthenticatorData, a.cbAuthenticatorData),
            statement: copy(a.pbAttestation, a.cbAttestation),
        }
    };
    // The fields added later are read only when the version of the structure has them.
    let transports = if a.dwVersion >= WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_3 {
        a.dwUsedTransport
    } else {
        0
    };
    let resident_key = (a.dwVersion >= WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_4)
        .then(|| a.bResidentKey.as_bool());
    (registered, device(transports, resident_key))
}

/// Shows the system window and returns the content of the response, or the `HRESULT` of the failure.
fn sign_in_with(
    window: isize,
    request: &WebAuthnOperationRequest,
    mut sign_in: SignIn,
    mut salts: Pair,
    mut cancellation: GUID,
) -> Result<Vec<u8>, u32> {
    let rp_id = wide(&sign_in.rp_id);
    let mut json = request.client_data_json.clone();
    let client = client_data(&mut json)?;
    let mut allowed = credentials(&mut sign_in.credentials)?;
    let mut pointers: Vec<*mut WEBAUTHN_CREDENTIAL_EX> =
        allowed.iter_mut().map(ptr::from_mut).collect();
    let mut list = WEBAUTHN_CREDENTIAL_LIST {
        cCredentials: count(&pointers)?,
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
        dwTimeoutMilliseconds: timeout(request),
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
    signed.encode(&device(transports, None)).map_err(|_| E_FAIL)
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
