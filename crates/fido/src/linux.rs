//! FIDO2 key over USB HID (hidraw) through the `ctap-hid-fido2` library.
//!
//! Access to the device is given to an ordinary user by systemd (udev rules mark FIDO keys, and
//! `uaccess` grants rights to the logged-in user). The program supplies the PIN, because Linux has
//! no system window for keys.

use std::panic::{AssertUnwindSafe, catch_unwind};

use ctap_hid_fido2::fidokey::get_assertion::get_assertion_params::Extension as GetExt;
use ctap_hid_fido2::fidokey::make_credential::make_credential_params::Extension as MakeExt;
use ctap_hid_fido2::fidokey::{GetAssertionArgsBuilder, MakeCredentialArgsBuilder};
use ctap_hid_fido2::public_key_credential_user_entity::PublicKeyCredentialUserEntity;
use ctap_hid_fido2::{Cfg, FidoKeyHid, FidoKeyHidFactory};
use zeroize::{Zeroize, Zeroizing};

use crate::{Authenticator, Error, PinEntry, RP_ID, SECRET_LEN, Secret, prf_salt, rp_name};

pub struct HidKey;

/// The library reports errors as text and panics in a few places (no access to udev, an unusual
/// answer of the device), so every call goes through this guard.
fn guarded<T>(f: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| {
        Err(Error::Other(
            lang::pick(
                "the key library stopped working",
                "biblioteka klucza przerwała działanie",
            )
            .into(),
        ))
    })
}

/// Opens the only connected FIDO key.
fn open() -> Result<FidoKeyHid, Error> {
    let mut devices = ctap_hid_fido2::get_fidokey_devices();
    let device = match devices.len() {
        0 => return Err(Error::NoDevice),
        1 => devices.remove(0),
        _ => return Err(Error::ManyDevices),
    };
    let mut cfg = Cfg::init();
    // By default the library prints the request to touch the key to standard output.
    cfg.enable_keep_alive_msg = false;
    FidoKeyHidFactory::create_by_params(&[device.param], &cfg).map_err(|_| {
        Error::Other(
            lang::pick(
                "could not open the key (no access to the device?)",
                "nie udało się otworzyć klucza (brak dostępu do urządzenia?)",
            )
            .into(),
        )
    })
}

/// Translates the error text of the library (it contains the name of the CTAP code) into our error.
fn map_err(device: &FidoKeyHid, e: &str) -> Error {
    let has = |code: &str| e.contains(code);
    if has("CTAP2_ERR_PIN_INVALID") || has("CTAP2_ERR_PIN_AUTH_INVALID") {
        let retries = device
            .get_pin_retries()
            .ok()
            .and_then(|n| u32::try_from(n).ok());
        Error::PinInvalid { retries }
    } else if has("CTAP2_ERR_PIN_AUTH_BLOCKED") {
        Error::PinAuthBlocked
    } else if has("CTAP2_ERR_PIN_BLOCKED") {
        Error::PinBlocked
    } else if has("CTAP2_ERR_PIN_NOT_SET") {
        Error::PinNotSet
    } else if has("CTAP2_ERR_PIN_REQUIRED") || has("pin not set") {
        Error::PinRequired
    } else if has("CTAP2_ERR_NO_CREDENTIALS") || has("CTAP2_ERR_INVALID_CREDENTIAL") {
        Error::NotRegistered
    } else if has("CTAP2_ERR_CREDENTIAL_EXCLUDED") {
        Error::AlreadyRegistered
    } else if has("CTAP2_ERR_USER_ACTION_TIMEOUT") || has("CTAP2_ERR_ACTION_TIMEOUT") {
        Error::Timeout
    } else if has("CTAP2_ERR_KEEPALIVE_CANCEL") || has("CTAP2_ERR_OPERATION_DENIED") {
        Error::Cancelled
    } else if has("CTAP2_ERR_UNSUPPORTED_EXTENSION") || has("CTAP2_ERR_UNSUPPORTED_OPTION") {
        Error::Unsupported(
            lang::pick(
                "the key does not support hmac-secret",
                "klucz nie obsługuje hmac-secret",
            )
            .into(),
        )
    } else {
        // The text of the library is the name of a status code or a description of a transport
        // error, without user data.
        Error::Other(e.to_owned())
    }
}

fn required(pin: Option<&str>) -> Result<&str, Error> {
    pin.filter(|p| !p.is_empty()).ok_or(Error::PinRequired)
}

impl Authenticator for HidKey {
    fn pin_entry(&self) -> PinEntry {
        PinEntry::App
    }

    fn register(&self, pin: Option<&str>, exclude: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
        let pin = required(pin)?;
        guarded(|| {
            let device = open()?;
            let challenge = crate::challenge()?;
            // The credential is not stored on the key (no `rk`), so it takes no space. The user
            // identifier means nothing: the protocol requires it to be there.
            let user = PublicKeyCredentialUserEntity::new(
                Some(&challenge[..16]),
                Some(rp_name()),
                Some(rp_name()),
            );
            let mut builder = MakeCredentialArgsBuilder::new(RP_ID, &challenge)
                .pin(pin)
                .user_entity(&user)
                .extensions(&[MakeExt::HmacSecret(Some(true))]);
            for id in exclude {
                builder = builder.exclude_authenticator(id);
            }
            let att = device
                .make_credential_with_args(&builder.build())
                .map_err(|e| map_err(&device, &e.to_string()))?;
            let enabled = att
                .extensions
                .iter()
                .any(|e| matches!(e, MakeExt::HmacSecret(Some(true))));
            if !enabled {
                return Err(Error::Unsupported(
                    lang::pick(
                        "the key does not support hmac-secret",
                        "klucz nie obsługuje hmac-secret",
                    )
                    .into(),
                ));
            }
            if att.credential_descriptor.id.is_empty() {
                return Err(Error::Other(
                    lang::pick(
                        "the key did not return a credential",
                        "klucz nie zwrócił poświadczenia",
                    )
                    .into(),
                ));
            }
            Ok(att.credential_descriptor.id)
        })
    }

    fn secret(
        &self,
        credentials: &[Vec<u8>],
        salt: &[u8; SECRET_LEN],
        pin: Option<&str>,
    ) -> Result<Secret, Error> {
        let pin = required(pin)?;
        if credentials.is_empty() {
            return Err(Error::NotRegistered);
        }
        guarded(|| {
            let device = open()?;
            let challenge = crate::challenge()?;
            let mut builder = GetAssertionArgsBuilder::new(RP_ID, &challenge)
                .pin(pin)
                .extensions(&[GetExt::HmacSecret(Some(prf_salt(salt)))]);
            for id in credentials {
                builder = builder.add_credential_id(id);
            }
            let assertions = device
                .get_assertion_with_args(&builder.build())
                .map_err(|e| map_err(&device, &e.to_string()))?;
            let mut assertion = assertions.into_iter().next().ok_or_else(|| {
                Error::Other(lang::pick("the key did not respond", "klucz nie odpowiedział").into())
            })?;
            // The secret from an operation without user verification is different from the one with
            // the PIN.
            if !assertion.flags.user_verified_result {
                return Err(Error::Other(
                    lang::pick(
                        "the key did not confirm the PIN",
                        "klucz nie potwierdził PIN-u",
                    )
                    .into(),
                ));
            }
            // We zero the source after copying; the internal buffers of the library stay out of our
            // reach.
            let secret = assertion
                .extensions
                .iter_mut()
                .find_map(|e| match e {
                    GetExt::HmacSecret(Some(out)) => {
                        let copy = Zeroizing::new(*out);
                        out.zeroize();
                        Some(copy)
                    }
                    _ => None,
                })
                .ok_or_else(|| {
                    Error::Unsupported(
                        lang::pick(
                            "the key did not return the hmac-secret secret",
                            "klucz nie zwrócił sekretu hmac-secret",
                        )
                        .into(),
                    )
                })?;
            // The key may leave the identifier out when the question concerned a single credential.
            let credential = if assertion.credential_id.is_empty() && credentials.len() == 1 {
                credentials[0].clone()
            } else {
                assertion.credential_id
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
        })
    }
}
