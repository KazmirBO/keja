//! An additional factor when opening the hosts file: the second unlock step with a TOTP code, and
//! turning this requirement on and off.
//!
//! The master password decrypts the file as always. If the document requires a code, the decrypted
//! content waits in `AppState::pending_unlock` and is not available to any command until
//! `unlock_totp` gets a correct code. This is a gate in the program, not a part of the encryption
//! (see `model::mfa`). The secret and the backup codes go to the interface only once, when
//! enabling, because the user has to copy them down; after that they do not leave the backend.

use std::time::{Duration, Instant};

use model::mfa::{self, Totp};
use serde::Serialize;
use tauri::State;
use zeroize::Zeroizing;

use crate::state::{AppState, Unlocked};

/// `unlock` error after which the interface asks for the code.
pub fn needs_totp() -> &'static str {
    lang::pick(
        "NEEDS_TOTP:Enter the code from your authenticator app.",
        "NEEDS_TOTP:Podaj kod z aplikacji uwierzytelniającej.",
    )
}
/// After this many wrong codes the master password has to be given again.
const MAX_FAILURES: u32 = 5;
/// This long the decrypted file waits for the code.
const PENDING_TTL: Duration = Duration::from_secs(5 * 60);
/// This much time there is to finish enabling.
const ENROLL_TTL: Duration = Duration::from_secs(15 * 60);
/// Delay after a wrong code.
const FAILURE_DELAY: Duration = Duration::from_millis(500);

/// A file decrypted with the password, waiting for the code.
pub struct PendingUnlock {
    unlocked: Unlocked,
    failures: u32,
    since: Instant,
}

/// The secret drawn when enabling, not yet saved in the document.
pub struct Enrollment {
    secret: Zeroizing<Vec<u8>>,
    since: Instant,
}

/// Sets the decrypted file aside until the code is given (replaces the one set aside before).
pub fn begin_second_step(state: &AppState, unlocked: Unlocked) {
    *state.pending_unlock.lock().expect("pending_unlock") = Some(PendingUnlock {
        unlocked,
        failures: 0,
        since: Instant::now(),
    });
}

/// Drops the file waiting for the code and the unfinished enabling (file lock, interface reload).
pub fn clear(state: &AppState) {
    *state.pending_unlock.lock().expect("pending_unlock") = None;
    *state.totp_enroll.lock().expect("totp_enroll") = None;
}

/// Drops the file set aside and the unfinished enabling after their time is up. The idle task calls
/// this also with the file locked, because otherwise an abandoned code step would keep the
/// decrypted document in memory until the program exits.
pub fn expire(state: &AppState) {
    expire_at(state, Instant::now());
}

fn expire_at(state: &AppState, now: Instant) {
    let mut slot = state.pending_unlock.lock().expect("pending_unlock");
    if slot
        .as_ref()
        .is_some_and(|p| now.duration_since(p.since) > PENDING_TTL)
    {
        *slot = None;
    }
    drop(slot);
    let mut slot = state.totp_enroll.lock().expect("totp_enroll");
    if slot
        .as_ref()
        .is_some_and(|e| now.duration_since(e.since) > ENROLL_TTL)
    {
        *slot = None;
    }
}

/// The second unlock step: a TOTP code or a backup code (which is then used up).
pub(crate) async fn finish_unlock(state: &AppState, code: &str, now: u64) -> Result<(), String> {
    let locks = state.locks.load(std::sync::atomic::Ordering::SeqCst);
    // The lock is released before every `await`.
    let outcome = {
        let mut slot = state.pending_unlock.lock().expect("pending_unlock");
        let Some(p) = slot.as_mut() else {
            return Err(
                lang::pick("TOTP_EXPIRED:Enter the master password first. The code step expired or unlocking was interrupted.", "TOTP_EXPIRED:Najpierw podaj hasło główne. Krok kodu wygasł albo odblokowanie przerwano.")
                    .into(),
            );
        };
        if p.since.elapsed() > PENDING_TTL {
            *slot = None;
            return Err(
                lang::pick("TOTP_EXPIRED:The time to enter the code has passed. Enter the master password again.", "TOTP_EXPIRED:Minął czas na podanie kodu. Podaj hasło główne ponownie.").into(),
            );
        }
        let Some(totp) = p.unlocked.doc.mfa.totp.as_ref() else {
            // Should not happen: only a document with TOTP is set aside.
            *slot = None;
            return Err(lang::pick(
                "Enter the master password first.",
                "Najpierw podaj hasło główne.",
            )
            .into());
        };
        let by_code = totp.verify(code, now);
        let by_recovery = !by_code && totp.has_recovery(code);
        if by_code || by_recovery {
            Ok((slot.take().expect("checked").unlocked, by_recovery))
        } else {
            p.failures += 1;
            if p.failures >= MAX_FAILURES {
                *slot = None;
                Err(lang::pick(
                    "TOTP_EXPIRED:Too many wrong codes. Enter the master password again.",
                    "TOTP_EXPIRED:Za dużo błędnych kodów. Podaj hasło główne ponownie.",
                ))
            } else {
                Err(lang::pick(
                    "TOTP_BAD:Wrong code. Check that the clocks of this computer and of your phone are set correctly.",
                    "TOTP_BAD:Nieprawidłowy kod. Sprawdź, czy zegary tego komputera i telefonu są dobrze ustawione.",
                ))
            }
        }
    };
    let (unlocked, by_recovery) = match outcome {
        Ok(v) => v,
        Err(e) => {
            tokio::time::sleep(FAILURE_DELAY).await;
            state.log("unlock: wrong code of the additional factor");
            return Err(e.into());
        }
    };
    // A file lock after the document set aside is taken out drops the result (`unlock_guard`).
    let Some(mut inner) = crate::commands::unlock_guard(state, locks).await else {
        return Err(lang::pick(
            "TOTP_EXPIRED:Unlocking was interrupted. Enter the master password again.",
            "TOTP_EXPIRED:Odblokowanie przerwano. Podaj hasło główne ponownie.",
        )
        .into());
    };
    *inner = Some(unlocked);
    // `mutate` below takes the same lock.
    drop(inner);
    if by_recovery {
        // Using up a backup code changes the document, so it goes the ordinary save path. When the
        // save fails, the file stays locked: a code that could not be used up must not open it.
        let used = state
            .mutate(|doc| {
                doc.mfa
                    .totp
                    .as_mut()
                    .map(|t| t.use_recovery(code))
                    .filter(|used| *used)
                    .map(|_| ())
                    .ok_or_else(|| {
                        lang::pick(
                            "The backup code has already been used.",
                            "Kod zapasowy został już wykorzystany.",
                        )
                        .to_string()
                    })
            })
            .await;
        if let Err(e) = used {
            *state.inner.lock().await = None;
            return Err(e);
        }
        state.log("hosts file unlocked with a backup code");
    } else {
        state.log("hosts file unlocked (password and code)");
    }
    state.touch_activity();
    Ok(())
}

/// The second step of unlocking a file that requires a code.
#[tauri::command]
pub async fn unlock_totp(state: State<'_, AppState>, code: String) -> Result<(), String> {
    finish_unlock(&state, &code, crate::state::unix_secs()).await
}

/// Data for setting up the authenticator app. Shown once, when enabling.
#[derive(Serialize)]
pub struct TotpSetup {
    /// The secret in base32, for typing in by hand.
    pub secret: String,
    /// An `otpauth://` address to paste or to turn into a QR code.
    pub uri: String,
}

pub(crate) async fn begin_enrollment(state: &AppState) -> Result<TotpSetup, String> {
    state
        .read(|doc| match doc.mfa.totp {
            Some(_) => Err(lang::pick(
                "One-time codes are already turned on.",
                "Kody jednorazowe są już włączone.",
            )
            .to_string()),
            None => Ok(()),
        })
        .await?;
    let secret = vault::random_bytes::<{ mfa::SECRET_LEN }>().map_err(|e| e.to_string())?;
    let setup = TotpSetup {
        secret: mfa::base32(&secret),
        uri: mfa::otpauth_uri(&secret, "Keja", lang::pick("hosts file", "plik z hostami")),
    };
    *state.totp_enroll.lock().expect("totp_enroll") = Some(Enrollment {
        secret: Zeroizing::new(secret.to_vec()),
        since: Instant::now(),
    });
    Ok(setup)
}

/// Draws a TOTP secret and returns it to be shown. The requirement starts to apply only after
/// `totp_enable`.
#[tauri::command]
pub async fn totp_begin(state: State<'_, AppState>) -> Result<TotpSetup, String> {
    begin_enrollment(&state).await
}

pub(crate) async fn finish_enrollment(
    state: &AppState,
    code: &str,
    now: u64,
) -> Result<Vec<String>, String> {
    let secret = {
        let mut slot = state.totp_enroll.lock().expect("totp_enroll");
        match slot.as_ref() {
            Some(e) if e.since.elapsed() <= ENROLL_TTL => e.secret.clone(),
            _ => {
                *slot = None;
                return Err(lang::pick(
                    "Start turning the codes on again: the secret expired.",
                    "Zacznij włączanie od nowa: sekret wygasł.",
                )
                .into());
            }
        }
    };
    // The code proves that the authenticator app has the same secret; without it a typo while
    // copying easily locks one out of the file.
    if !mfa::verify(&secret, code, now) {
        return Err(lang::pick(
            "Wrong code. Enter the current code from your authenticator app.",
            "Nieprawidłowy kod. Wpisz bieżący kod z aplikacji uwierzytelniającej.",
        )
        .into());
    }
    let mut codes = Vec::with_capacity(mfa::RECOVERY_CODES);
    for _ in 0..mfa::RECOVERY_CODES {
        let random = vault::random_bytes::<7>().map_err(|e| e.to_string())?;
        codes.push(mfa::recovery_code(&random));
    }
    let totp = Totp::new(secret.to_vec(), &codes);
    state
        .mutate(|doc| {
            if doc.mfa.totp.is_some() {
                return Err(lang::pick(
                    "One-time codes are already turned on.",
                    "Kody jednorazowe są już włączone.",
                )
                .to_string());
            }
            doc.mfa.totp = Some(totp);
            Ok(())
        })
        .await?;
    *state.totp_enroll.lock().expect("totp_enroll") = None;
    state.log("one-time codes for opening the file turned on");
    Ok(codes)
}

/// Turns the code requirement on after checking the first code. Returns the backup codes to be
/// shown once.
#[tauri::command]
pub async fn totp_enable(state: State<'_, AppState>, code: String) -> Result<Vec<String>, String> {
    finish_enrollment(&state, &code, crate::state::unix_secs()).await
}

pub(crate) async fn disable(state: &AppState, code: &str, now: u64) -> Result<(), String> {
    state
        .mutate(|doc| {
            let totp = doc.mfa.totp.as_ref().ok_or(lang::pick(
                "One-time codes are not turned on.",
                "Kody jednorazowe nie są włączone.",
            ))?;
            if !totp.verify(code, now) && !totp.has_recovery(code) {
                return Err(lang::pick("Wrong code.", "Nieprawidłowy kod.").to_string());
            }
            doc.mfa.totp = None;
            Ok(())
        })
        .await?;
    state.log("one-time codes for opening the file turned off");
    Ok(())
}

/// Turns the code requirement off. Requires the current code or a backup code.
#[tauri::command]
pub async fn totp_disable(state: State<'_, AppState>, code: String) -> Result<(), String> {
    disable(&state, &code, crate::state::unix_secs()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::Document;
    use std::path::{Path, PathBuf};
    use vault::{KdfParams, Vault};

    const NOW: u64 = 1_800_000_000;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mrm-mfa-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    async fn unlocked_state(dir: &Path) -> AppState {
        let path = dir.join("hosts.mrm");
        let doc = Document::default();
        let vault = Vault::create(&path, "main-pass", KdfParams::FAST_FOR_TESTS, &doc).unwrap();
        let state = AppState::new(path);
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        state
    }

    /// The current code for a secret given in base32 (as the app on the phone would compute it).
    fn current(setup: &TotpSetup, now: u64) -> String {
        // Getting the secret back from base32 by comparing with the document is not possible before
        // enabling, so the test decodes it itself.
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut bits = 0u32;
        let mut buffer = 0u32;
        let mut secret = Vec::new();
        for c in setup.secret.bytes() {
            buffer = (buffer << 5) | alphabet.iter().position(|a| *a == c).unwrap() as u32;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                secret.push((buffer >> bits) as u8);
            }
        }
        format!("{:06}", mfa::code_at(&secret, now / mfa::PERIOD))
    }

    /// Opens the file with the password like the `unlock` command: a document with TOTP is set
    /// aside.
    async fn open_with_password(state: &AppState) -> Result<(), String> {
        let (vault, doc) =
            Vault::open::<Document>(state.path.clone(), "main-pass").map_err(|e| e.to_string())?;
        if doc.mfa.totp.is_some() {
            begin_second_step(state, Unlocked { vault, doc });
            return Err(needs_totp().into());
        }
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        Ok(())
    }

    async fn is_unlocked(state: &AppState) -> bool {
        state.inner.lock().await.is_some()
    }

    #[tokio::test]
    async fn expire_drops_stale_pending_unlock() {
        let d = dir("expiry");
        let state = unlocked_state(&d).await;
        let (vault, doc) = Vault::open::<Document>(state.path.clone(), "main-pass").unwrap();
        begin_second_step(&state, Unlocked { vault, doc });
        expire(&state);
        assert!(
            state.pending_unlock.lock().unwrap().is_some(),
            "the fresh one stays"
        );
        // The time after the first step, not a first step in the past: on Windows the clock starts
        // with the system, so on a machine turned on just now it does not go that far back.
        expire_at(
            &state,
            Instant::now() + PENDING_TTL + Duration::from_secs(1),
        );
        assert!(state.pending_unlock.lock().unwrap().is_none());
        let e = finish_unlock(&state, "000000", NOW).await.unwrap_err();
        assert!(e.starts_with("TOTP_EXPIRED:"), "{e}");
    }

    #[tokio::test]
    async fn enabling_requires_a_valid_code_and_protects_the_file() {
        let d = dir("enable");
        let state = unlocked_state(&d).await;
        assert_eq!(
            std::fs::read(&state.path).unwrap()[4],
            vault::FORMAT_VERSION
        );
        // Without a start there is nothing to confirm.
        let e = finish_enrollment(&state, "000000", NOW).await.unwrap_err();
        assert!(e.contains("the secret expired"), "{e}");
        let setup = begin_enrollment(&state).await.unwrap();
        assert_eq!(setup.secret.len(), 32);
        assert!(setup.uri.starts_with("otpauth://totp/") && setup.uri.contains(&setup.secret));
        // A wrong code enables nothing and allows another try.
        let e = finish_enrollment(&state, "000000", NOW).await.unwrap_err();
        assert!(e.contains("Wrong code"), "{e}");
        state
            .read(|doc| {
                assert!(doc.mfa.is_empty());
                Ok(())
            })
            .await
            .unwrap();
        let codes = finish_enrollment(&state, &current(&setup, NOW), NOW)
            .await
            .unwrap();
        assert_eq!(codes.len(), mfa::RECOVERY_CODES);
        assert!(codes.iter().all(|c| c.len() == mfa::RECOVERY_LEN + 1));
        // The file is now in version 2, and the secret and the backup codes are not in it in the
        // clear.
        let bytes = std::fs::read(&state.path).unwrap();
        assert_eq!(bytes[4], vault::FORMAT_PROTECTED);
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains(&setup.secret) && !text.contains(&codes[0]));
        // The document holds hashes of the backup codes, not the codes themselves.
        state
            .read(|doc| {
                let t = doc.mfa.totp.as_ref().unwrap();
                assert_eq!(t.recovery.len(), mfa::RECOVERY_CODES);
                assert!(!t.recovery.contains(&codes[0]));
                Ok(())
            })
            .await
            .unwrap();
        // A second enabling is rejected.
        let e = begin_enrollment(&state).await.err().unwrap();
        assert!(e.contains("already turned on"), "{e}");
    }

    #[tokio::test]
    async fn unlock_needs_password_then_code_and_limits_attempts() {
        let d = dir("unlock");
        let state = unlocked_state(&d).await;
        let setup = begin_enrollment(&state).await.unwrap();
        let codes = finish_enrollment(&state, &current(&setup, NOW), NOW)
            .await
            .unwrap();
        *state.inner.lock().await = None;

        // The code without the password gives nothing.
        let e = finish_unlock(&state, &current(&setup, NOW), NOW)
            .await
            .unwrap_err();
        assert!(e.contains("Enter the master password first"), "{e}");
        // The password alone does not unlock.
        assert_eq!(open_with_password(&state).await.unwrap_err(), needs_totp());
        assert!(!is_unlocked(&state).await);
        assert!(state.read(|_| Ok(())).await.is_err());
        // A wrong code: still locked, one can keep trying.
        let e = finish_unlock(&state, "000000", NOW).await.unwrap_err();
        assert!(e.starts_with("TOTP_BAD:"), "{e}");
        assert!(!is_unlocked(&state).await);
        // A good code unlocks.
        finish_unlock(&state, &current(&setup, NOW), NOW)
            .await
            .unwrap();
        assert!(is_unlocked(&state).await);
        // The code does not work a second time without the password again (nothing is set aside).
        *state.inner.lock().await = None;
        let e = finish_unlock(&state, &current(&setup, NOW), NOW)
            .await
            .unwrap_err();
        assert!(e.contains("Enter the master password first"), "{e}");

        // Five wrong codes force the password again, even when the sixth is good.
        open_with_password(&state).await.unwrap_err();
        for i in 0..MAX_FAILURES {
            let e = finish_unlock(&state, "111111", NOW).await.unwrap_err();
            let last = i + 1 == MAX_FAILURES;
            assert_eq!(e.starts_with("TOTP_EXPIRED:"), last, "{i}: {e}");
        }
        let e = finish_unlock(&state, &current(&setup, NOW), NOW)
            .await
            .unwrap_err();
        assert!(e.contains("Enter the master password first"), "{e}");
        assert!(!is_unlocked(&state).await);

        // A backup code unlocks once and disappears from the file.
        open_with_password(&state).await.unwrap_err();
        finish_unlock(&state, &codes[0].to_lowercase(), NOW)
            .await
            .unwrap();
        assert!(is_unlocked(&state).await);
        state
            .read(|doc| {
                assert_eq!(
                    doc.mfa.totp.as_ref().unwrap().recovery.len(),
                    mfa::RECOVERY_CODES - 1
                );
                Ok(())
            })
            .await
            .unwrap();
        *state.inner.lock().await = None;
        open_with_password(&state).await.unwrap_err();
        let e = finish_unlock(&state, &codes[0], NOW).await.unwrap_err();
        assert!(e.starts_with("TOTP_BAD:"), "{e}");

        // A file lock drops the file waiting for the code.
        clear(&state);
        let e = finish_unlock(&state, &current(&setup, NOW), NOW)
            .await
            .unwrap_err();
        assert!(e.contains("Enter the master password first"), "{e}");
    }

    #[tokio::test]
    async fn disabling_requires_a_code_and_returns_file_to_version_1() {
        let d = dir("disable");
        let state = unlocked_state(&d).await;
        let setup = begin_enrollment(&state).await.unwrap();
        let codes = finish_enrollment(&state, &current(&setup, NOW), NOW)
            .await
            .unwrap();
        let e = disable(&state, "000000", NOW).await.unwrap_err();
        assert!(e.contains("Wrong code"), "{e}");
        assert_eq!(
            std::fs::read(&state.path).unwrap()[4],
            vault::FORMAT_PROTECTED
        );
        disable(&state, &current(&setup, NOW), NOW).await.unwrap();
        assert_eq!(
            std::fs::read(&state.path).unwrap()[4],
            vault::FORMAT_VERSION
        );
        *state.inner.lock().await = None;
        open_with_password(&state).await.unwrap();
        assert!(is_unlocked(&state).await);
        let e = disable(&state, &current(&setup, NOW), NOW)
            .await
            .unwrap_err();
        assert!(e.contains("are not turned on"), "{e}");
        // Turning off with a backup code.
        let setup = begin_enrollment(&state).await.unwrap();
        let codes2 = finish_enrollment(&state, &current(&setup, NOW), NOW)
            .await
            .unwrap();
        assert_ne!(codes, codes2);
        disable(&state, &codes2[3], NOW).await.unwrap();
        state
            .read(|doc| {
                assert!(doc.mfa.is_empty());
                Ok(())
            })
            .await
            .unwrap();
    }
}
