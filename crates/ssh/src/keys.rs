//! SSH private keys: decoding (encrypted ones too), import into the hosts file in the OpenSSH form
//! without a passphrase, and reading a key file with a size limit. Neither the key material nor the
//! passphrase reaches `Debug` or error messages.

use std::io::Read;
use std::sync::Arc;

use russh::keys::ssh_key::{self, LineEnding};
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use zeroize::Zeroizing;

/// Limit of the key text and of a key file.
pub const MAX_KEY_TEXT: usize = 64 * 1024;

/// Decrypted private key ready for login. `Debug` does not show the material.
#[derive(Clone)]
pub struct SecretKey(pub(crate) Arc<PrivateKey>);

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let info = self.info();
        write!(f, "SecretKey({} {})", info.algorithm, info.fingerprint)
    }
}

impl SecretKey {
    /// Algorithm and fingerprint of the public key.
    pub fn info(&self) -> KeyInfo {
        KeyInfo {
            algorithm: self.0.algorithm().to_string(),
            fingerprint: self.0.fingerprint(HashAlg::Sha256).to_string(),
        }
    }
}

/// Public key data shown to the user and written to the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// E.g. "ssh-ed25519".
    pub algorithm: String,
    /// E.g. "SHA256:...".
    pub fingerprint: String,
}

impl KeyInfo {
    pub(crate) fn of_public(key: &russh::keys::PublicKey) -> Self {
        KeyInfo {
            algorithm: key.algorithm().to_string(),
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        }
    }

    /// OpenSSH certificate from the agent: the algorithm with the note "(certificate)" and the
    /// fingerprint of the certified key.
    pub(crate) fn of_certificate(cert: &russh::keys::Certificate) -> Self {
        let key = cert.public_key();
        KeyInfo {
            algorithm: lang::tr!("{} (certificate)", "{} (certyfikat)", key.algorithm()),
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("{}", lang::tr!("the key is encrypted and needs a passphrase", "klucz jest zaszyfrowany i wymaga hasła"))]
    NeedsPassphrase,
    #[error("{}", lang::tr!("wrong key passphrase", "nieprawidłowe hasło klucza"))]
    WrongPassphrase,
    #[error("{}", lang::tr!("unsupported or damaged key: {0}", "nieobsługiwany albo uszkodzony klucz: {0}", .0))]
    Invalid(String),
    #[error("{}", lang::tr!("the key is too large (the limit is 64 KiB)", "klucz jest za duży (limit 64 KiB)"))]
    TooLarge,
    #[error("{}", lang::tr!("cannot read the key file: {0}", "nie można odczytać pliku klucza: {0}", .0))]
    Unreadable(String),
}

const PKCS8_ENCRYPTED: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----";
const PPK_HEADER: &str = "PuTTY-User-Key-File-";
/// The only PEM encryption (PKCS#5) that russh reads.
const DEK_AES_128: &str = "DEK-Info: AES-128-CBC,";

/// What is known about the encryption of a key from the text alone (without decoding).
struct Markers {
    pkcs8_encrypted: bool,
    pkcs8_plain: bool,
    /// `DEK-Info:` line (encrypted PKCS#5 PEM).
    dek: Option<String>,
    /// PuTTY file with an encryption other than `none`.
    ppk_encrypted: bool,
    /// `EC PRIVATE KEY` header (the old PEM format of an ECDSA key).
    ec_pem: bool,
}

impl Markers {
    fn of(text: &str) -> Self {
        let ppk = text.trim_start().starts_with(PPK_HEADER);
        let mut m = Markers {
            pkcs8_encrypted: false,
            pkcs8_plain: false,
            dek: None,
            ppk_encrypted: false,
            ec_pem: false,
        };
        for line in text.lines() {
            let line = line.trim();
            if line == PKCS8_ENCRYPTED {
                m.pkcs8_encrypted = true;
            } else if line == "-----BEGIN PRIVATE KEY-----"
                || line == "-----BEGIN EC PRIVATE KEY-----"
            {
                m.ec_pem |= line.contains(" EC ");
                m.pkcs8_plain = true;
            } else if line.starts_with("DEK-Info:") {
                m.dek = Some(line.to_owned());
            } else if ppk && let Some(v) = line.strip_prefix("Encryption:") {
                m.ppk_encrypted = v.trim() != "none";
            }
        }
        m
    }

    fn encrypted(&self) -> bool {
        self.pkcs8_encrypted || self.dek.is_some() || self.ppk_encrypted
    }
}

/// Description of a russh error without the content of the key (PuTTY messages can quote lines of
/// the file).
fn describe(e: &russh::keys::Error) -> String {
    use russh::keys::Error as E;
    let text = match e {
        E::SshKey(ssh_key::Error::Ppk(_)) => lang::pick(
            "invalid or unsupported PuTTY file (.ppk)",
            "nieprawidłowy albo nieobsługiwany plik PuTTY (.ppk)",
        )
        .to_owned(),
        E::CouldNotReadKey => lang::pick(
            "the key format was not recognised",
            "nie rozpoznano formatu klucza",
        )
        .to_owned(),
        E::Decode(_) => {
            lang::pick("invalid base64 encoding", "nieprawidłowe kodowanie base64").to_owned()
        }
        other => other.to_string(),
    };
    text.chars().filter(|c| !c.is_control()).take(200).collect()
}

fn classify(e: russh::keys::Error, m: &Markers, with_pass: bool) -> KeyError {
    use russh::keys::Error as E;
    match &e {
        E::KeyIsEncrypted => return KeyError::NeedsPassphrase,
        E::SshKey(ssh_key::Error::Ppk(p)) if p.to_string() == "private key is encrypted" => {
            return KeyError::NeedsPassphrase;
        }
        _ => {}
    }
    if !with_pass {
        return KeyError::Invalid(describe(&e));
    }
    let wrong = match &e {
        E::SshKey(ssh_key::Error::Crypto) | E::Unpad(_) => true,
        E::SshKey(ssh_key::Error::Ppk(p)) => p.to_string() == "incorrect MAC",
        E::Pkcs8(_) | E::Der(_) | E::Sec1(_) | E::Spki(_) if m.pkcs8_encrypted => true,
        E::Pkcs1(_) | E::Der(_) | E::Rsa(_) if m.dek.is_some() => true,
        // An unsupported algorithm is not a wrong passphrase.
        E::UnknownAlgorithm(_) | E::UnsupportedKeyType { .. } => false,
        // An unrecognised error with a passphrase given and an encrypted header: most likely a
        // wrong passphrase.
        _ => m.encrypted(),
    };
    if wrong {
        KeyError::WrongPassphrase
    } else {
        KeyError::Invalid(describe(&e))
    }
}

/// Decodes a key (OpenSSH, PKCS#8, PKCS#5/PKCS#1 PEM, PuTTY .ppk), an encrypted one too. An empty
/// passphrase (`Some("")`) is treated like `None`.
pub fn parse_key(text: &str, passphrase: Option<&str>) -> Result<SecretKey, KeyError> {
    if text.len() > MAX_KEY_TEXT {
        return Err(KeyError::TooLarge);
    }
    // A BOM (UTF-8 from Windows Notepad) and leading empty lines would end with a format error.
    let text = text.trim_start_matches('\u{feff}').trim_start();
    let passphrase = passphrase.filter(|p| !p.is_empty());
    let m = Markers::of(text);
    if passphrase.is_none() && (m.pkcs8_encrypted || m.ppk_encrypted) {
        // russh does not return `KeyIsEncrypted` here.
        return Err(KeyError::NeedsPassphrase);
    }
    if let Some(dek) = &m.dek
        && !dek.starts_with(DEK_AES_128)
    {
        return Err(KeyError::Invalid(
            lang::pick(
                "unsupported PEM key encryption (only AES-128-CBC is supported)",
                "nieobsługiwane szyfrowanie klucza PEM (obsługiwane jest tylko AES-128-CBC)",
            )
            .into(),
        ));
    }
    // The library does not decrypt an ECDSA key in the old PEM format, even with a good passphrase,
    // so the passphrase question would come back over and over. We say right away what to do with
    // such a key.
    if m.ec_pem && m.dek.is_some() {
        return Err(KeyError::Invalid(
            lang::pick(
                "an encrypted ECDSA key in the old PEM format is not supported; save it in the OpenSSH format with ssh-keygen -p -f <file>",
                "zaszyfrowany klucz ECDSA w starym formacie PEM nie jest obsługiwany; zapisz go w formacie OpenSSH poleceniem ssh-keygen -p -f <plik>",
            )
            .into(),
        ));
    }
    // A passphrase given for an unencrypted PKCS#8 would end with a decoding error.
    let pass = if m.pkcs8_plain && !m.pkcs8_encrypted {
        None
    } else {
        passphrase
    };
    // PKCS#8 from LibreSSL (macOS) has explicit curve parameters, which russh does not read.
    let named = if m.pkcs8_plain || m.pkcs8_encrypted {
        crate::explicit_ec::with_named_curve(text, pass)
    } else {
        None
    };
    let (text, pass) = match &named {
        Some(plain) => (plain.as_str(), None),
        None => (text, pass),
    };
    let key =
        russh::keys::decode_secret_key(text, pass).map_err(|e| classify(e, &m, pass.is_some()))?;
    if key.is_encrypted() {
        return Err(KeyError::NeedsPassphrase);
    }
    match key.algorithm() {
        Algorithm::Ed25519
        | Algorithm::Ecdsa { .. }
        | Algorithm::Rsa { .. }
        | Algorithm::MlDsa44Ed25519
        | Algorithm::MlDsa87P384 => {}
        other => {
            return Err(KeyError::Invalid(lang::tr!(
                "unsupported key algorithm {other}",
                "nieobsługiwany algorytm klucza {other}"
            )));
        }
    }
    Ok(SecretKey(Arc::new(key)))
}

/// Public key data of an encrypted key, for which no passphrase is needed. Only the OpenSSH format
/// has them outside the encrypted part; `None` for the others and for a damaged key.
pub fn encrypted_key_info(text: &str) -> Option<KeyInfo> {
    let text = text.trim_start_matches('\u{feff}').trim_start();
    let key = PrivateKey::from_openssh(text).ok()?;
    key.is_encrypted()
        .then(|| KeyInfo::of_public(key.public_key()))
}

/// Import into the hosts file: decodes like `parse_key` and returns the decrypted OpenSSH text (LF)
/// and the public key data.
pub fn import_key(
    text: &str,
    passphrase: Option<&str>,
) -> Result<(Zeroizing<String>, KeyInfo), KeyError> {
    let key = parse_key(text, passphrase)?;
    let openssh = key
        .0
        .to_openssh(LineEnding::LF)
        .map_err(|e| KeyError::Invalid(e.to_string()))?;
    Ok((openssh, key.info()))
}

/// Reads a key file with the `MAX_KEY_TEXT` limit into a `Zeroizing` buffer. A larger file ->
/// `TooLarge`, a read error or content outside UTF-8 -> `Unreadable`.
pub fn read_key_file(path: &std::path::Path) -> Result<Zeroizing<String>, KeyError> {
    let unreadable = |e: std::io::Error| KeyError::Unreadable(e.to_string());
    let not_regular = || {
        KeyError::Unreadable(
            lang::pick("this is not a regular file", "to nie jest zwykły plik").into(),
        )
    };
    // A named pipe would block the open without a time limit, so we check the type before `open`.
    if !std::fs::metadata(path).map_err(unreadable)?.is_file() {
        return Err(not_regular());
    }
    let file = std::fs::File::open(path).map_err(unreadable)?;
    let meta = file.metadata().map_err(unreadable)?;
    if !meta.is_file() {
        return Err(not_regular());
    }
    if meta.len() > MAX_KEY_TEXT as u64 {
        return Err(KeyError::TooLarge);
    }
    // The buffer is allocated for the whole limit right away, so that the growth of the vector does
    // not leave copies that are not zeroed.
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_KEY_TEXT + 64));
    file.take(MAX_KEY_TEXT as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(unreadable)?;
    if buf.len() > MAX_KEY_TEXT {
        return Err(KeyError::TooLarge);
    }
    let text = std::str::from_utf8(&buf).map_err(|_| {
        KeyError::Unreadable(
            lang::pick("the file is not UTF-8 text", "plik nie jest tekstem UTF-8").into(),
        )
    })?;
    Ok(Zeroizing::new(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    const PASS: &str = "key-phrase";

    /// PuTTY file without key material: only the header and the lines on which the tests check our
    /// recognition of the encryption and the error description. We do not keep real private keys in
    /// the repository; the tests generate the other formats on the fly with `ssh-keygen`.
    fn ppk_stub(encryption: &str, tail: &str) -> String {
        format!(
            "PuTTY-User-Key-File-2: ssh-ed25519\nEncryption: {encryption}\nComment: test\n{tail}\n"
        )
    }

    fn keygen() -> Option<PathBuf> {
        std::env::var_os("PATH")?
            .to_string_lossy()
            .split(':')
            .map(|d| Path::new(d).join("ssh-keygen"))
            .find(|p| p.is_file())
    }

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn temp_dir() -> Dir {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("mrm-ssh-keys-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        Dir(p)
    }

    /// Generates a key with `ssh-keygen` with the given arguments; returns (key text, fingerprint).
    fn generate(kg: &Path, dir: &Path, name: &str, args: &[&str]) -> (String, String) {
        let p = dir.join(name);
        let out = Command::new(kg)
            .arg("-q")
            .args(args)
            .arg("-f")
            .arg(&p)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let fp = Command::new(kg)
            .arg("-lf")
            .arg(p.with_extension("pub"))
            .output()
            .unwrap();
        let fp = String::from_utf8(fp.stdout).unwrap();
        let fp = fp.split_whitespace().nth(1).unwrap().to_owned();
        (std::fs::read_to_string(&p).unwrap(), fp)
    }

    /// Keys encrypted with the passphrase `PASS` in three formats: OpenSSH, PKCS#5 PEM, PKCS#8 (one
    /// decryption for a good passphrase, `explicit_ec::with_named_curve`).
    fn encrypted(kg: &Path, dir: &Path) -> Vec<(&'static str, String, String)> {
        [
            ("enc", vec!["-t", "ed25519", "-N", PASS]),
            (
                "rsa_pem_enc",
                vec!["-t", "rsa", "-b", "2048", "-m", "PEM", "-N", PASS],
            ),
            (
                "rsa_p8_enc",
                vec!["-t", "rsa", "-b", "2048", "-m", "PKCS8", "-N", PASS],
            ),
            (
                "ecdsa_p8_enc",
                vec!["-t", "ecdsa", "-b", "256", "-m", "PKCS8", "-N", PASS],
            ),
            (
                "ecdsa521_p8_enc",
                vec!["-t", "ecdsa", "-b", "521", "-m", "PKCS8", "-N", PASS],
            ),
        ]
        .into_iter()
        .map(|(name, args)| {
            let (text, fp) = generate(kg, dir, name, &args);
            (name, text, fp)
        })
        .collect()
    }

    #[test]
    fn encrypted_keys_need_and_check_passphrase() {
        let Some(kg) = keygen() else {
            return eprintln!("skipped: no ssh-keygen");
        };
        let dir = temp_dir();
        for (name, text, fp) in encrypted(&kg, &dir.0) {
            assert_eq!(
                parse_key(&text, None).err(),
                Some(KeyError::NeedsPassphrase),
                "{name}"
            );
            assert_eq!(
                parse_key(&text, Some("")).err(),
                Some(KeyError::NeedsPassphrase),
                "{name}: empty passphrase"
            );
            assert_eq!(
                parse_key(&text, Some("wrong-phrase")).err(),
                Some(KeyError::WrongPassphrase),
                "{name}"
            );
            let key = parse_key(&text, Some(PASS)).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(key.info().fingerprint, fp, "{name}");
        }
    }

    #[test]
    fn plain_formats_parse_and_ignore_passphrase() {
        let Some(kg) = keygen() else {
            return eprintln!("skipped: no ssh-keygen");
        };
        let dir = temp_dir();
        for (name, args, alg) in [
            ("ed", vec!["-t", "ed25519", "-N", ""], "ssh-ed25519"),
            ("rsa", vec!["-t", "rsa", "-b", "2048", "-N", ""], "ssh-rsa"),
            (
                "rsa_pem",
                vec!["-t", "rsa", "-b", "2048", "-m", "PEM", "-N", ""],
                "ssh-rsa",
            ),
            (
                "ecdsa_p8",
                vec!["-t", "ecdsa", "-b", "256", "-m", "PKCS8", "-N", ""],
                "ecdsa-sha2-nistp256",
            ),
            // ssh-keygen with LibreSSL (macOS) writes explicit curve parameters (`explicit_ec`).
            (
                "ecdsa384_p8",
                vec!["-t", "ecdsa", "-b", "384", "-m", "PKCS8", "-N", ""],
                "ecdsa-sha2-nistp384",
            ),
            (
                "ecdsa521_p8",
                vec!["-t", "ecdsa", "-b", "521", "-m", "PKCS8", "-N", ""],
                "ecdsa-sha2-nistp521",
            ),
        ] {
            let (text, fp) = generate(&kg, &dir.0, name, &args);
            for pass in [None, Some("unneeded")] {
                let info = parse_key(&text, pass)
                    .unwrap_or_else(|e| panic!("{name} {pass:?}: {e}"))
                    .info();
                assert_eq!(info.fingerprint, fp, "{name}");
                assert_eq!(info.algorithm, alg, "{name}");
            }
        }
    }

    /// Post-quantum hybrid keys made by the library: the `ssh-keygen` of most systems does not know
    /// them yet (`ssh-mldsa87-p384` came with OpenSSH 10.7).
    #[test]
    fn post_quantum_keys_parse_and_import() {
        use russh::keys::key::safe_rng;
        use ssh_key::private::{MlDsa44Ed25519Keypair, MlDsa87P384Keypair};

        let mut rng = safe_rng();
        for (key, alg) in [
            (
                PrivateKey::from(MlDsa44Ed25519Keypair::random(&mut rng).unwrap()),
                "ssh-mldsa44-ed25519",
            ),
            (
                PrivateKey::from(MlDsa87P384Keypair::random(&mut rng)),
                "ssh-mldsa87-p384",
            ),
        ] {
            let info = KeyInfo::of_public(key.public_key());
            assert_eq!(info.algorithm, alg);
            let plain = key.to_openssh(LineEnding::LF).unwrap();
            assert_eq!(parse_key(&plain, None).unwrap().info(), info, "{alg}");

            let locked = key.encrypt(&mut rng, PASS).unwrap();
            let locked = locked.to_openssh(LineEnding::LF).unwrap();
            assert_eq!(encrypted_key_info(&locked), Some(info.clone()), "{alg}");
            assert_eq!(
                parse_key(&locked, None).err(),
                Some(KeyError::NeedsPassphrase),
                "{alg}"
            );
            assert_eq!(
                parse_key(&locked, Some("wrong-phrase")).err(),
                Some(KeyError::WrongPassphrase),
                "{alg}"
            );
            let (stored, imported) = import_key(&locked, Some(PASS)).unwrap();
            assert_eq!(imported, info, "{alg}");
            assert_eq!(parse_key(&stored, None).unwrap().info(), info, "{alg}");
        }
    }

    #[test]
    fn encrypted_ec_pem_is_reported_as_unsupported() {
        let Some(kg) = keygen() else {
            return eprintln!("skipped: no ssh-keygen");
        };
        let dir = temp_dir();
        let (text, _) = generate(
            &kg,
            &dir.0,
            "ec_pem_enc",
            &["-t", "ecdsa", "-b", "256", "-m", "PEM", "-N", PASS],
        );
        assert!(text.contains("BEGIN EC PRIVATE KEY") && text.contains("DEK-Info:"));
        // Neither a missing passphrase nor a good passphrase ends with a request for the
        // passphrase.
        for pass in [None, Some(PASS), Some("wrong-pass")] {
            let Err(KeyError::Invalid(msg)) = parse_key(&text, pass) else {
                panic!("expected Invalid for {pass:?}");
            };
            assert!(msg.contains("ssh-keygen -p"), "{msg}");
        }
        // The same key without a passphrase still works.
        let (plain, fp) = generate(
            &kg,
            &dir.0,
            "ec_pem",
            &["-t", "ecdsa", "-b", "256", "-m", "PEM", "-N", ""],
        );
        assert_eq!(parse_key(&plain, None).unwrap().info().fingerprint, fp);
    }

    #[test]
    fn leading_bom_and_blank_lines_are_ignored() {
        let Some(kg) = keygen() else {
            return eprintln!("skipped: no ssh-keygen");
        };
        let dir = temp_dir();
        let (text, fp) = generate(&kg, &dir.0, "ed", &["-t", "ed25519", "-N", ""]);
        for prefix in ["\u{feff}", "\n\n  ", "\u{feff}\r\n \r\n"] {
            let info = parse_key(&format!("{prefix}{text}"), None)
                .unwrap_or_else(|e| panic!("{prefix:?}: {e}"))
                .info();
            assert_eq!(info.fingerprint, fp);
        }
    }

    #[test]
    fn import_gives_plain_openssh_with_same_fingerprint() {
        let Some(kg) = keygen() else {
            return eprintln!("skipped: no ssh-keygen");
        };
        let dir = temp_dir();
        for (name, text, fp) in encrypted(&kg, &dir.0) {
            let (openssh, info) = import_key(&text, Some(PASS)).unwrap();
            assert!(
                openssh.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"),
                "{name}"
            );
            assert!(!openssh.contains('\r'));
            assert_eq!(info.fingerprint, fp, "{name}");
            let again = parse_key(&openssh, None).expect("key after import without a passphrase");
            assert_eq!(again.info(), info, "{name}");
        }
    }

    #[test]
    fn ppk_encryption_is_recognised_from_the_header() {
        // An encrypted PuTTY file without a passphrase: the request for the passphrase comes before
        // decoding.
        assert_eq!(
            parse_key(&ppk_stub("aes256-cbc", "Public-Lines: 0"), None).err(),
            Some(KeyError::NeedsPassphrase)
        );
        // A damaged file is not a "wrong passphrase", also when a passphrase was given.
        assert!(matches!(
            parse_key(&ppk_stub("aes256-cbc", "Public-Lines: 0"), Some(PASS)),
            Err(KeyError::Invalid(_))
        ));
        assert!(matches!(
            parse_key(&ppk_stub("none", "Public-Lines: 0"), None),
            Err(KeyError::Invalid(_))
        ));
    }

    #[test]
    fn garbage_and_oversized_are_rejected() {
        assert!(matches!(
            parse_key("this is not a key", None),
            Err(KeyError::Invalid(_))
        ));
        assert!(matches!(
            parse_key(
                "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
                None
            ),
            Err(KeyError::Invalid(_))
        ));
        let big = "A".repeat(MAX_KEY_TEXT + 1);
        assert_eq!(parse_key(&big, None).err(), Some(KeyError::TooLarge));
        assert_eq!(import_key(&big, None).err(), Some(KeyError::TooLarge));
    }

    #[test]
    fn ppk_errors_do_not_quote_file_lines() {
        let broken = ppk_stub("none", "Private-secret-lines-xyz");
        let Err(KeyError::Invalid(msg)) = parse_key(&broken, None) else {
            panic!("expected Invalid");
        };
        assert!(!msg.contains("xyz"), "{msg}");
    }

    #[test]
    fn unsupported_pem_cipher_is_invalid() {
        let text = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\
                    DEK-Info: DES-EDE3-CBC,0011223344556677\n\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        assert!(matches!(
            parse_key(text, Some(PASS)),
            Err(KeyError::Invalid(_))
        ));
    }

    #[test]
    fn read_key_file_limits_size() {
        let dir = temp_dir();
        let p = dir.0.join("big");
        std::fs::write(&p, vec![b'A'; MAX_KEY_TEXT + 1]).unwrap();
        assert_eq!(read_key_file(&p).err(), Some(KeyError::TooLarge));
        let p = dir.0.join("exact");
        std::fs::write(&p, vec![b'A'; MAX_KEY_TEXT]).unwrap();
        assert_eq!(read_key_file(&p).unwrap().len(), MAX_KEY_TEXT);
        let p = dir.0.join("binary");
        std::fs::write(&p, [0xff, 0xfe, 0x00]).unwrap();
        assert!(matches!(read_key_file(&p), Err(KeyError::Unreadable(_))));
        // A directory (like a FIFO pipe) is not a regular file.
        assert!(matches!(
            read_key_file(&dir.0),
            Err(KeyError::Unreadable(_))
        ));
        assert!(matches!(
            read_key_file(&dir.0.join("missing")),
            Err(KeyError::Unreadable(_))
        ));
    }

    #[test]
    fn debug_hides_key_material() {
        let Some(kg) = keygen() else {
            eprintln!("no ssh-keygen, test skipped");
            return;
        };
        let dir = temp_dir();
        let (text, fingerprint) = generate(&kg, &dir.0, "debug", &["-t", "ed25519", "-N", ""]);
        let key = parse_key(&text, None).unwrap();
        let (openssh, _) = import_key(&text, None).unwrap();
        let body: Vec<&str> = openssh
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        assert!(!body.is_empty());
        let auth = crate::Auth::Key {
            key: key.clone(),
            origin: crate::KeyOrigin::File("~/.ssh/id_test".into()),
        };
        for shown in [format!("{key:?}"), format!("{auth:?}")] {
            for line in &body {
                assert!(!shown.contains(line), "{shown}");
            }
        }
        assert_eq!(
            format!("{key:?}"),
            format!("SecretKey(ssh-ed25519 {fingerprint})")
        );
        assert_eq!(
            format!("{auth:?}"),
            "Auth::Key(File(\"~/.ssh/id_test\"), ***)"
        );
    }
}
