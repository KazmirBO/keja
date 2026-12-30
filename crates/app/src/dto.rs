//! Types exchanged with the frontend. Passwords never leave the backend: the view has only
//! `has_password`.

use model::{
    CardRedirect, CliShell, Fields, Folder, Host, Id, LinkProfile, Protocol, Settings, StoredKey,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct FieldsIo {
    /// `None` inherits; 0 stands for a number that is not a port (`lenient_port`).
    #[serde(default, deserialize_with = "lenient_port")]
    pub port: Option<u16>,
    pub username: Option<String>,
    pub domain: Option<String>,
    pub jump_host: Option<Id>,
    pub terminal_scheme: Option<String>,
    pub rdp_multimon: Option<bool>,
    pub rdp_kerberos: Option<bool>,
    pub rdp_kdc: Option<String>,
    pub rdp_profile: Option<LinkProfile>,
    /// Redirection of security keys (WebAuthn) to the RDP session; `None` inherits.
    #[serde(default)]
    pub rdp_webauthn: Option<bool>,
    /// Redirection of smart card readers to the RDP session; `None` inherits.
    #[serde(default)]
    pub rdp_smartcard: Option<CardRedirect>,
    /// Playback of the RDP session sound; `None` inherits (on at the end).
    #[serde(default)]
    pub rdp_audio: Option<bool>,
    /// Clipboard shared with the RDP session; `None` inherits (on at the end).
    #[serde(default)]
    pub rdp_clipboard: Option<bool>,
    /// RDP image scaled to the window; `None` inherits (off at the end).
    #[serde(default)]
    pub rdp_scale: Option<bool>,
    /// Output only.
    #[serde(default)]
    pub has_password: bool,
    /// Input only: non-empty = set a new password.
    #[serde(default)]
    pub password: Option<String>,
    /// Input only: remove the saved password.
    #[serde(default)]
    pub clear_password: bool,
    /// Path to the key file; `None` inherits. Input and output.
    #[serde(default)]
    pub ssh_key_path: Option<String>,
    /// Terminal type reported to the SSH server (TERM); `None` inherits.
    #[serde(default)]
    pub ssh_term: Option<String>,
    /// Legacy SSH algorithms for old servers; `None` inherits.
    #[serde(default)]
    pub ssh_legacy: Option<bool>,
    /// Terminal font size; `None` inherits. u16, so that a bad number gives a readable error.
    #[serde(default, deserialize_with = "lenient_font_size")]
    pub terminal_font_size: Option<u16>,
    /// Command after login; `None` inherits. Input and output.
    #[serde(default)]
    pub ssh_login_command: Option<String>,
    /// Port of the CLI console (SSH) of an RDP host; `None` inherits, 0 as in `port`.
    #[serde(default, deserialize_with = "lenient_port")]
    pub cli_port: Option<u16>,
    /// Shell of the CLI console of an RDP host; `None` inherits.
    #[serde(default)]
    pub cli_shell: Option<CliShell>,
    /// Plain FTP without TLS; `None` inherits (and in the end means FTPS).
    #[serde(default)]
    pub ftp_plain: Option<bool>,
    /// Output only: a key saved in the hosts file at this level.
    #[serde(default)]
    pub has_ssh_key: bool,
    /// Output only.
    #[serde(default)]
    pub ssh_key_algorithm: Option<String>,
    /// Output only.
    #[serde(default)]
    pub ssh_key_fingerprint: Option<String>,
    /// Input only: non-empty = import a new key (text).
    #[serde(default)]
    pub ssh_key: Option<String>,
    /// Input only: passphrase of the imported key (used once, not saved).
    #[serde(default)]
    pub ssh_key_passphrase: Option<String>,
    /// Input only: remove the saved key.
    #[serde(default)]
    pub clear_ssh_key: bool,
}

impl std::fmt::Debug for FieldsIo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mask = |o: &Option<String>| o.as_ref().map(|_| "***");
        f.debug_struct("FieldsIo")
            .field("port", &self.port)
            .field("username", &self.username)
            .field("domain", &self.domain)
            .field("jump_host", &self.jump_host)
            .field("terminal_scheme", &self.terminal_scheme)
            .field("rdp_multimon", &self.rdp_multimon)
            .field("rdp_kerberos", &self.rdp_kerberos)
            .field("rdp_kdc", &self.rdp_kdc)
            .field("rdp_profile", &self.rdp_profile)
            .field("rdp_webauthn", &self.rdp_webauthn)
            .field("rdp_smartcard", &self.rdp_smartcard)
            .field("rdp_audio", &self.rdp_audio)
            .field("rdp_clipboard", &self.rdp_clipboard)
            .field("rdp_scale", &self.rdp_scale)
            .field("has_password", &self.has_password)
            .field("password", &mask(&self.password))
            .field("clear_password", &self.clear_password)
            .field("ssh_key_path", &self.ssh_key_path)
            .field("ssh_term", &self.ssh_term)
            .field("ssh_legacy", &self.ssh_legacy)
            .field("terminal_font_size", &self.terminal_font_size)
            .field("ssh_login_command", &self.ssh_login_command)
            .field("cli_port", &self.cli_port)
            .field("cli_shell", &self.cli_shell)
            .field("ftp_plain", &self.ftp_plain)
            .field("has_ssh_key", &self.has_ssh_key)
            .field("ssh_key_algorithm", &self.ssh_key_algorithm)
            .field("ssh_key_fingerprint", &self.ssh_key_fingerprint)
            .field("ssh_key", &mask(&self.ssh_key))
            .field("ssh_key_passphrase", &mask(&self.ssh_key_passphrase))
            .field("clear_ssh_key", &self.clear_ssh_key)
            .finish()
    }
}

pub(crate) fn term_error() -> &'static str {
    lang::pick(
        "The terminal type can have at most 64 characters: letters, digits and - _ . + (e.g. vt100, aixterm, xterm-256color).",
        "Typ terminala może mieć najwyżej 64 znaki: litery, cyfry oraz - _ . + (np. vt100, aixterm, xterm-256color).",
    )
}
/// Accepts any number from the form (a fraction, a negative number, over 65535): a value that is
/// not an integer in the u16 range is turned into `u16::MAX`, so that `prepare` reports
/// `font_error()` instead of a raw deserialization error that does not name the field.
fn lenient_font_size<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u16>, D::Error> {
    let v: Option<f64> = serde::Deserialize::deserialize(d)?;
    Ok(v.map(|n| {
        if n.fract() == 0.0 && (0.0..=f64::from(u16::MAX)).contains(&n) {
            n as u16
        } else {
            u16::MAX
        }
    }))
}

/// Like `lenient_font_size`: a number that is not a port is turned into 0, which `prepare` reports.
fn lenient_port<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u16>, D::Error> {
    let v: Option<f64> = serde::Deserialize::deserialize(d)?;
    Ok(v.map(|n| {
        if n.fract() == 0.0 && (1.0..=f64::from(u16::MAX)).contains(&n) {
            n as u16
        } else {
            0
        }
    }))
}

pub(crate) fn font_error() -> &'static str {
    lang::pick(
        "The terminal font size must be a number from 9 to 32.",
        "Rozmiar czcionki terminala musi być liczbą od 9 do 32.",
    )
}
pub(crate) fn command_error() -> &'static str {
    lang::pick(
        "The command after login can have at most 1024 characters and cannot contain control characters other than tab.",
        "Polecenie po zalogowaniu może mieć najwyżej 1024 znaki i nie może zawierać znaków sterujących poza tabulatorem.",
    )
}
pub(crate) fn port_error() -> &'static str {
    lang::pick(
        "The port must be a number from 1 to 65535.",
        "Port musi być liczbą od 1 do 65535.",
    )
}
pub(crate) fn cli_port_error() -> &'static str {
    lang::pick(
        "The CLI console port must be a number from 1 to 65535.",
        "Port konsoli CLI musi być liczbą od 1 do 65535.",
    )
}
pub(crate) fn path_error() -> &'static str {
    lang::pick(
        "The key path must be absolute or start with ~/.",
        "Ścieżka klucza musi być bezwzględna albo zaczynać się od ~/.",
    )
}

/// Checks the key path: `~/` or an absolute path, without control characters. The hosts file is
/// often synchronized between Linux and Windows, so both conventions pass on every system
/// (`/home/me/key`, `C:\Users\me\key`, `\\server\share`). Otherwise a host with a path typed on one
/// system could not be saved on the other, even after changing another field. A path that does not
/// exist on a given machine is skipped when connecting.
pub fn valid_key_path(p: &str) -> bool {
    if p.len() > 4096 || p.chars().any(char::is_control) {
        return false;
    }
    let b = p.as_bytes();
    let drive = b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b[2] == b'\\' || b[2] == b'/');
    p.starts_with("~/")
        || p.starts_with("~\\")
        || p.starts_with('/')
        || p.starts_with("\\\\")
        || drive
}

/// A network path or a Windows device path: it starts with two separators (`\\server\share`,
/// `//server/share`, `\\?\UNC\...`, `\\.\...`, also mixed ones), also after `~/` or `~\`: on
/// Windows `PathBuf::join` with such a remainder replaces the whole home directory. On Windows
/// merely checking such a path connects to a foreign server and authenticates with the credentials
/// of the logged-in user (NTLM), so paths from an import file must not have them.
pub fn is_network_path(p: &str) -> bool {
    let p = p
        .strip_prefix("~/")
        .or_else(|| p.strip_prefix("~\\"))
        .unwrap_or(p);
    let mut c = p.chars();
    matches!((c.next(), c.next()), (Some('/' | '\\'), Some('/' | '\\')))
}

/// Text from the form without the spaces around it (often pasted along); nothing left inherits.
fn trimmed(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

impl FieldsIo {
    pub fn view(f: &Fields) -> Self {
        Self {
            port: f.port,
            username: f.username.clone(),
            domain: f.domain.clone(),
            jump_host: f.jump_host,
            terminal_scheme: f.terminal_scheme.clone(),
            rdp_multimon: f.rdp_multimon,
            rdp_kerberos: f.rdp_kerberos,
            rdp_kdc: f.rdp_kdc.clone(),
            rdp_profile: f.rdp_profile,
            rdp_webauthn: f.rdp_webauthn,
            rdp_smartcard: f.rdp_smartcard,
            rdp_audio: f.rdp_audio,
            rdp_clipboard: f.rdp_clipboard,
            rdp_scale: f.rdp_scale,
            has_password: f.password.is_some(),
            password: None,
            clear_password: false,
            ssh_key_path: f.ssh_key_path.clone(),
            ssh_term: f.ssh_term.clone(),
            ssh_legacy: f.ssh_legacy,
            terminal_font_size: f.terminal_font_size.map(u16::from),
            ssh_login_command: f.ssh_login_command.clone(),
            cli_port: f.cli_port,
            cli_shell: f.cli_shell,
            ftp_plain: f.ftp_plain,
            has_ssh_key: f.ssh_key.is_some(),
            ssh_key_algorithm: f.ssh_key.as_ref().map(|k| k.algorithm.clone()),
            ssh_key_fingerprint: f.ssh_key.as_ref().map(|k| k.fingerprint.clone()),
            ssh_key: None,
            ssh_key_passphrase: None,
            clear_ssh_key: false,
        }
    }

    /// Outside the document lock (the key's KDF can be slow): checks the path and imports the key
    /// from the input. Takes the `ssh_key` and `ssh_key_passphrase` fields out of `self` (buffers
    /// in `Zeroizing`).
    pub fn prepare(&mut self) -> Result<Option<StoredKey>, String> {
        let text = self.ssh_key.take().map(Zeroizing::new);
        let pass = self.ssh_key_passphrase.take().map(Zeroizing::new);
        let path = self
            .ssh_key_path
            .take()
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty());
        if let Some(p) = &path
            && !valid_key_path(p)
        {
            return Err(path_error().into());
        }
        self.ssh_key_path = path;
        let term = self
            .ssh_term
            .take()
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty());
        if let Some(t) = &term
            && !ssh::valid_term(t)
        {
            return Err(term_error().into());
        }
        self.ssh_term = term;
        if let Some(n) = self.terminal_font_size
            && !(9..=32).contains(&n)
        {
            return Err(font_error().into());
        }
        if self.port == Some(0) {
            return Err(port_error().into());
        }
        if self.cli_port == Some(0) {
            return Err(cli_port_error().into());
        }
        let cmd = self
            .ssh_login_command
            .take()
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty());
        if let Some(c) = &cmd
            && !ssh::valid_login_command(c)
        {
            return Err(command_error().into());
        }
        self.ssh_login_command = cmd;
        // Removing the saved key wins over pasted text: we do not import it (an import error must
        // not block the removal), and the buffers disappear together with `text` and `pass`.
        if self.clear_ssh_key {
            return Ok(None);
        }
        let Some(text) = text.filter(|t| !t.trim().is_empty()) else {
            return Ok(None);
        };
        let pass = pass
            .as_deref()
            .map(String::as_str)
            .filter(|p| !p.is_empty());
        match ssh::import_key(&text, pass) {
            Ok((openssh, info)) => Ok(Some(StoredKey {
                openssh: openssh.as_str().into(),
                algorithm: info.algorithm,
                fingerprint: info.fingerprint,
            })),
            Err(ssh::KeyError::NeedsPassphrase) => Err(
                lang::pick("KEY_NEEDS_PASSPHRASE:The key is encrypted. Enter the key passphrase to import it.", "KEY_NEEDS_PASSPHRASE:Klucz jest zaszyfrowany. Podaj hasło klucza, aby go zaimportować.")
                    .into(),
            ),
            Err(ssh::KeyError::WrongPassphrase) => {
                Err(lang::pick("KEY_BAD_PASSPHRASE:Wrong key passphrase.", "KEY_BAD_PASSPHRASE:Nieprawidłowe hasło klucza.").into())
            }
            Err(ssh::KeyError::TooLarge) => {
                Err(lang::pick("KEY_INVALID:The key is too large (the limit is 64 KiB).", "KEY_INVALID:Klucz jest za duży (limit 64 KiB).").into())
            }
            Err(ssh::KeyError::Invalid(d) | ssh::KeyError::Unreadable(d)) => {
                Err(lang::tr!("KEY_INVALID:Cannot read the key: {d}", "KEY_INVALID:Nie można odczytać klucza: {d}"))
            }
        }
    }

    /// Applies the input to the existing fields, keeping the password and the key if they were not
    /// changed. `imported` comes from `prepare`.
    pub fn apply(self, existing: &Fields, imported: Option<StoredKey>) -> Fields {
        let ssh_key = if self.clear_ssh_key {
            None
        } else if let Some(k) = imported {
            Some(k)
        } else {
            existing.ssh_key.clone()
        };
        let password = if self.clear_password {
            None
        } else {
            match self.password {
                Some(p) if !p.is_empty() => Some(p.into()),
                _ => existing.password.clone(),
            }
        };
        Fields {
            port: self.port,
            username: trimmed(self.username),
            domain: trimmed(self.domain),
            password,
            ssh_key,
            ssh_key_path: self.ssh_key_path,
            ssh_term: self.ssh_term,
            ssh_legacy: self.ssh_legacy,
            jump_host: self.jump_host,
            terminal_scheme: self.terminal_scheme.filter(|s| !s.is_empty()),
            rdp_multimon: self.rdp_multimon,
            rdp_kerberos: self.rdp_kerberos,
            rdp_kdc: trimmed(self.rdp_kdc),
            rdp_profile: self.rdp_profile,
            rdp_webauthn: self.rdp_webauthn,
            rdp_smartcard: self.rdp_smartcard,
            rdp_audio: self.rdp_audio,
            rdp_clipboard: self.rdp_clipboard,
            rdp_scale: self.rdp_scale,
            terminal_font_size: self.terminal_font_size.and_then(|v| u8::try_from(v).ok()),
            ssh_login_command: self.ssh_login_command.filter(|s| !s.is_empty()),
            cli_port: self.cli_port,
            cli_shell: self.cli_shell,
            ftp_plain: self.ftp_plain,
            unknown: existing.unknown.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct FolderView {
    pub id: Id,
    pub name: String,
    pub parent: Option<Id>,
    pub fields: FieldsIo,
    /// Place in the custom order of the tree (`model::TreeSort::Custom`).
    pub position: Option<u32>,
}

impl From<&Folder> for FolderView {
    fn from(f: &Folder) -> Self {
        Self {
            id: f.id,
            name: f.name.clone(),
            parent: f.parent,
            fields: FieldsIo::view(&f.fields),
            position: f.position,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct HostView {
    pub id: Id,
    pub name: String,
    pub address: String,
    pub protocol: Protocol,
    pub folder: Option<Id>,
    pub favorite: bool,
    pub notes: String,
    pub fields: FieldsIo,
    /// Place in the custom order of the tree (`model::TreeSort::Custom`).
    pub position: Option<u32>,
    pub forwards: Vec<model::forward::Forward>,
}

impl From<&Host> for HostView {
    fn from(h: &Host) -> Self {
        Self {
            id: h.id,
            name: h.name.clone(),
            address: h.address.clone(),
            protocol: h.protocol,
            folder: h.folder,
            favorite: h.favorite,
            notes: h.notes.clone(),
            fields: FieldsIo::view(&h.fields),
            position: h.position,
            forwards: h.forwards.clone(),
        }
    }
}

/// State of one port forward of a running session.
#[derive(Debug, Clone, Serialize)]
pub struct ForwardStatus {
    pub forward: model::forward::Forward,
    /// The port really listened on, when the forward started.
    pub listening: Option<u16>,
    /// Why the forward did not start.
    pub error: Option<String>,
    /// Not started, because the user of this computer has not allowed it yet (`approvals.rs`).
    pub waiting: bool,
}

#[derive(Debug, Serialize)]
pub struct DocView {
    pub folders: Vec<FolderView>,
    pub hosts: Vec<HostView>,
    pub settings: Settings,
    pub trusted_count: usize,
    /// State of the additional factor: without the secret and without the backup codes.
    pub mfa: MfaView,
    /// Command snippets with their text (it is not a secret).
    pub snippets: Vec<model::snippet::Snippet>,
}

#[derive(Debug, Serialize)]
pub struct MfaView {
    /// Whether opening the file requires a TOTP code.
    pub totp: bool,
    /// How many backup codes are left.
    pub recovery_left: usize,
}

impl From<&model::mfa::Mfa> for MfaView {
    fn from(m: &model::mfa::Mfa) -> Self {
        Self {
            totp: m.totp.is_some(),
            recovery_left: m.totp.as_ref().map_or(0, |t| t.recovery.len()),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct SnippetInput {
    pub id: Option<Id>,
    pub name: String,
    pub text: String,
    #[serde(default)]
    pub enter: bool,
}

#[derive(Debug, Deserialize)]
pub struct FolderInput {
    pub id: Option<Id>,
    pub name: String,
    pub parent: Option<Id>,
    pub fields: FieldsIo,
}

#[derive(Debug, Deserialize)]
pub struct HostInput {
    pub id: Option<Id>,
    pub name: String,
    pub address: String,
    pub protocol: Protocol,
    pub folder: Option<Id>,
    pub notes: String,
    pub fields: FieldsIo,
    /// A new host as a copy of an existing one: the saved password and private key of the source go
    /// to the copy, unless the form changes or removes them. The interface does not know their
    /// content, so the backend copies them. When an existing host is edited the field is ignored.
    #[serde(default)]
    pub copy_from: Option<Id>,
    /// Port forwards of an SSH host; `None` keeps the saved ones.
    #[serde(default)]
    pub forwards: Option<Vec<model::forward::Forward>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_is_kept_set_or_cleared() {
        let existing = Fields {
            password: Some("old-pass".into()),
            ..Default::default()
        };
        let keep = FieldsIo::default().apply(&existing, None);
        assert_eq!(keep.password.as_deref(), Some("old-pass"));
        let empty = FieldsIo {
            password: Some(String::new()),
            ..Default::default()
        }
        .apply(&existing, None);
        assert_eq!(empty.password.as_deref(), Some("old-pass"));
        let set = FieldsIo {
            password: Some("new-pass".into()),
            ..Default::default()
        }
        .apply(&existing, None);
        assert_eq!(set.password.as_deref(), Some("new-pass"));
        let clear = FieldsIo {
            clear_password: true,
            password: Some("x".into()),
            ..Default::default()
        }
        .apply(&existing, None);
        assert_eq!(clear.password, None);
    }

    #[test]
    fn login_texts_lose_the_spaces_around_them() {
        let io = FieldsIo {
            username: Some(" root ".into()),
            domain: Some("  ".into()),
            rdp_kdc: Some("kdc.example\t".into()),
            password: Some(" secret ".into()),
            ..Default::default()
        };
        let f = io.apply(&Fields::default(), None);
        assert_eq!(f.username.as_deref(), Some("root"));
        assert_eq!(f.domain, None);
        assert_eq!(f.rdp_kdc.as_deref(), Some("kdc.example"));
        assert_eq!(f.password.as_deref(), Some(" secret "));
    }

    #[test]
    fn a_number_that_is_not_a_port_is_named_in_the_error() {
        let prepare = |json: &str| {
            serde_json::from_str::<FieldsIo>(json)
                .unwrap()
                .prepare()
                .map(|_| ())
        };
        for bad in ["0", "70000", "22.5", "-5"] {
            assert_eq!(
                prepare(&format!(r#"{{"port":{bad}}}"#)),
                Err(port_error().to_owned())
            );
            assert_eq!(
                prepare(&format!(r#"{{"cli_port":{bad}}}"#)),
                Err(cli_port_error().to_owned())
            );
        }
        for good in ["1", "22", "65535", "null"] {
            assert_eq!(
                prepare(&format!(r#"{{"port":{good},"cli_port":{good}}}"#)),
                Ok(())
            );
        }
        let io: FieldsIo = serde_json::from_str(r#"{"port":22}"#).unwrap();
        assert_eq!((io.port, io.cli_port), (Some(22), None));
    }

    #[test]
    fn rdp_smartcard_goes_both_ways() {
        let io: FieldsIo = serde_json::from_str(r#"{"rdp_smartcard":"neutral"}"#).unwrap();
        assert_eq!(io.rdp_smartcard, Some(CardRedirect::Neutral));
        let applied = io.apply(&Fields::default(), None);
        assert_eq!(applied.rdp_smartcard, Some(CardRedirect::Neutral));
        let json = serde_json::to_string(&FieldsIo::view(&applied)).unwrap();
        assert!(json.contains(r#""rdp_smartcard":"neutral""#), "{json}");
        // A frontend from before this feature does not send the field: that is inheritance, which
        // means disabled.
        let none: FieldsIo = serde_json::from_str("{}").unwrap();
        assert_eq!(none.apply(&applied, None).rdp_smartcard, None);
    }

    #[test]
    fn rdp_profile_goes_both_ways() {
        let io: FieldsIo = serde_json::from_str(r#"{"rdp_profile":"slow"}"#).unwrap();
        assert_eq!(io.rdp_profile, Some(LinkProfile::Slow));
        let applied = io.apply(&Fields::default(), None);
        assert_eq!(applied.rdp_profile, Some(LinkProfile::Slow));
        let json = serde_json::to_string(&FieldsIo::view(&applied)).unwrap();
        assert!(json.contains(r#""rdp_profile":"slow""#), "{json}");
        // A field missing from the frontend is inheritance, and `null` in the view.
        let none: FieldsIo = serde_json::from_str(r#"{"rdp_profile":null}"#).unwrap();
        assert_eq!(none.apply(&applied, None).rdp_profile, None);
        let json = serde_json::to_string(&FieldsIo::view(&Fields::default())).unwrap();
        assert!(json.contains(r#""rdp_profile":null"#));
    }

    #[test]
    fn view_never_contains_password() {
        let f = Fields {
            password: Some("hidden".into()),
            ..Default::default()
        };
        let json = serde_json::to_string(&FieldsIo::view(&f)).unwrap();
        assert!(!json.contains("hidden"));
        assert!(json.contains("\"has_password\":true"));
    }

    fn stored() -> StoredKey {
        StoredKey {
            openssh: "-----BEGIN OPENSSH PRIVATE KEY-----\nhidden-text\n".into(),
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:abc".into(),
        }
    }

    #[test]
    fn ssh_key_is_imported_kept_or_cleared() {
        let old = StoredKey {
            fingerprint: "SHA256:old".into(),
            ..stored()
        };
        let existing = Fields {
            ssh_key: Some(old.clone()),
            ..Default::default()
        };
        let keep = FieldsIo::default().apply(&existing, None);
        assert_eq!(keep.ssh_key, Some(old.clone()));
        let new = FieldsIo::default().apply(&existing, Some(stored()));
        assert_eq!(new.ssh_key, Some(stored()));
        let clear = FieldsIo {
            clear_ssh_key: true,
            ..Default::default()
        }
        .apply(&existing, None);
        assert_eq!(clear.ssh_key, None);
        let clear_wins = FieldsIo {
            clear_ssh_key: true,
            ..Default::default()
        }
        .apply(&existing, Some(stored()));
        assert_eq!(clear_wins.ssh_key, None);
    }

    #[test]
    fn view_never_contains_ssh_key() {
        let f = Fields {
            ssh_key: Some(stored()),
            ..Default::default()
        };
        let json = serde_json::to_string(&FieldsIo::view(&f)).unwrap();
        assert!(!json.contains("BEGIN OPENSSH"), "{json}");
        assert!(!json.contains("hidden-text"), "{json}");
        assert!(json.contains("\"has_ssh_key\":true"));
        assert!(json.contains("SHA256:abc"));
        assert!(json.contains("ssh-ed25519"));
    }

    #[test]
    fn key_path_accepts_both_systems_conventions() {
        for ok in [
            "~/.ssh/id_ed25519",
            "~\\.ssh\\id_ed25519",
            "/home/ja/.ssh/id",
            "C:\\Users\\ja\\.ssh\\id",
            "c:/Users/ja/.ssh/id",
            "\\\\server\\share\\id",
        ] {
            assert!(valid_key_path(ok), "{ok}");
        }
        for bad in ["id_ed25519", ".ssh/id", "~id", "C:id", "", "/home/ja/\nid"] {
            assert!(!valid_key_path(bad), "{bad:?}");
        }
    }

    #[test]
    fn network_paths_are_recognised_in_every_spelling() {
        for net in [
            "\\\\server\\share\\id",
            "//server/share/id",
            "\\/server/id",
            "/\\server\\id",
            "\\\\?\\UNC\\server\\id",
            "\\\\.\\pipe\\x",
            "~/\\\\attacker.example\\k\\id",
            "~\\\\\\attacker.example\\k\\id",
            "~/\\\\?\\UNC\\attacker\\k\\id",
            "~///server/id",
        ] {
            assert!(is_network_path(net), "{net}");
        }
        for local in [
            "~/.ssh/id",
            "~\\.ssh\\id",
            "~//.ssh/id",
            "/home/ja/.ssh/id",
            "C:\\Users\\ja\\id",
            "c:/Users/ja/id",
            "/",
            "~/",
            "",
        ] {
            assert!(!is_network_path(local), "{local}");
        }
    }

    #[test]
    fn cli_fields_go_both_ways() {
        let mut io: FieldsIo =
            serde_json::from_str(r#"{"cli_port":2222,"cli_shell":"pwsh"}"#).unwrap();
        assert_eq!(io.prepare().unwrap(), None);
        let applied = io.apply(&Fields::default(), None);
        assert_eq!(applied.cli_port, Some(2222));
        assert_eq!(applied.cli_shell, Some(CliShell::Pwsh));
        let json = serde_json::to_string(&FieldsIo::view(&applied)).unwrap();
        assert!(
            json.contains(r#""cli_port":2222"#) && json.contains(r#""cli_shell":"pwsh""#),
            "{json}"
        );
        let mut zero: FieldsIo = serde_json::from_str(r#"{"cli_port":0}"#).unwrap();
        assert_eq!(zero.prepare().unwrap_err(), cli_port_error());
        assert!(serde_json::from_str::<FieldsIo>(r#"{"cli_shell":"bash -c x"}"#).is_err());
    }

    #[test]
    fn ssh_term_and_legacy_go_both_ways() {
        let mut io: FieldsIo =
            serde_json::from_str(r#"{"ssh_term":"  vt100 ","ssh_legacy":true}"#).unwrap();
        io.prepare().unwrap();
        let applied = io.apply(&Fields::default(), None);
        assert_eq!(applied.ssh_term.as_deref(), Some("vt100"));
        assert_eq!(applied.ssh_legacy, Some(true));
        let json = serde_json::to_string(&FieldsIo::view(&applied)).unwrap();
        assert!(
            json.contains(r#""ssh_term":"vt100""#) && json.contains(r#""ssh_legacy":true"#),
            "{json}"
        );
        // An empty field and a missing field are inheritance.
        let mut none: FieldsIo = serde_json::from_str(r#"{"ssh_term":"  "}"#).unwrap();
        none.prepare().unwrap();
        let cleared = none.apply(&applied, None);
        assert_eq!((cleared.ssh_term, cleared.ssh_legacy), (None, None));
        // A name outside the allowed characters is rejected before it reaches the server.
        for bad in ["vt100; rm -rf /", "x y", "ż", &"a".repeat(65)] {
            let mut io = FieldsIo {
                ssh_term: Some(bad.into()),
                ..Default::default()
            };
            assert_eq!(io.prepare().unwrap_err(), term_error(), "{bad:?}");
        }
    }

    #[test]
    fn font_size_and_login_command_go_both_ways() {
        let mut io: FieldsIo = serde_json::from_str(
            r#"{"terminal_font_size":14,"ssh_login_command":"  tmux new -A -s main "}"#,
        )
        .unwrap();
        io.prepare().unwrap();
        let applied = io.apply(&Fields::default(), None);
        assert_eq!(applied.terminal_font_size, Some(14));
        assert_eq!(
            applied.ssh_login_command.as_deref(),
            Some("tmux new -A -s main")
        );
        let json = serde_json::to_string(&FieldsIo::view(&applied)).unwrap();
        assert!(
            json.contains(r#""terminal_font_size":14"#)
                && json.contains(r#""ssh_login_command":"tmux new -A -s main""#),
            "{json}"
        );
        let mut none: FieldsIo = serde_json::from_str("{}").unwrap();
        none.prepare().unwrap();
        let cleared = none.apply(&applied, None);
        assert_eq!(
            (cleared.terminal_font_size, cleared.ssh_login_command),
            (None, None)
        );
        for ok in [9u16, 32] {
            let mut io = FieldsIo {
                terminal_font_size: Some(ok),
                ..Default::default()
            };
            assert!(io.prepare().is_ok(), "{ok}");
        }
        for raw in ["12.5", "-1", "70000", "1e3"] {
            let mut io: FieldsIo =
                serde_json::from_str(&format!(r#"{{"terminal_font_size":{raw}}}"#)).unwrap();
            assert_eq!(io.prepare().unwrap_err(), font_error(), "{raw}");
        }
        for bad in [8u16, 33, 300] {
            let mut io = FieldsIo {
                terminal_font_size: Some(bad),
                ..Default::default()
            };
            assert_eq!(io.prepare().unwrap_err(), font_error(), "{bad}");
        }
        for bad in ["ls\nrm".to_owned(), "a".repeat(1025)] {
            let mut io = FieldsIo {
                ssh_login_command: Some(bad),
                ..Default::default()
            };
            assert_eq!(io.prepare().unwrap_err(), command_error());
        }
        let mut blank = FieldsIo {
            ssh_login_command: Some("  ".into()),
            ..Default::default()
        };
        blank.prepare().unwrap();
        assert_eq!(blank.ssh_login_command, None);
        let mut tab = FieldsIo {
            ssh_login_command: Some("cd /srv\t&& ls".into()),
            ..Default::default()
        };
        assert!(tab.prepare().is_ok());
        let d = format!("{:?}", FieldsIo::view(&applied));
        assert!(d.contains("terminal_font_size"));
    }

    #[test]
    fn ssh_key_path_goes_both_ways() {
        let mut io: FieldsIo =
            serde_json::from_str(r#"{"ssh_key_path":"  ~/.ssh/id_ed25519 "}"#).unwrap();
        assert_eq!(io.prepare().unwrap(), None);
        let applied = io.apply(&Fields::default(), None);
        assert_eq!(applied.ssh_key_path.as_deref(), Some("~/.ssh/id_ed25519"));
        let json = serde_json::to_string(&FieldsIo::view(&applied)).unwrap();
        assert!(
            json.contains(r#""ssh_key_path":"~/.ssh/id_ed25519""#),
            "{json}"
        );
        let mut none: FieldsIo = serde_json::from_str(r#"{"ssh_key_path":null}"#).unwrap();
        none.prepare().unwrap();
        assert_eq!(none.apply(&applied, None).ssh_key_path, None);
        let mut blank: FieldsIo = serde_json::from_str(r#"{"ssh_key_path":"  "}"#).unwrap();
        blank.prepare().unwrap();
        assert_eq!(blank.ssh_key_path, None);
    }

    #[test]
    fn prepare_skips_import_when_clearing() {
        // Bad text does not block removing the saved key, and the input fields are taken.
        let mut io = FieldsIo {
            ssh_key: Some("this is not a key".into()),
            ssh_key_passphrase: Some("x".into()),
            clear_ssh_key: true,
            ..Default::default()
        };
        assert_eq!(io.prepare(), Ok(None));
        assert!(io.ssh_key.is_none() && io.ssh_key_passphrase.is_none());
    }

    #[test]
    fn prepare_rejects_relative_path() {
        for p in ["key", ".ssh/id", "~x/id", "/a/\u{7}b"] {
            let mut io = FieldsIo {
                ssh_key_path: Some(p.into()),
                ..Default::default()
            };
            let e = io.prepare().unwrap_err();
            assert!(e.starts_with("The key path"), "{p}: {e}");
        }
        let mut long = FieldsIo {
            ssh_key_path: Some(format!("/{}", "a".repeat(4096))),
            ..Default::default()
        };
        assert!(long.prepare().is_err());
    }

    fn keygen(dir: &std::path::Path, name: &str, pass: &str) -> Option<String> {
        let path = dir.join(name);
        let ok = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", pass, "-f"])
            .arg(&path)
            .status()
            .ok()?
            .success();
        ok.then(|| std::fs::read_to_string(path).unwrap())
    }

    #[test]
    fn prepare_reports_key_errors() {
        let dir = std::env::temp_dir().join(format!("mrm-dto-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (Some(plain), Some(enc)) =
            (keygen(&dir, "plain", ""), keygen(&dir, "enc", "key-phrase"))
        else {
            return;
        };
        let run = |text: &str, pass: Option<&str>| {
            FieldsIo {
                ssh_key: Some(text.into()),
                ssh_key_passphrase: pass.map(Into::into),
                ..Default::default()
            }
            .prepare()
        };
        let k = run(&plain, None).unwrap().unwrap();
        assert!(k.openssh.contains("BEGIN OPENSSH PRIVATE KEY"));
        assert!(k.fingerprint.starts_with("SHA256:"));
        assert!(
            run(&enc, None)
                .unwrap_err()
                .starts_with("KEY_NEEDS_PASSPHRASE:")
        );
        assert!(
            run(&enc, Some("wrong-pass"))
                .unwrap_err()
                .starts_with("KEY_BAD_PASSPHRASE:")
        );
        assert!(run(&enc, Some("key-phrase")).unwrap().is_some());
        assert!(run("junk", None).unwrap_err().starts_with("KEY_INVALID:"));
        assert!(run("   ", None).unwrap().is_none());
        // A bad key contributes nothing: `apply` is not called, and the existing key stays.
        let big = "a".repeat(ssh::MAX_KEY_TEXT + 1);
        assert!(run(&big, None).unwrap_err().starts_with("KEY_INVALID:"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn fields_io_debug_hides_secrets() {
        let io = FieldsIo {
            password: Some("hidden-pass".into()),
            ssh_key: Some("hidden-key-text".into()),
            ssh_key_passphrase: Some("hidden-phrase".into()),
            ..Default::default()
        };
        let d = format!("{io:?}");
        assert!(
            !d.contains("hidden-pass")
                && !d.contains("hidden-key-text")
                && !d.contains("hidden-phrase")
        );
        assert!(d.contains("***"));
    }

    /// The interface knows the beginnings of these messages (`errorTab` in `hostTabs.ts`), in both
    /// languages.
    #[test]
    fn field_errors_follow_the_language() {
        assert!(path_error().starts_with("The key path"));
        assert!(term_error().starts_with("The terminal type"));
        assert!(font_error().starts_with("The terminal font size"));
        assert!(command_error().starts_with("The command after login"));
        lang::with(lang::Lang::Pl, || {
            assert!(path_error().starts_with("Ścieżka klucza"));
            assert!(term_error().starts_with("Typ terminala"));
            assert!(font_error().starts_with("Rozmiar czcionki terminala"));
            assert!(command_error().starts_with("Polecenie po zalogowaniu"));
        });
    }
}
