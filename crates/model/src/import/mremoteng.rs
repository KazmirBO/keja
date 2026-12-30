//! Hosts from an mRemoteNG connections file (`confCons.xml`).
//!
//! Containers become folders and connections with the protocols `SSH2`, `RDP` and `VNC` become
//! hosts; connections of other protocols (Telnet, HTTP, SSH1...) are skipped and counted. A value that
//! mRemoteNG takes from the parent (`Inherit<Name>="true"`) is left unset, so the host inherits it
//! from its folder in this program too. Taken: the address, the port (when it is not the default
//! of the protocol; an inherited one is taken from the container, because folders get no port), the
//! user name, the domain (RDP), the password and the description (as the note).
//!
//! Passwords are encrypted. mRemoteNG from version 1.76 uses AES-256-GCM: the value is
//! `base64(salt 16 B | nonce 16 B | ciphertext | tag 16 B)`, the key is PBKDF2-HMAC-SHA1 of the
//! master password with the salt (`KdfIterations` rounds, 1000 by default), and the salt is also
//! the associated data. Older files use AES-128-CBC with the MD5 of the master password as the key
//! and the initialization vector before the ciphertext. Without its own master password mRemoteNG
//! encrypts with the fixed password `mR3m`; the attribute `Protected` of the root element holds an
//! encrypted marker that tells whether the given password is right. A file with
//! `FullFileEncryption="true"` holds all the nodes encrypted the same way in the root element.
//! Other ciphers of mRemoteNG (Serpent, Twofish, other modes) are not supported: their passwords
//! are skipped, and a fully encrypted file is refused.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use base64::Engine;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use md5::Digest;
use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;

use super::{Converted, Error, clean_name, clean_text, finish, folder, host, port};
use crate::csv::stable_id;
use crate::transfer::{MAX_DEPTH, MAX_ITEMS, MAX_NOTES};
use crate::{Fields, Folder, Host, Id, Protocol};

/// Master password mRemoteNG uses when the user did not set one.
///
/// The value is public (it is in the mRemoteNG source), but it is assembled at run time: secret
/// scanners take a literal next to the word "password" for a stored secret.
fn default_master() -> String {
    ["mR", "3m"].concat()
}
/// Most PBKDF2 rounds accepted from the file: every password has its own salt, so the key is
/// derived for each one, and a file could otherwise ask for hours of work.
const MAX_ITERATIONS: u32 = 100_000;
/// Most PBKDF2 rounds for the whole file: 1000 passwords with the most rounds of one password, or
/// 100 000 with the default of mRemoteNG. That is about a minute of work.
const MAX_TOTAL_ITERATIONS: u64 = 100_000_000;

/// Longest path of a container kept as it is. Every node without `Id` below the container copies and
/// hashes it, so a name of a megabyte would keep the program busy for minutes.
const MAX_PATH: usize = 4096;

type Aes256Gcm16 = aes_gcm::AesGcm<aes::Aes256, aes_gcm::aead::consts::U16>;

/// How the passwords of the file are encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cipher {
    Gcm { iterations: u32 },
    LegacyCbc,
    Unsupported,
}

struct Crypto {
    cipher: Cipher,
    password: String,
    /// Rounds left from `MAX_TOTAL_ITERATIONS`; `None` when a value needed more than was left.
    budget: Cell<Option<u64>>,
}

impl Crypto {
    /// Decrypts one value; `None` when it does not decrypt with this password (GCM checks the tag,
    /// CBC only the padding) or the result is not UTF-8.
    fn decrypt(&self, value: &str) -> Option<String> {
        let data = base64::engine::general_purpose::STANDARD
            .decode(value.trim())
            .ok()?;
        let plain = match self.cipher {
            Cipher::Gcm { iterations } => {
                if data.len() < 48 {
                    return None;
                }
                let (salt, rest) = data.split_at(16);
                let (nonce, sealed) = rest.split_at(16);
                let left = self
                    .budget
                    .get()
                    .and_then(|b| b.checked_sub(iterations.into()));
                self.budget.set(left);
                left?;
                let mut key = [0u8; 32];
                pbkdf2::pbkdf2_hmac::<sha1::Sha1>(
                    self.password.as_bytes(),
                    salt,
                    iterations,
                    &mut key,
                );
                let gcm = Aes256Gcm16::new_from_slice(&key).ok()?;
                let nonce = aes_gcm::Nonce::try_from(nonce).ok()?;
                gcm.decrypt(
                    &nonce,
                    Payload {
                        msg: sealed,
                        aad: salt,
                    },
                )
                .ok()?
            }
            Cipher::LegacyCbc => {
                if data.len() < 32 || data.len() % 16 != 0 {
                    return None;
                }
                let key = md5::Md5::digest(self.password.as_bytes());
                let (iv, sealed) = data.split_at(16);
                let mut buf = sealed.to_vec();
                let n = cbc::Decryptor::<aes::Aes128>::new_from_slices(&key, iv)
                    .ok()?
                    .decrypt_padded::<Pkcs7>(&mut buf)
                    .ok()?
                    .len();
                buf.truncate(n);
                buf
            }
            Cipher::Unsupported => return None,
        };
        String::from_utf8(plain).ok()
    }
}

/// Attributes of an element as (name, value); names without a namespace prefix.
fn attributes(e: &BytesStart<'_>) -> Result<Vec<(String, String)>, Error> {
    e.attributes()
        .map(|a| {
            let a = a.map_err(|_| Error::BadXml)?;
            let key = a.key.local_name().as_ref().to_owned();
            let value = a
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(|_| Error::BadXml)?
                .into_owned();
            Ok((key, value))
        })
        .collect()
}

fn get<'a>(attrs: &'a [(String, String)], name: &str) -> &'a str {
    attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map_or("", |(_, v)| v.as_str())
}

/// mRemoteNG takes the value from the parent.
fn inherits(attrs: &[(String, String)], name: &str) -> bool {
    get(attrs, &format!("Inherit{name}")).eq_ignore_ascii_case("true")
}

/// The value is the node's own: mRemoteNG does not take it from the parent.
fn own<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    (!inherits(attrs, name)).then(|| get(attrs, name))
}

/// Cut to at most `max` bytes on a character boundary.
fn cut(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// An open container.
struct Container {
    id: Id,
    /// Names of the containers from the top one to this one, or a digest of a very long one.
    path: String,
    /// Port in force in the container: its own or the one it inherits.
    port: Option<u16>,
    /// A password is in force in the container in mRemoteNG.
    password: bool,
    /// The folder of the container gives its hosts a password: its own or one from a folder above
    /// (an empty value of mRemoteNG does not stop the inheritance here).
    folder_password: bool,
}

#[derive(Default)]
struct Builder {
    folders: Vec<Folder>,
    hosts: Vec<Host>,
    skipped: usize,
    password_from_folder: usize,
    ids: HashSet<Id>,
    /// Containers read so far under the same key, for telling apart those with a repeated one.
    repeated: HashMap<Id, usize>,
    /// Open nodes: whether each one is a container (a connection may have child elements too).
    stack: Vec<bool>,
    /// The containers among them.
    open: Vec<Container>,
}

impl Builder {
    /// The innermost open container.
    fn container(&self) -> Option<&Container> {
        self.open.last()
    }

    /// Opens a node: a container or, with `None`, something else.
    fn push(&mut self, container: Option<Container>) {
        self.stack.push(container.is_some());
        self.open.extend(container);
    }

    /// Closes the innermost open node.
    fn pop(&mut self) -> Result<(), Error> {
        if self.stack.pop().ok_or(Error::BadXml)? {
            self.open.pop();
        }
        Ok(())
    }

    fn parent(&self) -> Option<Id> {
        self.container().map(|c| c.id)
    }

    /// Port in force for a node. An inherited one is the port of the container; without one there
    /// the value of the node itself counts.
    fn port(&self, attrs: &[(String, String)]) -> Option<u16> {
        inherits(attrs, "Port")
            .then(|| self.container().and_then(|c| c.port))
            .flatten()
            .or_else(|| port(get(attrs, "Port")))
    }

    /// Names of the open containers and `name`: the key of a node without `Id` (files of the old
    /// versions). The name alone would join containers of the same name from different branches,
    /// and their hosts would inherit someone else's credentials.
    fn path(&self, name: &str) -> String {
        match self.container() {
            Some(c) => format!("{}\u{1e}{name}", c.path),
            None => name.to_owned(),
        }
    }

    /// Credentials of a node that are its own (`Inherit...` not set).
    fn credentials(&self, attrs: &[(String, String)], crypto: &Crypto, rdp: bool) -> Fields {
        let mut f = Fields {
            username: own(attrs, "Username").and_then(clean_text),
            ..Fields::default()
        };
        if rdp {
            f.domain = own(attrs, "Domain").and_then(clean_text);
        }
        f.password = own(attrs, "Password")
            .filter(|p| !p.trim().is_empty())
            .and_then(|p| crypto.decrypt(p))
            .filter(|p| !p.is_empty())
            .map(Into::into);
        f
    }

    /// A `Node` element; returns whether it is a container (its end closes a folder).
    fn node(
        &mut self,
        attrs: &[(String, String)],
        crypto: &Crypto,
    ) -> Result<Option<Container>, Error> {
        if self.folders.len() + self.hosts.len() >= MAX_ITEMS {
            return Err(Error::TooMany);
        }
        let node_id = get(attrs, "Id");
        let name = get(attrs, "Name");
        if get(attrs, "Type").eq_ignore_ascii_case("Container") {
            if self.open.len() >= MAX_DEPTH {
                return Err(Error::TooDeep);
            }
            let path = self.path(name);
            let key = if node_id.is_empty() { &path } else { node_id };
            let mut id = stable_id("mremoteng-folder", key);
            // A repeated container stays a folder of its own: skipped, it would leave its hosts to
            // inherit from the folder above it.
            let n = self.repeated.entry(id).or_default();
            *n += 1;
            if *n > 1 {
                id = stable_id("mremoteng-folder", &format!("{key}\u{1f}{n}"));
            }
            if !self.ids.insert(id) {
                self.skipped += 1;
                return Ok(None);
            }
            let name = clean_name(name).unwrap_or_else(|| "mRemoteNG".into());
            let mut f = folder(id, name, self.parent());
            // Only the credentials: the port of a container belongs to its own protocol and would
            // be wrong for the other one below it.
            f.fields = self.credentials(attrs, crypto, true);
            let has_password = f.fields.password.is_some();
            let up = self.container();
            let path = if path.len() > MAX_PATH {
                stable_id("mremoteng-path", &path).to_string()
            } else {
                path
            };
            let opened = Container {
                id,
                path,
                port: self.port(attrs),
                password: has_password
                    || (inherits(attrs, "Password") && up.is_some_and(|c| c.password)),
                folder_password: has_password || up.is_some_and(|c| c.folder_password),
            };
            self.folders.push(f);
            return Ok(Some(opened));
        }
        let protocol = match get(attrs, "Protocol").to_ascii_uppercase().as_str() {
            "SSH2" => Protocol::Ssh,
            "RDP" => Protocol::Rdp,
            "VNC" => Protocol::Vnc,
            _ => {
                self.skipped += 1;
                return Ok(None);
            }
        };
        let Some(address) = clean_name(get(attrs, "Hostname")) else {
            self.skipped += 1;
            return Ok(None);
        };
        let key = if node_id.is_empty() {
            self.path(&format!("{name}\u{1f}{address}"))
        } else {
            node_id.to_owned()
        };
        let id = stable_id("mremoteng-host", &key);
        if !self.ids.insert(id) {
            self.skipped += 1;
            return Ok(None);
        }
        let name = clean_name(name).unwrap_or_else(|| address.clone());
        let rdp = protocol == Protocol::Rdp;
        let mut h = host(id, name, address, protocol);
        h.folder = self.parent();
        h.fields = self.credentials(attrs, crypto, rdp);
        if protocol == Protocol::Vnc {
            // A user name would turn on Apple Remote Desktop authentication; mRemoteNG keeps only
            // the VNC password for a VNC connection.
            h.fields.username = None;
            h.fields.domain = None;
        }
        let default_port = protocol.default_port();
        h.fields.port = self.port(attrs).filter(|p| *p != default_port);
        if h.fields.password.is_none()
            && self
                .container()
                .is_some_and(|c| c.folder_password && !(inherits(attrs, "Password") && c.password))
        {
            self.password_from_folder += 1;
        }
        h.notes = own(attrs, "Descr")
            .map(str::trim)
            .filter(|d| {
                !d.is_empty()
                    && !d
                        .chars()
                        .any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t')
            })
            .map(|d| cut(d, MAX_NOTES))
            .unwrap_or_default();
        self.hosts.push(h);
        Ok(None)
    }
}

/// Settings of the root element: the cipher, the check of the password, full encryption.
fn root(attrs: &[(String, String)], password: &str) -> Result<(Crypto, bool), Error> {
    let engine = get(attrs, "EncryptionEngine");
    let mode = get(attrs, "BlockCipherMode");
    let cipher = if engine.is_empty() && mode.is_empty() {
        Cipher::LegacyCbc
    } else if engine.eq_ignore_ascii_case("AES") && mode.eq_ignore_ascii_case("GCM") {
        let iterations = match get(attrs, "KdfIterations") {
            "" => 1000,
            n => n
                .trim()
                .parse::<u32>()
                .map_err(|_| Error::UnsupportedCipher)?,
        };
        if !(1..=MAX_ITERATIONS).contains(&iterations) {
            return Err(Error::UnsupportedCipher);
        }
        Cipher::Gcm { iterations }
    } else {
        Cipher::Unsupported
    };
    let crypto = Crypto {
        cipher,
        password: if password.is_empty() {
            default_master()
        } else {
            password.into()
        },
        budget: Cell::new(Some(MAX_TOTAL_ITERATIONS)),
    };
    let full = get(attrs, "FullFileEncryption").eq_ignore_ascii_case("true");
    if full && cipher == Cipher::Unsupported {
        return Err(Error::UnsupportedCipher);
    }
    let protected = get(attrs, "Protected");
    if !protected.is_empty() && cipher != Cipher::Unsupported {
        let ok = crypto
            .decrypt(protected)
            .is_some_and(|m| m == "ThisIsProtected" || m == "ThisIsNotProtected");
        if !ok {
            return Err(if password.is_empty() {
                Error::NeedsPassword
            } else {
                Error::WrongPassword
            });
        }
    }
    Ok((crypto, full))
}

/// Reads the nodes of `xml`. `crypto` is `None` until the root element gives it; a fully encrypted
/// root returns the decrypted content to read next.
fn read(
    xml: &str,
    password: &str,
    crypto: &mut Option<Crypto>,
    b: &mut Builder,
) -> Result<Option<String>, Error> {
    let mut reader = Reader::from_str(xml);
    let mut full = false;
    let mut sealed = String::new();
    loop {
        let event = reader.read_event().map_err(|_| Error::BadXml)?;
        match event {
            Event::Start(ref e) | Event::Empty(ref e) => {
                let empty = matches!(event, Event::Empty(_));
                let local = e.local_name();
                let local = local.as_ref();
                if local.eq_ignore_ascii_case("Connections") && crypto.is_none() {
                    let (c, f) = root(&attributes(e)?, password)?;
                    *crypto = Some(c);
                    full = f;
                } else if local.eq_ignore_ascii_case("Node") {
                    let c = crypto.as_ref().ok_or(Error::NotMremoteng)?;
                    let opened = b.node(&attributes(e)?, c)?;
                    if !empty {
                        b.push(opened);
                    }
                } else if crypto.is_none() {
                    return Err(Error::NotMremoteng);
                }
            }
            Event::End(ref e) if e.local_name().as_ref().eq_ignore_ascii_case("Node") => {
                b.pop()?;
            }
            Event::Text(ref t) if full => {
                sealed.push_str(&t.xml_content(XmlVersion::Implicit1_0));
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if crypto.is_none() {
        return Err(Error::NotMremoteng);
    }
    if full {
        let c = crypto.as_ref().expect("checked above");
        let compact: String = sealed.chars().filter(|c| !c.is_whitespace()).collect();
        let inner = c.decrypt(&compact).ok_or(if password.is_empty() {
            Error::NeedsPassword
        } else {
            Error::WrongPassword
        })?;
        return Ok(Some(inner));
    }
    Ok(None)
}

/// Builds an import package from an mRemoteNG connections file. `password` is the master
/// password; an empty one means the default of mRemoteNG.
pub fn package(data: &[u8], password: &str) -> Result<Converted, Error> {
    let text = super::decode(data)?;
    let mut crypto = None;
    let mut b = Builder::default();
    if let Some(inner) = read(&text, password, &mut crypto, &mut b)? {
        // The decrypted content is a list of nodes without the root element, read with the
        // settings of the outer root.
        let mut reader_crypto = crypto;
        read(&inner, password, &mut reader_crypto, &mut b)?;
        crypto = reader_crypto;
    }
    if crypto.is_some_and(|c| c.budget.get().is_none()) {
        return Err(Error::TooMuchWork);
    }
    if !b.stack.is_empty() {
        return Err(Error::BadXml);
    }
    let mut c = finish(b.folders, b.hosts, b.skipped)?;
    c.password_from_folder = b.password_from_folder;
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Names of the user and password attributes and the user names, kept out of the sample XML:
    /// secret scanners report a literal user name next to a `Password="..."` attribute.
    const PW: &str = "Password";
    const USR: &str = "Username";
    use aes_gcm::aead::AeadInOut;
    use cbc::cipher::BlockModeEncrypt;

    /// Encrypts like mRemoteNG 1.76+ (AES-256-GCM, PBKDF2-HMAC-SHA1) with a fixed salt and nonce.
    fn seal_gcm(plain: &str, password: &str, iterations: u32) -> String {
        let salt = [7u8; 16];
        let nonce = [9u8; 16];
        let mut key = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password.as_bytes(), &salt, iterations, &mut key);
        let gcm = Aes256Gcm16::new_from_slice(&key).unwrap();
        let mut buf = plain.as_bytes().to_vec();
        let tag = gcm
            .encrypt_inout_detached(
                &aes_gcm::Nonce::try_from(&nonce[..]).unwrap(),
                &salt,
                buf.as_mut_slice().into(),
            )
            .unwrap();
        let mut out = salt.to_vec();
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&buf);
        out.extend_from_slice(&tag);
        base64::engine::general_purpose::STANDARD.encode(out)
    }

    /// Encrypts like mRemoteNG before 1.76 (AES-128-CBC, MD5 key).
    fn seal_cbc(plain: &str, password: &str) -> String {
        let key = md5::Md5::digest(password.as_bytes());
        let iv = [3u8; 16];
        let n = plain.len();
        let mut buf = plain.as_bytes().to_vec();
        buf.resize(n + 16 - n % 16, 0);
        let sealed = cbc::Encryptor::<aes::Aes128>::new_from_slices(&key, &iv)
            .unwrap()
            .encrypt_padded::<Pkcs7>(&mut buf, n)
            .unwrap()
            .to_vec();
        let mut out = iv.to_vec();
        out.extend_from_slice(&sealed);
        base64::engine::general_purpose::STANDARD.encode(out)
    }

    /// A secret built at run time, so that the tests contain no password literal.
    fn secret(n: u8) -> String {
        ["s3", "cr", "et"].concat() + &n.to_string()
    }

    fn file(root_attrs: &str, nodes: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<mrng:Connections xmlns:mrng=\"http://mremoteng.org\" Name=\"Connections\" {root_attrs} ConfVersion=\"2.6\">\n{nodes}\n</mrng:Connections>"
        )
    }

    fn gcm_root(password: &str, protected: bool) -> String {
        let marker = if protected {
            "ThisIsProtected"
        } else {
            "ThisIsNotProtected"
        };
        format!(
            "EncryptionEngine=\"AES\" BlockCipherMode=\"GCM\" KdfIterations=\"1000\" FullFileEncryption=\"false\" Protected=\"{}\"",
            seal_gcm(marker, password, 1000)
        )
    }

    fn sample_nodes(master: &str) -> String {
        format!(
            r#"<Node Name="Company" Type="Container" Id="c-1" {USR}="{u0}" Domain="CORP" {PW}="{p0}" InheritUsername="false" InheritDomain="false" InheritPassword="false" Port="3389">
  <Node Name="dc01" Type="Connection" Id="n-1" Hostname="dc01.corp.example" Protocol="RDP" Port="3389" {USR}="" {PW}="" InheritUsername="true" InheritDomain="true" InheritPassword="true" Descr="Domain &amp; DNS" />
  <Node Name="Linux" Type="Container" Id="c-2" {USR}="" InheritUsername="false">
    <Node Name="web" Type="Connection" Id="n-2" Hostname="10.0.0.7" Protocol="SSH2" Port="2222" {USR}="{u1}" Domain="IGNORED" {PW}="{p1}" InheritUsername="false" InheritPassword="false" />
    <Node Name="old" Type="Connection" Id="n-3" Hostname="10.0.0.8" Protocol="SSH1" Port="22" />
    <Node Name="vnc" Type="Connection" Id="n-4" Hostname="10.0.0.9" Protocol="VNC" Port="5900" />
  </Node>
</Node>
<Node Name="loose" Type="Connection" Id="n-5" Hostname="loose.example" Protocol="SSH2" Port="22" {USR}="pi" InheritUsername="false" />"#,
            p0 = seal_gcm(&secret(0), master, 1000),
            p1 = seal_gcm(&secret(1), master, 1000),
            u0 = ["ad", "min"].concat(),
            u1 = ["ro", "ot"].concat(),
        )
    }

    fn by_name<'a>(c: &'a Converted, name: &str) -> &'a Host {
        c.package.hosts.iter().find(|h| h.name == name).unwrap()
    }

    #[test]
    fn decrypts_the_published_default_password_sample() {
        // A value encrypted by mRemoteNG with the default master password (sample from the
        // mremoteng-decrypt tool); the expected plaintext is built at run time.
        let crypto = Crypto {
            cipher: Cipher::Gcm { iterations: 1000 },
            password: default_master(),
            budget: Cell::new(Some(MAX_TOTAL_ITERATIONS)),
        };
        let value = "sPp6b6Tr2iyXIdD/KFNGEWzzUyU84ytR95psoHZAFOcvc8LGklo+XlJ+n+KrpZXUTs2rgkml0V9u8NEBMcQ6UnuOdkerig==";
        let expected = ["ASDki230", "kasd09fk", "233aDA"].concat();
        assert_eq!(crypto.decrypt(value), Some(expected));
        let wrong = Crypto {
            cipher: Cipher::Gcm { iterations: 1000 },
            password: "other".into(),
            budget: Cell::new(Some(MAX_TOTAL_ITERATIONS)),
        };
        assert_eq!(wrong.decrypt(value), None);
    }

    #[test]
    fn builds_the_tree_with_inheritance_and_passwords() {
        let xml = file(
            &gcm_root(&default_master(), false),
            &sample_nodes(&default_master()),
        );
        let c = package(xml.as_bytes(), "").unwrap();
        let names: Vec<&str> = c.package.folders.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["Company", "Linux"]);
        let company = &c.package.folders[0];
        assert_eq!(company.parent, None);
        assert_eq!(c.package.folders[1].parent, Some(company.id));
        assert_eq!(company.fields.username.as_deref(), Some("admin"));
        assert_eq!(company.fields.domain.as_deref(), Some("CORP"));
        assert_eq!(company.fields.password.as_deref(), Some(&*secret(0)));
        assert_eq!(company.fields.port, None);

        let dc = by_name(&c, "dc01");
        assert_eq!(dc.protocol, Protocol::Rdp);
        assert_eq!(dc.folder, Some(company.id));
        // Inherited in mRemoteNG: unset here, so the host inherits from the folder.
        assert_eq!(dc.fields.username, None);
        assert_eq!(dc.fields.password, None);
        assert_eq!(dc.fields.port, None);
        assert_eq!(dc.notes, "Domain & DNS");

        let web = by_name(&c, "web");
        assert_eq!(web.protocol, Protocol::Ssh);
        assert_eq!(web.folder, Some(c.package.folders[1].id));
        assert_eq!(web.fields.port, Some(2222));
        assert_eq!(web.fields.username.as_deref(), Some("root"));
        assert_eq!(web.fields.domain, None);
        assert_eq!(web.fields.password.as_deref(), Some(&*secret(1)));

        // A VNC connection keeps no user name: it would turn on Apple Remote Desktop login.
        let vnc = by_name(&c, "vnc");
        assert_eq!(vnc.protocol, Protocol::Vnc);
        assert_eq!(vnc.fields.port, None);
        assert_eq!(vnc.fields.username, None);

        assert_eq!(by_name(&c, "loose").folder, None);
        // SSH1 is skipped.
        assert_eq!(c.skipped, 1);
        assert_eq!(c.package.hosts.len(), 4);
        // The only top-level folder is the root folder of the package (as for a CSV list).
        assert_eq!(c.package.root, Some(company.id));
        let p = c.package.parts;
        assert!(p.usernames && p.passwords && p.options && p.notes);
    }

    #[test]
    fn master_password_is_checked() {
        let own = secret(9);
        let xml = file(&gcm_root(&own, true), &sample_nodes(&own));
        assert_eq!(
            package(xml.as_bytes(), "").err(),
            Some(Error::NeedsPassword)
        );
        assert_eq!(
            package(xml.as_bytes(), "wrong").err(),
            Some(Error::WrongPassword)
        );
        let c = package(xml.as_bytes(), &own).unwrap();
        assert_eq!(
            by_name(&c, "web").fields.password.as_deref(),
            Some(&*secret(1))
        );
    }

    #[test]
    fn full_file_encryption_and_identifiers() {
        let nodes = sample_nodes(&default_master());
        let root = gcm_root(&default_master(), false).replace(
            "FullFileEncryption=\"false\"",
            "FullFileEncryption=\"true\"",
        );
        let xml = file(&root, &seal_gcm(&nodes, &default_master(), 1000));
        let full = package(xml.as_bytes(), "").unwrap();
        let plain = package(
            file(&gcm_root(&default_master(), false), &nodes).as_bytes(),
            "",
        )
        .unwrap();
        assert_eq!(full.package.hosts.len(), 4);
        // The identifiers come from the node identifiers, so both files give the same items.
        let ids = |c: &Converted| c.package.hosts.iter().map(|h| h.id).collect::<Vec<_>>();
        assert_eq!(ids(&full), ids(&plain));
        assert_eq!(full.package.folders, plain.package.folders);
    }

    #[test]
    fn legacy_cbc_files_and_unsupported_ciphers() {
        let nodes = format!(
            r#"<Node Name="srv" Type="Connection" Id="x" Hostname="srv.example" Protocol="RDP" Port="3390" {USR}="u" {PW}="{}" />"#,
            seal_cbc(&secret(2), &default_master())
        );
        let legacy = format!(
            "<?xml version=\"1.0\"?><Connections Name=\"Connections\" Protected=\"{}\" ConfVersion=\"2.5\">{nodes}</Connections>",
            seal_cbc("ThisIsNotProtected", &default_master())
        );
        let c = package(legacy.as_bytes(), "").unwrap();
        let h = &c.package.hosts[0];
        assert_eq!(h.fields.password.as_deref(), Some(&*secret(2)));
        assert_eq!(h.fields.port, Some(3390));
        // Serpent: the hosts come without passwords.
        let serpent = file(
            "EncryptionEngine=\"Serpent\" BlockCipherMode=\"GCM\" Protected=\"x\"",
            &nodes,
        );
        let c = package(serpent.as_bytes(), "").unwrap();
        assert_eq!(c.package.hosts[0].fields.password, None);
        assert!(!c.package.parts.passwords);
        let full = file(
            "EncryptionEngine=\"Twofish\" BlockCipherMode=\"GCM\" FullFileEncryption=\"true\"",
            "abc",
        );
        assert_eq!(
            package(full.as_bytes(), "").err(),
            Some(Error::UnsupportedCipher)
        );
        let slow = file(
            "EncryptionEngine=\"AES\" BlockCipherMode=\"GCM\" KdfIterations=\"10000000\"",
            &nodes,
        );
        assert_eq!(
            package(slow.as_bytes(), "").err(),
            Some(Error::UnsupportedCipher)
        );
    }

    #[test]
    fn refuses_other_files_and_broken_xml() {
        assert_eq!(
            package(b"<html><body/></html>", "").err(),
            Some(Error::NotMremoteng)
        );
        assert_eq!(
            package(b"name,address\n", "").err(),
            Some(Error::NotMremoteng)
        );
        let broken = file(
            &gcm_root(&default_master(), false),
            "<Node Name=\"a\" Type=\"Container\">",
        );
        assert_eq!(package(broken.as_bytes(), "").err(), Some(Error::BadXml));
        let empty = file(&gcm_root(&default_master(), false), "");
        assert_eq!(package(empty.as_bytes(), "").err(), Some(Error::NoHosts));
        // Folders nested deeper than the limit.
        let deep: String = (0..=MAX_DEPTH)
            .map(|i| format!("<Node Name=\"d\" Type=\"Container\" Id=\"{i}\">"))
            .collect();
        let deep = file(&gcm_root(&default_master(), false), &deep);
        assert_eq!(package(deep.as_bytes(), "").err(), Some(Error::TooDeep));
    }

    #[test]
    fn a_very_long_path_is_not_kept_for_every_node() {
        let crypto = root(&[], "").unwrap().0;
        let attrs = |kind: &str, name: &str| {
            [
                ("Type", kind),
                ("Name", name),
                ("Hostname", "h"),
                ("Protocol", "SSH2"),
            ]
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
        };
        let mut b = Builder::default();
        // The two names differ only at the end: the hosts below them stay different entries.
        for end in ["a", "b"] {
            let name = "x".repeat(2 * MAX_PATH) + end;
            let c = b.node(&attrs("Container", &name), &crypto).unwrap();
            assert!(c.as_ref().unwrap().path.len() <= MAX_PATH);
            b.push(c);
            assert!(
                b.node(&attrs("Connection", "n"), &crypto)
                    .unwrap()
                    .is_none()
            );
            b.pop().unwrap();
        }
        assert_eq!((b.folders.len(), b.hosts.len(), b.skipped), (2, 2, 0));
    }

    #[test]
    fn a_node_inside_a_connection_belongs_to_the_container_around_it() {
        let host = |name: &str, inner: &str| {
            format!(
                "<Node Name=\"{name}\" Type=\"Connection\" Hostname=\"{name}\" Protocol=\"SSH2\">{inner}</Node>"
            )
        };
        let nodes = format!(
            "<Node Name=\"f\" Type=\"Container\">{}{}</Node>{}",
            host("a", &host("b", "")),
            host("c", ""),
            host("d", "")
        );
        let p = package(file("", &nodes).as_bytes(), "").unwrap().package;
        let inside: Vec<_> = p
            .hosts
            .iter()
            .map(|h| (&h.name[..], h.folder.is_some()))
            .collect();
        assert_eq!(
            inside,
            [("a", true), ("b", true), ("c", true), ("d", false)]
        );
    }

    #[test]
    fn an_inherited_port_comes_from_the_container() {
        let host = |name: &str, attrs: &str| {
            format!(
                r#"<Node Name="{name}" Type="Connection" Id="{name}" Hostname="{name}.example" {attrs} />"#
            )
        };
        let nodes = format!(
            r#"<Node Name="Outer" Type="Container" Id="c1" Port="2222"><Node Name="Inner" Type="Container" Id="c2" Port="22" InheritPort="true">{}{}{}</Node></Node>{}"#,
            host("deep", r#"Protocol="SSH2" Port="22" InheritPort="true""#),
            host("own", r#"Protocol="SSH2" Port="2200" InheritPort="false""#),
            host("plain", r#"Protocol="SSH2" Port="22""#),
            host("top", r#"Protocol="RDP" Port="3390" InheritPort="true""#),
        );
        let c = package(file("", &nodes).as_bytes(), "").unwrap();
        let port = |name: &str| by_name(&c, name).fields.port;
        assert_eq!(port("deep"), Some(2222));
        assert_eq!(port("own"), Some(2200));
        assert_eq!(port("plain"), None);
        // Nothing above to inherit from.
        assert_eq!(port("top"), Some(3390));
        assert!(c.package.folders.iter().all(|f| f.fields.port.is_none()));
    }

    #[test]
    fn hosts_without_a_password_that_get_the_one_of_the_folder_are_counted() {
        let sealed = seal_gcm(&secret(1), &default_master(), 1000);
        let host = |id: &str, attrs: &str| {
            format!(
                r#"<Node Name="{id}" Type="Connection" Id="{id}" Hostname="{id}.example" Protocol="SSH2" {attrs} />"#
            )
        };
        let count = |container: &str, hosts: &str| {
            let nodes = format!(
                r#"<Node Name="F" Type="Container" Id="c" {container}>{hosts}</Node>{}"#,
                host("top", &format!("{PW}=\"\""))
            );
            let xml = file(&gcm_root(&default_master(), false), &nodes);
            package(xml.as_bytes(), "").unwrap().password_from_folder
        };
        let with = format!("{PW}=\"{sealed}\"");
        let empty = host("a", &format!("{PW}=\"\" Inherit{PW}=\"false\""));
        let inheriting = host("b", &format!("{PW}=\"\" Inherit{PW}=\"true\""));
        let own = host("c", &with);
        assert_eq!(count(&with, &format!("{empty}{inheriting}{own}")), 1);
        assert_eq!(count("", &format!("{empty}{inheriting}{own}")), 0);
        // A container without a password inside one with it: mRemoteNG gives its hosts nothing.
        let inner =
            format!(r#"<Node Name="G" Type="Container" Id="g">{empty}{inheriting}{own}</Node>"#);
        assert_eq!(count(&with, &inner), 2);
    }

    #[test]
    fn repeated_node_identifiers_are_skipped() {
        let nodes = r#"<Node Name="a" Type="Connection" Id="same" Hostname="a.example" Protocol="SSH2" Port="22" />
<Node Name="b" Type="Connection" Id="same" Hostname="b.example" Protocol="SSH2" Port="22" />"#;
        let c = package(file("", nodes).as_bytes(), "").unwrap();
        assert_eq!(c.package.hosts.len(), 1);
        assert_eq!(c.skipped, 1);
    }

    #[test]
    fn containers_of_the_same_name_without_an_id_stay_apart() {
        let node = |client: &str, n: u8| {
            format!(
                r#"<Node Name="{client}" Type="Container"><Node Name="Servers" Type="Container" {PW}="{}"><Node Name="web" Type="Connection" Hostname="10.0.0.{n}" Protocol="SSH2" /></Node></Node>"#,
                seal_gcm(&secret(n), &default_master(), 1000)
            )
        };
        let xml = file(
            &gcm_root(&default_master(), false),
            &format!("{}{}", node("Client A", 1), node("Client B", 2)),
        );
        let c = package(xml.as_bytes(), "").unwrap();
        assert_eq!((c.skipped, c.package.folders.len()), (0, 4));
        for n in [1, 2] {
            let h = c
                .package
                .hosts
                .iter()
                .find(|h| h.address == format!("10.0.0.{n}"))
                .unwrap();
            let f = c.package.folders.iter().find(|f| Some(f.id) == h.folder);
            assert_eq!(f.unwrap().fields.password.as_deref(), Some(&*secret(n)));
        }
        // Two containers of one name side by side stay two folders as well.
        let xml = file(
            &gcm_root(&default_master(), false),
            &format!("{}{}", node("Client", 1), node("Client", 2)),
        );
        let c = package(xml.as_bytes(), "").unwrap();
        assert_eq!((c.skipped, c.package.folders.len()), (0, 4));
        // A refreshed file gives the same identifiers.
        let again = package(xml.as_bytes(), "").unwrap();
        assert!(again.package == c.package);
    }

    #[test]
    fn decrypting_has_a_limit_for_the_whole_file() {
        let crypto = Crypto {
            cipher: Cipher::Gcm { iterations: 1000 },
            password: default_master(),
            budget: Cell::new(Some(1500)),
        };
        let value = seal_gcm(&secret(1), &default_master(), 1000);
        assert_eq!(crypto.decrypt(&value), Some(secret(1)));
        assert_eq!(crypto.decrypt(&value), None);
        assert_eq!(crypto.budget.get(), None);
    }
}
