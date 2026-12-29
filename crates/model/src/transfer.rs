//! Export and import of hosts: a package with the chosen categories of data and merging it into the
//! document by identifiers.
//!
//! A package holds folders and hosts (with identifiers) and, optionally, trusted host keys. It does
//! not hold the program settings or the default settings of the tree. The same categories are
//! chosen at export (what goes into the package) and at import (what is taken from the package); an
//! import never takes a category that the package does not hold.
//!
//! A package comes from outside, so `import` assumes nothing about it: it checks the limits,
//! repeated identifiers, empty names and folder cycles, and removes references to folders and
//! bastions that do not exist. Field values that depend on other modules (terminal type, SSH key)
//! are checked by the application layer before `import` is called.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::{Document, Fields, Folder, Host, Id, Protocol, Source, Tree, TrustedKey, Unknown};

/// Version of the package format.
pub const FORMAT: u32 = 1;
/// Maximum number of folders and hosts together in one package.
pub const MAX_ITEMS: usize = 20_000;
/// Maximum number of trusted keys in one package.
pub const MAX_TRUSTED: usize = 50_000;
/// Longest name or address (in characters).
pub const MAX_NAME: usize = 1024;
/// Longest host note (in bytes).
pub const MAX_NOTES: usize = 64 * 1024;
/// Maximum number of folder levels above an imported folder (it counts itself). Deep chains from a
/// file would lengthen every expansion of the inheritance (`resolve` walks the parents), including
/// the check of bastions after an import under the document lock.
pub const MAX_DEPTH: usize = 32;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("{}", lang::tr!("there is no such folder", "nie ma takiego katalogu"))]
    NoFolder,
    #[error("{}", lang::tr!("the file comes from a newer version of the program (format {0})", "plik pochodzi z nowszej wersji programu (format {0})", .0))]
    UnsupportedFormat(u32),
    #[error("{}", lang::tr!("the file contains too many items", "plik zawiera za dużo elementów"))]
    TooLarge,
    #[error("{}", lang::tr!("the file contains a repeated identifier", "plik zawiera powtórzony identyfikator"))]
    DuplicateId,
    #[error("{}", lang::tr!("the file contains an item without a name or address, or with characters that are not allowed", "plik zawiera element bez nazwy albo adresu, albo z niedozwolonymi znakami"))]
    BadName,
    #[error("{}", lang::tr!("the import would create a folder cycle", "import utworzyłby cykl katalogów"))]
    FolderCycle,
    #[error("{}", lang::tr!("folders would be nested deeper than {MAX_DEPTH} levels", "katalogi byłyby zagnieżdżone głębiej niż {MAX_DEPTH} poziomy"))]
    TooDeep,
}

/// Categories of data chosen at export and import. Names, addresses, the protocol and the folder
/// structure are always carried over.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "PartsIo")]
pub struct Parts {
    /// User names and domains.
    pub usernames: bool,
    /// Passwords.
    pub passwords: bool,
    /// SSH private keys stored in the hosts file.
    pub ssh_keys: bool,
    /// Paths of SSH key files (machine dependent).
    pub key_paths: bool,
    /// Connection options: port, terminal type, RDP options, terminal scheme and font size. Without
    /// the settings that weaken a connection or send it another way (`route`) and without the RDP
    /// sign-in settings (`rdp_auth`).
    pub options: bool,
    /// The way to the server and its protection: bastion, plain FTP and legacy SSH algorithms. A
    /// separate category, because a file that updates a host keeps its address and its saved
    /// password, and these settings alone would lead that password through a server of the file's
    /// author or in clear text; the interface leaves it unchecked by default for an update.
    pub route: bool,
    /// RDP sign-in settings: Kerberos with the KDC address and the redirection of card readers and
    /// security keys. A separate category, because a file could point Kerberos at a KDC of its
    /// author or give a server the user's card or security key; the interface leaves it unchecked
    /// by default on import.
    pub rdp_auth: bool,
    /// Command after login.
    pub login_command: bool,
    /// Host notes.
    pub notes: bool,
    /// Trusted SSH host keys and RDP certificates.
    pub trusted_keys: bool,
}

impl Parts {
    pub const ALL: Self = Self {
        usernames: true,
        passwords: true,
        ssh_keys: true,
        key_paths: true,
        options: true,
        route: true,
        rdp_auth: true,
        login_command: true,
        notes: true,
        trusted_keys: true,
    };

    /// Intersection: a category that is chosen and present in the package.
    pub fn and(self, other: Self) -> Self {
        Self {
            usernames: self.usernames && other.usernames,
            passwords: self.passwords && other.passwords,
            ssh_keys: self.ssh_keys && other.ssh_keys,
            key_paths: self.key_paths && other.key_paths,
            options: self.options && other.options,
            route: self.route && other.route,
            rdp_auth: self.rdp_auth && other.rdp_auth,
            login_command: self.login_command && other.login_command,
            notes: self.notes && other.notes,
            trusted_keys: self.trusted_keys && other.trusted_keys,
        }
    }
}

/// `Parts` as written in a file or sent by the interface. Files from before the `rdp_auth` and
/// `route` categories held these settings under `options`, so a missing one means the same as
/// `options`: such a file still offers these settings, and the import takes them only when the
/// user chooses the category.
#[derive(Default, Deserialize)]
#[serde(default)]
struct PartsIo {
    usernames: bool,
    passwords: bool,
    ssh_keys: bool,
    key_paths: bool,
    options: bool,
    route: Option<bool>,
    rdp_auth: Option<bool>,
    login_command: bool,
    notes: bool,
    trusted_keys: bool,
}

impl From<PartsIo> for Parts {
    fn from(p: PartsIo) -> Self {
        Self {
            usernames: p.usernames,
            passwords: p.passwords,
            ssh_keys: p.ssh_keys,
            key_paths: p.key_paths,
            options: p.options,
            route: p.route.unwrap_or(p.options),
            rdp_auth: p.rdp_auth.unwrap_or(p.options),
            login_command: p.login_command,
            notes: p.notes,
            trusted_keys: p.trusted_keys,
        }
    }
}

/// Chooses one field in `mix`.
#[derive(Clone, Copy)]
struct Pick {
    keep_missing: bool,
}

impl Pick {
    fn take<T: Clone>(self, from_file: bool, local: &Option<T>, file: &Option<T>) -> Option<T> {
        match file {
            _ if !from_file => local.clone(),
            None if self.keep_missing => local.clone(),
            _ => file.clone(),
        }
    }
}

/// Assembles the fields from two sources: the categories chosen in `parts` come from `file`, the
/// others from `local`. A category is replaced as a whole, with empty values too, unless `overlay`
/// (`Package::overlay`): then a value the file does not have leaves the local one. The
/// destructuring of `Fields` is exhaustive, so a new inherited field will not compile without being
/// assigned to a category.
fn mix(local: &Fields, file: &Fields, parts: Parts, overlay: bool) -> Fields {
    let p = Pick {
        keep_missing: overlay,
    };
    let Fields {
        port,
        username,
        domain,
        password,
        ssh_key,
        ssh_key_path,
        ssh_term,
        ssh_legacy,
        jump_host,
        terminal_scheme,
        rdp_multimon,
        rdp_kerberos,
        rdp_kdc,
        rdp_profile,
        rdp_webauthn,
        rdp_smartcard,
        rdp_audio,
        rdp_clipboard,
        rdp_scale,
        terminal_font_size,
        ssh_login_command,
        cli_port,
        cli_shell,
        ftp_plain,
        // Nobody here knows what they mean, so a file neither brings nor changes them.
        unknown: _,
    } = file;
    Fields {
        port: p.take(parts.options, &local.port, port),
        username: p.take(parts.usernames, &local.username, username),
        domain: p.take(parts.usernames, &local.domain, domain),
        password: p.take(parts.passwords, &local.password, password),
        ssh_key: p.take(parts.ssh_keys, &local.ssh_key, ssh_key),
        ssh_key_path: p.take(parts.key_paths, &local.ssh_key_path, ssh_key_path),
        ssh_term: p.take(parts.options, &local.ssh_term, ssh_term),
        ssh_legacy: p.take(parts.route, &local.ssh_legacy, ssh_legacy),
        jump_host: p.take(parts.route, &local.jump_host, jump_host),
        terminal_scheme: p.take(parts.options, &local.terminal_scheme, terminal_scheme),
        rdp_multimon: p.take(parts.options, &local.rdp_multimon, rdp_multimon),
        rdp_kerberos: p.take(parts.rdp_auth, &local.rdp_kerberos, rdp_kerberos),
        rdp_kdc: p.take(parts.rdp_auth, &local.rdp_kdc, rdp_kdc),
        rdp_profile: p.take(parts.options, &local.rdp_profile, rdp_profile),
        rdp_webauthn: p.take(parts.rdp_auth, &local.rdp_webauthn, rdp_webauthn),
        rdp_smartcard: p.take(parts.rdp_auth, &local.rdp_smartcard, rdp_smartcard),
        rdp_audio: p.take(parts.options, &local.rdp_audio, rdp_audio),
        rdp_clipboard: p.take(parts.options, &local.rdp_clipboard, rdp_clipboard),
        rdp_scale: p.take(parts.options, &local.rdp_scale, rdp_scale),
        terminal_font_size: p.take(parts.options, &local.terminal_font_size, terminal_font_size),
        ssh_login_command: p.take(
            parts.login_command,
            &local.ssh_login_command,
            ssh_login_command,
        ),
        cli_port: p.take(parts.options, &local.cli_port, cli_port),
        cli_shell: p.take(parts.options, &local.cli_shell, cli_shell),
        ftp_plain: p.take(parts.route, &local.ftp_plain, ftp_plain),
        unknown: local.unknown.clone(),
    }
}

/// Leaves only the chosen categories in the fields.
fn keep(fields: &Fields, parts: Parts) -> Fields {
    mix(&Fields::default(), fields, parts, false)
}

/// Category of inherited fields (without notes and trusted keys, which are not fields). It is for
/// naming the differences between two versions of a host without revealing the values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldPart {
    Usernames,
    Passwords,
    SshKeys,
    KeyPaths,
    Options,
    Route,
    RdpAuth,
    LoginCommand,
}

impl FieldPart {
    pub const ALL: [Self; 8] = [
        Self::Usernames,
        Self::Passwords,
        Self::SshKeys,
        Self::KeyPaths,
        Self::Options,
        Self::Route,
        Self::RdpAuth,
        Self::LoginCommand,
    ];

    fn parts(self) -> Parts {
        let mut p = Parts::default();
        match self {
            Self::Usernames => p.usernames = true,
            Self::Passwords => p.passwords = true,
            Self::SshKeys => p.ssh_keys = true,
            Self::KeyPaths => p.key_paths = true,
            Self::Options => p.options = true,
            Self::Route => p.route = true,
            Self::RdpAuth => p.rdp_auth = true,
            Self::LoginCommand => p.login_command = true,
        }
        p
    }
}

/// Categories in which two sets of fields differ.
pub fn differing(a: &Fields, b: &Fields) -> Vec<FieldPart> {
    FieldPart::ALL
        .into_iter()
        .filter(|part| {
            keep(a, part.parts()) != keep(b, part.parts())
                || (*part == FieldPart::Options && a.unknown != b.unknown)
        })
        .collect()
}

/// Content of an export file. Deliberately without `Debug`: a package carries passwords, keys and
/// commands, which must not be logged.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Package {
    pub format: u32,
    /// Categories present in the package.
    #[serde(default)]
    pub parts: Parts,
    /// Folder from which a partial export started. At import such a folder, if it already exists,
    /// stays where it is (the package does not have its parent folder).
    #[serde(default)]
    pub root: Option<Id>,
    /// The package comes from a file of another program, which holds only what its format knows, so
    /// on an update a missing value leaves the local one instead of clearing it. Only the readers of
    /// such files set it, never a file. The exception is the port of a host: the readers write the
    /// default port as a missing value, so the port always comes from the file.
    #[serde(skip)]
    pub overlay: bool,
    /// The file says nothing about folders (an `.rdp` file, an `ssh_config`, a CSV list without the
    /// `folder` column), so an update leaves a host where the user put it, and the folder the reader
    /// made up for new hosts is not touched once it exists. Only the readers set it, never a file.
    #[serde(skip)]
    pub no_structure: bool,
    #[serde(default)]
    pub folders: Vec<Folder>,
    #[serde(default)]
    pub hosts: Vec<Host>,
    #[serde(default)]
    pub trusted_keys: Vec<TrustedKey>,
}

/// Builds a package from the whole tree (`root == None`) or from one folder with its content.
pub fn export(doc: &Document, root: Option<Id>, parts: Parts) -> Result<Package, Error> {
    let tree = &doc.tree;
    let inside: Option<HashSet<Id>> = match root {
        None => None,
        Some(r) => {
            tree.folder(r).ok_or(Error::NoFolder)?;
            let mut set = HashSet::from([r]);
            loop {
                let before = set.len();
                for f in &tree.folders {
                    if f.parent.is_some_and(|p| set.contains(&p)) {
                        set.insert(f.id);
                    }
                }
                if set.len() == before {
                    break;
                }
            }
            Some(set)
        }
    };
    let folders: Vec<Folder> = tree
        .folders
        .iter()
        .filter(|f| inside.as_ref().is_none_or(|s| s.contains(&f.id)))
        .map(|f| Folder {
            id: f.id,
            name: f.name.clone(),
            parent: if root == Some(f.id) { None } else { f.parent },
            fields: keep(&f.fields, parts),
            // The root of an exported folder lands among other siblings, so it carries no place.
            position: if root == Some(f.id) { None } else { f.position },
            unknown: Unknown::default(),
        })
        .collect();
    let hosts: Vec<Host> = tree
        .hosts
        .iter()
        .filter(|h| {
            inside
                .as_ref()
                .is_none_or(|s| h.folder.is_some_and(|f| s.contains(&f)))
        })
        .map(|h| Host {
            id: h.id,
            name: h.name.clone(),
            address: h.address.clone(),
            protocol: h.protocol,
            folder: h.folder,
            favorite: h.favorite,
            notes: if parts.notes {
                h.notes.clone()
            } else {
                String::new()
            },
            fields: keep(&h.fields, parts),
            position: h.position,
            // Forwards name ports of one computer, so they stay out of a package.
            forwards: Vec::new(),
            unknown: Unknown::default(),
        })
        .collect();
    let trusted_keys = if parts.trusted_keys {
        doc.trusted_keys
            .iter()
            .filter(|k| {
                // A partial export carries only the keys of the exported hosts.
                inside.is_none()
                    || hosts.iter().any(|h| {
                        // The PowerShell console of an RDP host goes over SSH.
                        let used = h.protocol == k.protocol
                            || (h.protocol == Protocol::Rdp && k.protocol == Protocol::Ssh);
                        used && h.address.eq_ignore_ascii_case(&k.host)
                    })
            })
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    Ok(Package {
        format: FORMAT,
        parts,
        root,
        overlay: false,
        no_structure: false,
        folders,
        hosts,
        trusted_keys,
    })
}

pub(crate) fn good_name(s: &str) -> bool {
    !s.trim().is_empty() && s.chars().count() <= MAX_NAME && !s.chars().any(char::is_control)
}

/// Removes Unicode format characters: from names the ones that change the direction of the text,
/// from addresses all of them. With them a host would read differently in the tree and in the key
/// question than it is. They are removed rather than refused, because a name pasted from another
/// program may hold them by accident.
pub fn strip_marks(pkg: &mut Package) {
    let clean = |s: &mut String, bad: fn(char) -> bool| {
        if s.contains(bad) {
            s.retain(|c| !bad(c));
        }
    };
    for f in &mut pkg.folders {
        clean(&mut f.name, crate::link::is_direction_char);
    }
    for h in &mut pkg.hosts {
        clean(&mut h.name, crate::link::is_direction_char);
        clean(&mut h.address, crate::link::is_format_char);
    }
}

/// Checks a package independently of the document: the format version, the limits, repeated
/// identifiers, names and addresses.
pub fn check(pkg: &Package) -> Result<(), Error> {
    if pkg.format != FORMAT {
        return Err(Error::UnsupportedFormat(pkg.format));
    }
    if pkg.folders.len() + pkg.hosts.len() > MAX_ITEMS || pkg.trusted_keys.len() > MAX_TRUSTED {
        return Err(Error::TooLarge);
    }
    let mut seen = HashSet::new();
    if !pkg.folders.iter().all(|f| seen.insert(f.id)) {
        return Err(Error::DuplicateId);
    }
    let mut seen = HashSet::new();
    if !pkg.hosts.iter().all(|h| seen.insert(h.id)) {
        return Err(Error::DuplicateId);
    }
    if !pkg.folders.iter().all(|f| good_name(&f.name)) {
        return Err(Error::BadName);
    }
    if !pkg
        .hosts
        .iter()
        .all(|h| good_name(&h.name) && good_name(&h.address) && h.notes.len() <= MAX_NOTES)
    {
        return Err(Error::BadName);
    }
    if !pkg.trusted_keys.iter().all(|k| {
        good_name(&k.host)
            && good_name(&k.algorithm)
            && good_name(&k.fingerprint)
            && k.via.as_deref().is_none_or(good_name)
    }) {
        return Err(Error::BadName);
    }
    if too_deep(pkg) {
        return Err(Error::TooDeep);
    }
    Ok(())
}

/// Whether the folders of the package alone are nested deeper than `MAX_DEPTH` (a folder whose
/// parent is outside the package counts as a top one). Every folder is walked once. A cycle is not
/// an error here: the import reports it as `FolderCycle`, together with cycles from the merge. The
/// depth after the merge is checked again by the import.
fn too_deep(pkg: &Package) -> bool {
    enum State {
        Depth(usize),
        Cycle,
    }
    let parent: HashMap<Id, Option<Id>> = pkg.folders.iter().map(|f| (f.id, f.parent)).collect();
    let mut state: HashMap<Id, State> = HashMap::with_capacity(pkg.folders.len());
    for f in &pkg.folders {
        let mut chain = Vec::new();
        let mut on_chain = HashSet::new();
        let mut cur = Some(f.id);
        let base = loop {
            let Some(id) = cur.filter(|id| parent.contains_key(id)) else {
                break Some(0);
            };
            match state.get(&id) {
                Some(State::Depth(d)) => break Some(*d),
                Some(State::Cycle) => break None,
                None => {}
            }
            if !on_chain.insert(id) {
                break None;
            }
            chain.push(id);
            cur = parent[&id];
        };
        for (i, id) in chain.iter().rev().enumerate() {
            let s = match base {
                Some(b) => State::Depth(b + i + 1),
                None => State::Cycle,
            };
            state.insert(*id, s);
        }
        if matches!(state.get(&f.id), Some(State::Depth(d)) if *d > MAX_DEPTH) {
            return true;
        }
    }
    false
}

/// Import preview: what the package holds and how much of it is already in the document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Summary {
    /// Categories present in the package.
    pub parts: Parts,
    pub folders_new: usize,
    pub folders_existing: usize,
    pub hosts_new: usize,
    pub hosts_existing: usize,
    /// Trusted keys that the document does not have yet, for addresses it does not know yet.
    pub trusted_new: usize,
    /// Entries of a file from another program that cannot be imported (`import::Converted`); the
    /// application fills it in, `summarize` gives 0.
    pub skipped: usize,
    /// `import::Converted::jumps_lost`, filled in like `skipped`.
    pub jumps_lost: usize,
    /// `import::Converted::password_from_folder`, filled in like `skipped`.
    pub password_from_folder: usize,
    /// New hosts that will sign in with a password the user saved on a local folder or in the
    /// default settings (at most `MAX_LISTED`).
    pub inherit_password: Vec<Inheriting>,
    /// How many such hosts there are.
    pub inherit_password_total: usize,
}

/// Most hosts listed by name in the preview and in the report.
pub const MAX_LISTED: usize = 50;

/// A new host that uses a saved local password: connecting to it sends that password to an address
/// that came from the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Inheriting {
    pub name: String,
    pub address: String,
}

impl Inheriting {
    fn new(h: &Host) -> Self {
        Self {
            name: h.name.trim().to_owned(),
            address: h.address.trim().to_owned(),
        }
    }
}

/// New hosts of the package that will inherit a local password. The password of the file does not
/// count, because its category is unchecked by default; with it chosen fewer hosts may inherit, and
/// the report after the import gives the exact list.
fn new_inheriting<'a>(doc: &Document, pkg: &'a Package) -> Vec<&'a Host> {
    let local: HashMap<Id, &Folder> = doc.tree.folders.iter().map(|f| (f.id, f)).collect();
    let file: HashMap<Id, &Folder> = pkg.folders.iter().map(|f| (f.id, f)).collect();
    let known: HashSet<Id> = doc.tree.hosts.iter().map(|h| h.id).collect();
    let inherits = |h: &Host| {
        let mut seen = HashSet::new();
        let mut cur = h.folder;
        while let Some(id) = cur.filter(|id| seen.insert(*id)) {
            cur = match (local.get(&id), file.get(&id)) {
                (Some(f), _) if f.fields.password.is_some() => return true,
                (Some(f), _) | (None, Some(f)) => f.parent,
                (None, None) => None,
            };
        }
        doc.tree.defaults.password.is_some()
    };
    pkg.hosts
        .iter()
        .filter(|h| !known.contains(&h.id) && inherits(h))
        .collect()
}

/// What the import will do with the trusted keys of the package.
struct TrustPlan<'a> {
    /// Keys to add, in the order from the package.
    add: Vec<&'a TrustedKey>,
    /// Keys skipped because the document already knows this address under a different key.
    conflicts: usize,
}

/// Splits the trusted keys of the package into known (skipped), new and colliding ones. Only the
/// keys that the document had before the import decide about a collision. For an address (protocol,
/// host, port) that the document already knows, every other key collides, also one of another
/// algorithm: when connecting, the acceptance of a key depends only on the algorithm and the
/// fingerprint (`previous_key`), and a server under a substituted address may offer a different
/// algorithm than the remembered one. So a file cannot add trust for an address that the user
/// already knows; the program will ask about a new key of such a host when connecting. An unknown
/// address gets all the keys from the package, one per algorithm (as in `Document::trust`): the
/// document holds e.g. RSA and Ed25519 of one server, so moving one's own export must move both,
/// and the author of the file decides about all the keys of an address that the user does not know
/// anyway. The way to the server (`TrustedKey::via`) does not make a known address unknown, because
/// an entry without a way counts for all of them; only keys of the package itself may repeat an
/// address with different ways. An index instead of `Document::trusted`, because key by key it would take quadratic
/// time.
fn plan_trusted<'a>(doc: &Document, pkg: &'a Package) -> TrustPlan<'a> {
    type Addr = (Protocol, String, u16);
    let addr = |k: &TrustedKey| -> Addr { (k.protocol, k.host.to_ascii_lowercase(), k.port) };
    let mut known: HashMap<Addr, Vec<(&str, &str)>> = HashMap::new();
    for k in &doc.trusted_keys {
        known
            .entry(addr(k))
            .or_default()
            .push((k.algorithm.as_str(), k.fingerprint.as_str()));
    }
    // Keys from the package for addresses unknown to the document: algorithm -> fingerprint.
    let mut taken: HashMap<(Addr, Option<&str>), HashMap<&str, &str>> = HashMap::new();
    let mut plan = TrustPlan {
        add: Vec::new(),
        conflicts: 0,
    };
    for k in &pkg.trusted_keys {
        let a = addr(k);
        if let Some(have) = known.get(&a) {
            if !have
                .iter()
                .any(|(alg, fp)| *alg == k.algorithm && *fp == k.fingerprint)
            {
                plan.conflicts += 1;
            }
            continue;
        }
        match taken
            .entry((a, k.via.as_deref()))
            .or_default()
            .entry(k.algorithm.as_str())
        {
            Entry::Vacant(e) => {
                e.insert(k.fingerprint.as_str());
                plan.add.push(k);
            }
            // A repeated key is skipped silently; a second fingerprint of the same algorithm is a
            // collision.
            Entry::Occupied(e) => {
                if *e.get() != k.fingerprint {
                    plan.conflicts += 1;
                }
            }
        }
    }
    plan
}

/// Whether the import creates the folders of the package that the document does not have. A folder
/// made up by a reader (`Package::no_structure`) is only for new hosts; without them it would stay
/// empty next to the folder the user moved the hosts to.
fn adds_folders(pkg: &Package, hosts_new: usize) -> bool {
    !pkg.no_structure || hosts_new > 0
}

pub fn summarize(doc: &Document, pkg: &Package) -> Summary {
    let folders_existing = pkg
        .folders
        .iter()
        .filter(|f| doc.tree.folder(f.id).is_some())
        .count();
    let hosts_existing = pkg
        .hosts
        .iter()
        .filter(|h| doc.tree.host(h.id).is_some())
        .count();
    let trusted_new = if pkg.parts.trusted_keys {
        plan_trusted(doc, pkg).add.len()
    } else {
        0
    };
    let inheriting = new_inheriting(doc, pkg);
    let hosts_new = pkg.hosts.len() - hosts_existing;
    Summary {
        parts: pkg.parts,
        folders_new: if adds_folders(pkg, hosts_new) {
            pkg.folders.len() - folders_existing
        } else {
            0
        },
        folders_existing,
        hosts_new,
        hosts_existing,
        trusted_new,
        skipped: 0,
        jumps_lost: 0,
        password_from_folder: 0,
        inherit_password_total: inheriting.len(),
        inherit_password: inheriting
            .into_iter()
            .take(MAX_LISTED)
            .map(Inheriting::new)
            .collect(),
    }
}

/// What to do with a folder or host that is already in the document (the same identifier).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Existing {
    /// Leave unchanged.
    Skip,
    /// Replace the name, address, protocol, position (when the file has one) and the chosen
    /// categories with the data from the package.
    Update,
}

/// Result of an import.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub folders_added: usize,
    pub folders_updated: usize,
    pub hosts_added: usize,
    pub hosts_updated: usize,
    /// Existing items skipped or not changed by the update.
    pub unchanged: usize,
    pub trusted_added: usize,
    /// Trusted keys skipped because the document has a different key for this address.
    pub trusted_conflicts: usize,
    /// References to bastions that are neither in the package nor in the document.
    pub jumps_dropped: usize,
    /// Updated hosts whose address or protocol the file changed and whose local password, SSH key
    /// or key path (not taken from the file) was therefore removed.
    pub secrets_cleared: usize,
    /// Updated hosts whose address or protocol the file wanted to change and which stayed with the
    /// old one, because they inherit a password, SSH key or key path from outside the file (from a
    /// local folder or from the default settings).
    pub addresses_kept: usize,
    /// Updated hosts whose address or protocol the file changed and whose port forwards were
    /// therefore switched off, so that the session does not open them to another server.
    pub forwards_disabled: usize,
    /// Updated hosts whose address the file changed and which other hosts use as their bastion, so
    /// those hosts, with their saved passwords, connect through another server now.
    pub bastions_moved: usize,
    /// Hosts that sign in with a password saved on a local folder or in the default settings, and
    /// did not before: the added ones and the ones the file moved (at most `MAX_LISTED`).
    pub inherit_password: Vec<Inheriting>,
    /// How many such hosts there are.
    pub inherit_password_total: usize,
}

/// Own RDP sign-in settings of an item (category `rdp_auth`).
fn has_rdp_auth(f: &Fields) -> bool {
    f.rdp_kerberos.is_some()
        || f.rdp_kdc.is_some()
        || f.rdp_webauthn.is_some()
        || f.rdp_smartcard.is_some()
}

fn clear_rdp_auth(f: &mut Fields) {
    f.rdp_kerberos = None;
    f.rdp_kdc = None;
    f.rdp_webauthn = None;
    f.rdp_smartcard = None;
}

/// Whether the fields have one kind of a secret.
type Has = fn(&Fields) -> bool;

/// Fields of the folders this import set (new and updated), as they are in the package.
struct FromFile<'a> {
    fields: HashMap<Id, &'a Fields>,
    overlay: bool,
}

const HAS_PASSWORD: Has = |f| f.password.is_some();

/// Where a host in the folder `folder` with its own fields `own` has the value from.
fn source_of(
    has: Has,
    folders: &[Folder],
    defaults: &Fields,
    folder_at: &HashMap<Id, usize>,
    folder: Option<Id>,
    own: &Fields,
) -> Source {
    if has(own) {
        return Source::Host;
    }
    let mut seen = HashSet::new();
    let mut cur = folder;
    // A cycle will reject the whole import further on (`folder_depths`), here it is enough not to
    // loop on it.
    while let Some(f) = cur
        .filter(|id| seen.insert(*id))
        .and_then(|id| folder_at.get(&id))
        .map(|&i| &folders[i])
    {
        if has(&f.fields) {
            return Source::Folder(f.id);
        }
        cur = f.parent;
    }
    if has(defaults) {
        Source::Defaults
    } else {
        Source::Builtin
    }
}

/// Where the password of a host in the tree comes from.
fn password_source(tree: &Tree, folder_at: &HashMap<Id, usize>, h: &Host) -> Source {
    let (own, folder) = (&h.fields, h.folder);
    source_of(
        HAS_PASSWORD,
        &tree.folders,
        &tree.defaults,
        folder_at,
        folder,
        own,
    )
}

/// Whether a host in the folder `folder` with its own fields `own` (already after the import, so
/// only from the file) will use, when connecting, a password, SSH key or key path from outside the
/// file. As in `Tree::resolve` the value comes from the nearest level that has it. From outside the
/// file are the value of a local folder, of a folder from the package for which the import left the
/// local value of this category (it is not in `from_file` or the category is not chosen), and of
/// the default settings of the tree (a package does not have them).
fn inherits_local_secret(
    folders: &[Folder],
    defaults: &Fields,
    folder_at: &HashMap<Id, usize>,
    from_file: &FromFile<'_>,
    folder: Option<Id>,
    own: &Fields,
    secrets: &[(Has, bool)],
) -> bool {
    secrets.iter().any(|&(has, taken)| {
        match source_of(has, folders, defaults, folder_at, folder, own) {
            Source::Host | Source::Builtin => false,
            // An overlay leaves the local value where the file has none.
            Source::Folder(id) => {
                !(taken
                    && from_file
                        .fields
                        .get(&id)
                        .is_some_and(|file| !from_file.overlay || has(file)))
            }
            Source::Defaults => true,
        }
    })
}

/// Depth of every folder (the top level is 1) in linear time: every folder is visited once, and the
/// walk up ends at a folder whose depth is already known. A parent that is not in the document
/// means the top level (as in `Tree::folder`).
fn folder_depths(doc: &Document) -> Result<HashMap<Id, usize>, Error> {
    let parent: HashMap<Id, Option<Id>> =
        doc.tree.folders.iter().map(|f| (f.id, f.parent)).collect();
    let mut depth: HashMap<Id, usize> = HashMap::with_capacity(parent.len());
    for f in &doc.tree.folders {
        let mut path = Vec::new();
        let mut on_path = HashSet::new();
        let mut cur = Some(f.id);
        let mut base = 0;
        while let Some(id) = cur {
            if let Some(&d) = depth.get(&id) {
                base = d;
                break;
            }
            let Some(&up) = parent.get(&id) else {
                break;
            };
            if !on_path.insert(id) {
                return Err(Error::FolderCycle);
            }
            path.push(id);
            cur = up;
        }
        for (i, id) in path.iter().rev().enumerate() {
            depth.insert(*id, base + i + 1);
        }
    }
    Ok(depth)
}

/// Takes one setting of the way to a new host from a level above it: `local` is the value of the
/// folder in the document, `file` the one of the same folder in the package.
fn settle<T: Clone>(
    own: &mut Option<T>,
    open: &mut bool,
    local: &Option<T>,
    file: Option<&Option<T>>,
    usable: impl Fn(&T) -> bool,
) {
    if !*open {
        return;
    }
    if local.as_ref().is_some_and(&usable) {
        *open = false;
    } else if let Some(v) = file.and_then(Option::as_ref).filter(|v| usable(v)) {
        *own = Some(v.clone());
        *open = false;
    }
}

/// Gives a new host the bastion, plain FTP and legacy algorithms the file has on a folder, when that
/// folder did not take them (an existing one the user left as it was). Otherwise the host would
/// connect directly, without a word. A value of the local folder comes first. As in `Tree::resolve`,
/// a bastion does not lead to itself. Called after the check for folder cycles.
fn settle_route(
    folders: &[Folder],
    folder_at: &HashMap<Id, usize>,
    file: &HashMap<Id, &Fields>,
    h: &mut Host,
) {
    let id = h.id;
    let own = &mut h.fields;
    let mut jump = own.jump_host.is_none();
    let mut legacy = own.ssh_legacy.is_none();
    let mut plain = own.ftp_plain.is_none();
    let mut cur = h.folder;
    while let Some(f) = cur.and_then(|id| folder_at.get(&id)).map(|&i| &folders[i]) {
        let (l, p) = (&f.fields, file.get(&f.id));
        let others = |j: &Id| *j != id;
        settle(
            &mut own.jump_host,
            &mut jump,
            &l.jump_host,
            p.map(|p| &p.jump_host),
            others,
        );
        settle(
            &mut own.ssh_legacy,
            &mut legacy,
            &l.ssh_legacy,
            p.map(|p| &p.ssh_legacy),
            |_| true,
        );
        settle(
            &mut own.ftp_plain,
            &mut plain,
            &l.ftp_plain,
            p.map(|p| &p.ftp_plain),
            |_| true,
        );
        if !(jump || legacy || plain) {
            break;
        }
        cur = f.parent;
    }
}

/// Merges a package into the document. New items are added with the identifiers from the package,
/// existing ones (the same identifier) are skipped or updated. It takes only the categories chosen
/// in `parts` and present in the package; on an update the other categories stay local, and so does
/// the favorite mark. On an update `Parts::route` concerns only the existing items: a new host
/// always gets the way to it that the file has. On error the document may be partly changed, so the
/// caller works on a copy (`AppState::mutate`).
pub fn import(
    doc: &mut Document,
    pkg: &Package,
    parts: Parts,
    existing: Existing,
) -> Result<Report, Error> {
    check(pkg)?;
    let parts = parts.and(pkg.parts);
    let parts_new = Parts {
        route: pkg.parts.route && (parts.route || existing == Existing::Update),
        ..parts
    };
    let mut report = Report::default();
    let pkg_folders: HashSet<Id> = pkg.folders.iter().map(|f| f.id).collect();
    let local_folders: HashSet<Id> = doc.tree.folders.iter().map(|f| f.id).collect();
    // A parent folder from outside the package and outside the document means the top level.
    let place =
        |id: Option<Id>| id.filter(|p| pkg_folders.contains(p) || local_folders.contains(p));

    // Position by identifier; a linear search item by item would take quadratic time with a large
    // package.
    let mut folder_at: HashMap<Id, usize> = doc
        .tree
        .folders
        .iter()
        .enumerate()
        .map(|(i, f)| (f.id, i))
        .collect();
    let mut host_at: HashMap<Id, usize> = doc
        .tree
        .hosts
        .iter()
        .enumerate()
        .map(|(i, h)| (h.id, i))
        .collect();

    let secrets: [(Has, bool); 3] = [
        (HAS_PASSWORD, parts.passwords),
        (|f| f.ssh_key.is_some(), parts.ssh_keys),
        (|f| f.ssh_key_path.is_some(), parts.key_paths),
    ];
    let mut from_file = FromFile {
        fields: HashMap::new(),
        overlay: pkg.overlay,
    };
    let known_folders = doc.tree.folders.len();
    let known_hosts = doc.tree.hosts.len();
    // Where the known hosts have their password from, before an update moves them.
    let password_from: Vec<Source> = doc
        .tree
        .hosts
        .iter()
        .map(|h| password_source(&doc.tree, &folder_at, h))
        .collect();
    // Hosts that will be in the document. A bastion of the file that is not among them leaves an
    // updated item with its own one.
    let bastions: HashSet<Id> = host_at
        .keys()
        .copied()
        .chain(pkg.hosts.iter().map(|h| h.id))
        .collect();
    let mut moved: HashSet<Id> = HashSet::new();
    let keep_jump = |fields: &mut Fields, before: &Fields, dropped: &mut usize| {
        if fields.jump_host.is_some_and(|j| !bastions.contains(&j)) {
            fields.jump_host = before.jump_host.filter(|j| bastions.contains(j));
            *dropped += 1;
        }
    };
    let add_folders = adds_folders(
        pkg,
        pkg.hosts
            .iter()
            .filter(|h| !host_at.contains_key(&h.id))
            .count(),
    );
    for f in &pkg.folders {
        let parent = place(f.parent);
        match folder_at.get(&f.id).map(|&i| &mut doc.tree.folders[i]) {
            Some(local) => {
                if existing == Existing::Skip || pkg.no_structure {
                    report.unchanged += 1;
                    continue;
                }
                from_file.fields.insert(f.id, &f.fields);
                let before = local.clone();
                local.name = f.name.trim().to_owned();
                if pkg.root != Some(f.id) && local.parent != parent {
                    local.parent = parent;
                    local.position = None;
                }
                local.fields = mix(&local.fields, &f.fields, parts, pkg.overlay);
                keep_jump(&mut local.fields, &before.fields, &mut report.jumps_dropped);
                if *local == before {
                    report.unchanged += 1;
                } else {
                    report.folders_updated += 1;
                }
            }
            None if !add_folders => {}
            None => {
                folder_at.insert(f.id, doc.tree.folders.len());
                doc.tree.folders.push(Folder {
                    id: f.id,
                    name: f.name.trim().to_owned(),
                    parent,
                    fields: keep(&f.fields, parts_new),
                    position: if pkg.root == Some(f.id) {
                        None
                    } else {
                        f.position
                    },
                    unknown: Unknown::default(),
                });
                from_file.fields.insert(f.id, &f.fields);
                report.folders_added += 1;
            }
        }
    }

    for h in &pkg.hosts {
        let folder = place(h.folder);
        match host_at.get(&h.id).map(|&i| &mut doc.tree.hosts[i]) {
            Some(local) => {
                if existing == Existing::Skip {
                    report.unchanged += 1;
                    continue;
                }
                // Where the host will be: the check of inherited secrets below has to look there.
                let folder = if pkg.no_structure {
                    local.folder
                } else {
                    folder
                };
                let before = local.clone();
                let address = h.address.trim();
                // The password, key and key path belonged to the old address, and so did the RDP
                // sign-in settings (Kerberos with its KDC, card and security key redirection). A
                // file that changes the address or protocol of a host must not point them at another
                // server, so the own local values of these categories are lost (values from the
                // file, if chosen, stay). A value inherited from a local folder or from the default settings cannot
                // be removed (it belongs to other hosts), so such a host stays with the old address
                // and protocol.
                let mut base = local.fields.clone();
                let mut keep_address = false;
                if !local.address.eq_ignore_ascii_case(address) || local.protocol != h.protocol {
                    let mut cleared = base.clone();
                    cleared.password = None;
                    cleared.ssh_key = None;
                    cleared.ssh_key_path = None;
                    // Some of them may be secrets of the old address too.
                    cleared.unknown = Unknown::default();
                    clear_rdp_auth(&mut cleared);
                    keep_address = inherits_local_secret(
                        &doc.tree.folders,
                        &doc.tree.defaults,
                        &folder_at,
                        &from_file,
                        folder,
                        &mix(&cleared, &h.fields, parts, pkg.overlay),
                        &secrets,
                    );
                    if keep_address {
                        report.addresses_kept += 1;
                    } else {
                        if (!parts.passwords && base.password.is_some())
                            || (!parts.ssh_keys && base.ssh_key.is_some())
                            || (!parts.key_paths && base.ssh_key_path.is_some())
                            || (!parts.rdp_auth && has_rdp_auth(&base))
                        {
                            report.secrets_cleared += 1;
                        }
                        base = cleared;
                        // Forwards start by themselves after login: a remote one would let the new
                        // server into the user's network, a local one would send it their traffic.
                        if local.forwards.iter().any(|f| f.enabled) {
                            for f in &mut local.forwards {
                                f.enabled = false;
                            }
                            report.forwards_disabled += 1;
                        }
                    }
                }
                local.name = h.name.trim().to_owned();
                if !keep_address {
                    if !local.address.eq_ignore_ascii_case(address) {
                        moved.insert(h.id);
                    }
                    local.address = address.to_owned();
                    local.protocol = h.protocol;
                }
                if local.folder != folder {
                    local.folder = folder;
                    local.position = None;
                }
                if parts.notes && !(pkg.overlay && h.notes.is_empty()) {
                    local.notes = h.notes.clone();
                }
                if keep_address {
                    // The ports and the way there belong to the address that was not taken.
                    let parts = Parts {
                        route: false,
                        ..parts
                    };
                    local.fields = mix(&base, &h.fields, parts, pkg.overlay);
                    local.fields.port = base.port;
                    local.fields.cli_port = base.cli_port;
                } else {
                    local.fields = mix(&base, &h.fields, parts, pkg.overlay);
                    if parts.options {
                        local.fields.port = h.fields.port;
                    }
                }
                keep_jump(&mut local.fields, &before.fields, &mut report.jumps_dropped);
                if *local == before {
                    report.unchanged += 1;
                } else {
                    report.hosts_updated += 1;
                }
            }
            None => {
                host_at.insert(h.id, doc.tree.hosts.len());
                doc.tree.hosts.push(Host {
                    id: h.id,
                    name: h.name.trim().to_owned(),
                    address: h.address.trim().to_owned(),
                    protocol: h.protocol,
                    folder,
                    favorite: h.favorite,
                    notes: if parts.notes {
                        h.notes.clone()
                    } else {
                        String::new()
                    },
                    fields: keep(&h.fields, parts_new),
                    position: h.position,
                    forwards: Vec::new(),
                    unknown: Unknown::default(),
                });
                report.hosts_added += 1;
            }
        }
    }

    // A cycle may have come in the package itself or arise from combining its structure with the
    // local one. The depth is counted after the merge, but it limits only the folders from the
    // package: an existing local tree does not block the import.
    let depths = folder_depths(doc)?;
    if pkg
        .folders
        .iter()
        .any(|f| depths.get(&f.id).is_some_and(|&d| d > MAX_DEPTH))
    {
        return Err(Error::TooDeep);
    }

    if parts_new.route {
        let (known, added) = doc.tree.hosts.split_at_mut(known_hosts);
        if !parts.route {
            // The user left the way to the existing hosts as it was, so a new folder that the file
            // moved one of them to must not change it by inheritance either.
            let mut above = HashSet::new();
            for h in known {
                let mut cur = h.folder;
                while let Some(&i) = cur.and_then(|id| folder_at.get(&id)) {
                    if !above.insert(i) {
                        break;
                    }
                    cur = doc.tree.folders[i].parent;
                }
            }
            for i in above.into_iter().filter(|i| *i >= known_folders) {
                let f = &mut doc.tree.folders[i].fields;
                *f = keep(f, parts);
            }
        }
        let file: HashMap<Id, &Fields> = pkg.folders.iter().map(|f| (f.id, &f.fields)).collect();
        for h in added {
            settle_route(&doc.tree.folders, &folder_at, &file, h);
        }
    }

    // After the folders are in place: which hosts use a password the user saved, and did not use
    // the same one before the import.
    for (i, h) in doc.tree.hosts.iter().enumerate() {
        let before = password_from.get(i);
        if before.is_some_and(|b| *b == password_source(&doc.tree, &folder_at, h)) {
            continue;
        }
        if inherits_local_secret(
            &doc.tree.folders,
            &doc.tree.defaults,
            &folder_at,
            &from_file,
            h.folder,
            &h.fields,
            &[(HAS_PASSWORD, parts.passwords)],
        ) {
            report.inherit_password_total += 1;
            if report.inherit_password.len() < MAX_LISTED {
                report.inherit_password.push(Inheriting::new(h));
            }
        }
    }

    // A bastion that does not exist after the merge disappears from the items that come from the
    // package.
    let pkg_hosts: HashSet<Id> = pkg.hosts.iter().map(|h| h.id).collect();
    let mut drop_missing = |fields: &mut Fields| {
        if fields.jump_host.is_some_and(|j| !bastions.contains(&j)) {
            fields.jump_host = None;
            report.jumps_dropped += 1;
        }
    };
    for f in doc
        .tree
        .folders
        .iter_mut()
        .filter(|f| pkg_folders.contains(&f.id))
    {
        drop_missing(&mut f.fields);
    }
    for h in doc
        .tree
        .hosts
        .iter_mut()
        .filter(|h| pkg_hosts.contains(&h.id))
    {
        drop_missing(&mut h.fields);
    }

    let t = &doc.tree;
    let used: HashSet<Id> = std::iter::once(&t.defaults)
        .chain(t.folders.iter().map(|f| &f.fields))
        .chain(t.hosts.iter().map(|h| &h.fields))
        .filter_map(|f| f.jump_host)
        .collect();
    report.bastions_moved = moved.intersection(&used).count();

    if parts.trusted_keys {
        let plan = plan_trusted(doc, pkg);
        report.trusted_conflicts = plan.conflicts;
        report.trusted_added = plan.add.len();
        let add: Vec<TrustedKey> = plan.add.into_iter().cloned().collect();
        doc.trusted_keys.extend(add);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Protocol, StoredKey};

    /// Document: the folder Company with the subfolder Production (a bastion and db inside), a loose
    /// host.
    struct Sample {
        doc: Document,
        company: Id,
        prod: Id,
        bastion: Id,
        db: Id,
        loose: Id,
    }

    fn sample() -> Sample {
        let mut doc = Document::default();
        let t = &mut doc.tree;
        let company = t.add_folder("Company", None).unwrap();
        let prod = t.add_folder("Production", Some(company)).unwrap();
        let bastion = t
            .add_host("bastion", "bastion.example", Protocol::Ssh, Some(prod))
            .unwrap();
        let db = t
            .add_host("db", "10.0.0.5", Protocol::Ssh, Some(prod))
            .unwrap();
        let loose = t
            .add_host("desktop", "pc.example", Protocol::Rdp, None)
            .unwrap();
        t.folders[0].fields.username = Some("admin".into());
        t.folders[1].fields.jump_host = Some(bastion);
        let h = t.hosts.iter_mut().find(|h| h.id == db).unwrap();
        h.favorite = true;
        h.notes = "main database".into();
        h.fields = Fields {
            port: Some(2222),
            username: Some("postgres".into()),
            domain: Some("CORP".into()),
            password: Some("hidden".into()),
            ssh_key: Some(StoredKey {
                openssh: "KEYTEXT".into(),
                algorithm: "ssh-ed25519".into(),
                fingerprint: "SHA256:abc".into(),
            }),
            ssh_key_path: Some("~/.ssh/id".into()),
            ssh_term: Some("vt100".into()),
            ssh_login_command: Some("sudo -i".into()),
            ..Default::default()
        };
        doc.trusted_keys.push(TrustedKey {
            protocol: Protocol::Ssh,
            host: "10.0.0.5".into(),
            port: 2222,
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:db".into(),
            via: None,
        });
        doc.trusted_keys.push(TrustedKey {
            protocol: Protocol::Rdp,
            host: "pc.example".into(),
            port: 3389,
            algorithm: "x509".into(),
            fingerprint: "SHA256:pc".into(),
            via: None,
        });
        Sample {
            doc,
            company,
            prod,
            bastion,
            db,
            loose,
        }
    }

    fn host(doc: &Document, id: Id) -> &Host {
        doc.tree.host(id).unwrap()
    }

    #[test]
    fn every_field_belongs_to_exactly_one_category() {
        let all = Fields::all_set();
        assert_eq!(keep(&all, Parts::ALL), all);
        assert_eq!(keep(&all, Parts::default()), Fields::default());
        // Disjoint categories: the union of the fields left by each one separately gives all the
        // fields, and no field stays in two categories.
        let single = [
            Parts {
                usernames: true,
                ..Default::default()
            },
            Parts {
                passwords: true,
                ..Default::default()
            },
            Parts {
                ssh_keys: true,
                ..Default::default()
            },
            Parts {
                key_paths: true,
                ..Default::default()
            },
            Parts {
                options: true,
                ..Default::default()
            },
            Parts {
                route: true,
                ..Default::default()
            },
            Parts {
                rdp_auth: true,
                ..Default::default()
            },
            Parts {
                login_command: true,
                ..Default::default()
            },
        ];
        let count = |f: &Fields| serde_json::to_value(f).unwrap().as_object().unwrap().len();
        let total: usize = single.iter().map(|p| count(&keep(&all, *p))).sum();
        assert_eq!(total, count(&all));
        // Notes and trusted keys do not concern the inherited fields.
        let other = Parts {
            notes: true,
            trusted_keys: true,
            ..Default::default()
        };
        assert_eq!(keep(&all, other), Fields::default());
    }

    #[test]
    fn differing_names_exactly_the_changed_categories() {
        let all = Fields::all_set();
        assert!(differing(&all, &all).is_empty());
        // Every category separately, and together all the fields: a change of any field is visible.
        assert_eq!(differing(&all, &Fields::default()), FieldPart::ALL.to_vec());
        let mut b = all.clone();
        b.password = Some("other-pass".into());
        b.port = Some(1);
        assert_eq!(
            differing(&all, &b),
            vec![FieldPart::Passwords, FieldPart::Options]
        );
        let mut b = all.clone();
        b.domain = None;
        assert_eq!(differing(&all, &b), vec![FieldPart::Usernames]);
        assert_eq!(
            serde_json::to_string(&FieldPart::ALL).unwrap(),
            r#"["usernames","passwords","ssh_keys","key_paths","options","route","rdp_auth","login_command"]"#
        );
    }

    #[test]
    fn export_without_secrets_carries_no_secret_text() {
        let s = sample();
        let parts = Parts {
            usernames: true,
            options: true,
            ..Default::default()
        };
        let pkg = export(&s.doc, None, parts).unwrap();
        let json = serde_json::to_string(&pkg).unwrap();
        for secret in [
            "hidden",
            "KEYTEXT",
            "~/.ssh/id",
            "sudo -i",
            "main database",
            "SHA256:db",
        ] {
            assert!(!json.contains(secret), "{secret} in the package");
        }
        assert!(json.contains("postgres") && json.contains("CORP") && json.contains("vt100"));
        assert_eq!(pkg.folders.len(), 2);
        assert_eq!(pkg.hosts.len(), 3);
        assert!(pkg.trusted_keys.is_empty());
        assert_eq!(pkg.parts, parts);
    }

    #[test]
    fn export_of_folder_takes_subtree_and_its_trusted_keys() {
        let s = sample();
        let pkg = export(&s.doc, Some(s.prod), Parts::ALL).unwrap();
        assert_eq!(pkg.root, Some(s.prod));
        assert_eq!(pkg.folders.len(), 1);
        assert_eq!(pkg.folders[0].parent, None);
        let ids: HashSet<Id> = pkg.hosts.iter().map(|h| h.id).collect();
        assert_eq!(ids, HashSet::from([s.bastion, s.db]));
        assert!(!ids.contains(&s.loose));
        assert_eq!(pkg.trusted_keys.len(), 1);
        assert_eq!(pkg.trusted_keys[0].host, "10.0.0.5");
        // A parent folder takes the subfolders too.
        let pkg = export(&s.doc, Some(s.company), Parts::default()).unwrap();
        assert_eq!(pkg.folders.len(), 2);
        assert_eq!(pkg.hosts.len(), 2);
        assert_eq!(
            export(&s.doc, Some(Id::new_v4()), Parts::ALL).err(),
            Some(Error::NoFolder)
        );
    }

    #[test]
    fn import_into_empty_document_recreates_selected_parts() {
        let s = sample();
        let pkg = export(&s.doc, None, Parts::ALL).unwrap();
        let mut doc = Document::default();
        let parts = Parts {
            usernames: true,
            options: true,
            route: true,
            notes: true,
            ..Default::default()
        };
        let before = summarize(&doc, &pkg);
        assert_eq!((before.folders_new, before.hosts_new), (2, 3));
        assert_eq!((before.folders_existing, before.hosts_existing), (0, 0));
        assert_eq!(before.trusted_new, 2);
        let r = import(&mut doc, &pkg, parts, Existing::Skip).unwrap();
        assert_eq!((r.folders_added, r.hosts_added), (2, 3));
        assert_eq!(r.trusted_added, 0);
        let db = host(&doc, s.db);
        assert_eq!(db.folder, Some(s.prod));
        assert!(db.favorite);
        assert_eq!(db.notes, "main database");
        assert_eq!(db.fields.username.as_deref(), Some("postgres"));
        assert_eq!(db.fields.port, Some(2222));
        assert_eq!(db.fields.password, None);
        assert_eq!(db.fields.ssh_key, None);
        assert_eq!(db.fields.ssh_key_path, None);
        assert_eq!(db.fields.ssh_login_command, None);
        assert_eq!(doc.tree.folder(s.prod).unwrap().parent, Some(s.company));
        assert_eq!(
            doc.tree.folder(s.prod).unwrap().fields.jump_host,
            Some(s.bastion)
        );
        assert!(doc.trusted_keys.is_empty());
        // Inheritance and the bastion chain work on the imported tree.
        assert_eq!(doc.tree.jump_chain(s.db).unwrap(), vec![s.bastion]);
        // Everything chosen: the document equals the source one except for the default settings of
        // the tree.
        let mut full = Document::default();
        import(&mut full, &pkg, Parts::ALL, Existing::Skip).unwrap();
        assert_eq!(full.tree.folders, s.doc.tree.folders);
        assert_eq!(full.tree.hosts, s.doc.tree.hosts);
        assert_eq!(full.trusted_keys, s.doc.trusted_keys);
    }

    #[test]
    fn import_never_takes_a_category_missing_from_the_package() {
        let s = sample();
        let pkg = export(
            &s.doc,
            None,
            Parts {
                usernames: true,
                ..Default::default()
            },
        )
        .unwrap();
        // Locally the same host has its own password and port.
        let mut doc = s.doc.clone();
        let local = doc.tree.hosts.iter_mut().find(|h| h.id == s.db).unwrap();
        local.fields.password = Some("mine".into());
        local.fields.port = Some(5432);
        local.fields.username = Some("ja".into());
        // The user ticked everything, but the package has only the user names.
        let r = import(&mut doc, &pkg, Parts::ALL, Existing::Update).unwrap();
        let db = host(&doc, s.db);
        assert_eq!(db.fields.username.as_deref(), Some("postgres"));
        assert_eq!(db.fields.password.as_deref(), Some("mine"));
        assert_eq!(db.fields.port, Some(5432));
        assert_eq!(db.notes, "main database");
        assert_eq!(r.hosts_updated, 1);
        assert_eq!(r.hosts_added + r.folders_added, 0);
    }

    #[test]
    fn existing_items_are_skipped_or_updated_and_reimport_adds_nothing() {
        let s = sample();
        let pkg = export(&s.doc, None, Parts::ALL).unwrap();
        // The recipient already has this tree, but changed a name, a password, the favorites and
        // moved a host.
        let mut doc = s.doc.clone();
        {
            let h = doc.tree.hosts.iter_mut().find(|h| h.id == s.db).unwrap();
            h.name = "my database".into();
            h.favorite = false;
            h.folder = None;
            h.fields.password = Some("mine".into());
        }
        let changed = doc.clone();
        let sum = summarize(&doc, &pkg);
        assert_eq!((sum.folders_existing, sum.hosts_existing), (2, 3));
        assert_eq!((sum.folders_new, sum.hosts_new, sum.trusted_new), (0, 0, 0));
        // Skipping changes nothing.
        let r = import(&mut doc, &pkg, Parts::ALL, Existing::Skip).unwrap();
        assert_eq!(doc, changed);
        assert_eq!(r.unchanged, 5);
        // An update without passwords: the name and position from the package, the password and
        // favorites local.
        let parts = Parts {
            passwords: false,
            ..Parts::ALL
        };
        let r = import(&mut doc, &pkg, parts, Existing::Update).unwrap();
        assert_eq!((r.hosts_updated, r.unchanged), (1, 4));
        let db = host(&doc, s.db);
        assert_eq!(db.name, "db");
        assert_eq!(db.folder, Some(s.prod));
        assert_eq!(db.fields.password.as_deref(), Some("mine"));
        assert!(!db.favorite);
        // Importing the same file again adds nothing and changes nothing.
        let again = doc.clone();
        let r = import(&mut doc, &pkg, parts, Existing::Update).unwrap();
        assert_eq!(doc, again);
        assert_eq!(r.unchanged, 5);
        assert_eq!(doc.tree.hosts.len(), 3);
        assert_eq!(doc.tree.folders.len(), 2);
    }

    #[test]
    fn update_replaces_whole_category_including_empty_values() {
        let s = sample();
        let pkg = export(&s.doc, None, Parts::ALL).unwrap();
        let mut doc = s.doc.clone();
        // Locally the bastion got a password and a port that the package does not have.
        let b = doc
            .tree
            .hosts
            .iter_mut()
            .find(|h| h.id == s.bastion)
            .unwrap();
        b.fields.password = Some("local".into());
        b.fields.port = Some(22022);
        let parts = Parts {
            passwords: true,
            ..Default::default()
        };
        import(&mut doc, &pkg, parts, Existing::Update).unwrap();
        let b = host(&doc, s.bastion);
        assert_eq!(b.fields.password, None);
        assert_eq!(b.fields.port, Some(22022));
    }

    #[test]
    fn partial_package_keeps_existing_root_in_place_and_adds_new_root_at_top() {
        let s = sample();
        let pkg = export(&s.doc, Some(s.prod), Parts::default()).unwrap();
        // The recipient has this folder in another place: the update does not move it.
        let mut doc = s.doc.clone();
        let other = doc.tree.add_folder("Other", None).unwrap();
        doc.tree.move_folder(s.prod, Some(other)).unwrap();
        import(&mut doc, &pkg, Parts::default(), Existing::Update).unwrap();
        assert_eq!(doc.tree.folder(s.prod).unwrap().parent, Some(other));
        // A recipient without this folder gets it at the top level.
        let mut empty = Document::default();
        let r = import(&mut empty, &pkg, Parts::default(), Existing::Skip).unwrap();
        assert_eq!((r.folders_added, r.hosts_added), (1, 2));
        assert_eq!(empty.tree.folder(s.prod).unwrap().parent, None);
        assert_eq!(host(&empty, s.db).folder, Some(s.prod));
    }

    #[test]
    fn missing_bastion_and_missing_parent_are_dropped() {
        let s = sample();
        // The host db alone with a bastion set directly and a folder that the recipient does not
        // have.
        let mut pkg = export(&s.doc, None, Parts::ALL).unwrap();
        pkg.folders.clear();
        pkg.hosts.retain(|h| h.id == s.db);
        pkg.hosts[0].fields.jump_host = Some(s.bastion);
        let mut doc = Document::default();
        let r = import(&mut doc, &pkg, Parts::ALL, Existing::Skip).unwrap();
        assert_eq!(r.jumps_dropped, 1);
        let db = host(&doc, s.db);
        assert_eq!(db.fields.jump_host, None);
        assert_eq!(db.folder, None);
        // A recipient who has a bastion with this identifier keeps the reference.
        let mut doc = Document::default();
        doc.tree.hosts.push(host(&s.doc, s.bastion).clone());
        doc.tree.hosts[0].folder = None;
        let r = import(&mut doc, &pkg, Parts::ALL, Existing::Skip).unwrap();
        assert_eq!(r.jumps_dropped, 0);
        assert_eq!(host(&doc, s.db).fields.jump_host, Some(s.bastion));
    }

    #[test]
    fn folder_cycle_from_package_or_from_merge_is_rejected() {
        let s = sample();
        // A cycle in the package itself.
        let mut pkg = export(&s.doc, None, Parts::default()).unwrap();
        let company = pkg.folders.iter_mut().find(|f| f.id == s.company).unwrap();
        company.parent = Some(s.prod);
        let mut doc = Document::default();
        assert_eq!(
            import(&mut doc, &pkg, Parts::default(), Existing::Skip).err(),
            Some(Error::FolderCycle)
        );
        // A cycle from the combination: locally Company lies in Production, the package says the
        // opposite.
        let pkg = export(&s.doc, None, Parts::default()).unwrap();
        let mut doc = Document::default();
        doc.tree.folders.push(Folder {
            id: s.prod,
            name: "Production".into(),
            parent: None,
            fields: Fields::default(),
            position: None,
            unknown: Unknown::default(),
        });
        doc.tree.folders.push(Folder {
            id: s.company,
            name: "Company".into(),
            parent: Some(s.prod),
            fields: Fields::default(),
            position: None,
            unknown: Unknown::default(),
        });
        // Skipping the existing ones leaves the local structure: no cycle.
        let mut skip = doc.clone();
        import(&mut skip, &pkg, Parts::default(), Existing::Skip).unwrap();
        // An update moves the folders according to the package: Production into Company, Company to the
        // top.
        let mut update = doc.clone();
        import(&mut update, &pkg, Parts::default(), Existing::Update).unwrap();
        assert_eq!(update.tree.folder(s.company).unwrap().parent, None);
        assert_eq!(update.tree.folder(s.prod).unwrap().parent, Some(s.company));
        // A partial package does not touch the position of its root folder, so when locally Company
        // lies in Production and the package (from Company) puts Production into Company, a cycle arises.
        let pkg = export(&s.doc, Some(s.company), Parts::default()).unwrap();
        let mut cyc = doc.clone();
        assert_eq!(
            import(&mut cyc, &pkg, Parts::default(), Existing::Update).err(),
            Some(Error::FolderCycle)
        );
    }

    #[test]
    fn trusted_keys_are_added_once_and_conflicts_keep_local() {
        let s = sample();
        let pkg = export(&s.doc, None, Parts::ALL).unwrap();
        let mut doc = Document::default();
        // The recipient already knows this host under a different fingerprint.
        doc.trusted_keys.push(TrustedKey {
            protocol: Protocol::Ssh,
            host: "10.0.0.5".into(),
            port: 2222,
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:other".into(),
            via: None,
        });
        assert_eq!(summarize(&doc, &pkg).trusted_new, 1);
        let r = import(&mut doc, &pkg, Parts::ALL, Existing::Skip).unwrap();
        assert_eq!((r.trusted_added, r.trusted_conflicts), (1, 1));
        assert_eq!(doc.trusted_keys.len(), 2);
        assert_eq!(
            doc.trusted(Protocol::Ssh, "10.0.0.5", 2222, None)[0].fingerprint,
            "SHA256:other"
        );
        let r = import(&mut doc, &pkg, Parts::ALL, Existing::Skip).unwrap();
        assert_eq!((r.trusted_added, r.trusted_conflicts), (0, 1));
        assert_eq!(doc.trusted_keys.len(), 2);
    }

    #[test]
    fn known_address_gets_no_key_of_another_algorithm_from_the_file() {
        let s = sample();
        let mut doc = s.doc.clone();
        // The file carries an RSA key for an address that locally has a trusted ed25519 key, and
        // keys of two algorithms for a new address (both pass), a repeated key (skipped without a
        // collision) and a second ed25519 fingerprint for the new address (a collision).
        let key = |host: &str, alg: &str, fp: &str| TrustedKey {
            protocol: Protocol::Ssh,
            host: host.into(),
            port: 2222,
            algorithm: alg.into(),
            fingerprint: fp.into(),
            via: None,
        };
        let pkg = Package {
            format: FORMAT,
            parts: Parts::ALL,
            root: None,
            overlay: false,
            no_structure: false,
            folders: Vec::new(),
            hosts: Vec::new(),
            trusted_keys: vec![
                key("10.0.0.5", "ssh-rsa", "SHA256:foreign"),
                key("10.0.0.5", "ssh-ed25519", "SHA256:db"),
                key("new.example", "ssh-ed25519", "SHA256:n1"),
                key("NEW.example", "ssh-rsa", "SHA256:n2"),
                key("new.example", "ssh-ed25519", "SHA256:n1"),
                key("new.example", "ssh-ed25519", "SHA256:n3"),
            ],
        };
        assert_eq!(summarize(&doc, &pkg).trusted_new, 2);
        let r = import(&mut doc, &pkg, Parts::ALL, Existing::Skip).unwrap();
        assert_eq!((r.trusted_added, r.trusted_conflicts), (2, 2));
        let known = doc.trusted(Protocol::Ssh, "10.0.0.5", 2222, None);
        assert_eq!(known.len(), 1);
        assert_eq!(known[0].fingerprint, "SHA256:db");
        let mut new: Vec<_> = doc
            .trusted(Protocol::Ssh, "new.example", 2222, None)
            .iter()
            .map(|k| k.fingerprint.clone())
            .collect();
        new.sort();
        assert_eq!(new, ["SHA256:n1", "SHA256:n2"]);
        // Importing the same file again: new.example is already known, so the matching keys are
        // skipped, and only the second ed25519 fingerprint is a collision.
        let r = import(&mut doc, &pkg, Parts::ALL, Existing::Skip).unwrap();
        assert_eq!((r.trusted_added, r.trusted_conflicts), (0, 2));
        // A different port is a different address.
        let mut other_port = pkg.clone();
        other_port.trusted_keys = vec![TrustedKey {
            port: 22,
            ..key("10.0.0.5", "ssh-rsa", "SHA256:foreign")
        }];
        let r = import(&mut doc, &other_port, Parts::ALL, Existing::Skip).unwrap();
        assert_eq!((r.trusted_added, r.trusted_conflicts), (1, 0));
    }

    #[test]
    fn update_with_new_address_drops_local_secrets_not_taken_from_file() {
        let s = sample();
        let mut pkg = export(&s.doc, None, Parts::ALL).unwrap();
        let db = pkg.hosts.iter_mut().find(|h| h.id == s.db).unwrap();
        db.address = "foreign.example".into();
        db.fields.password = Some("from-file".into());
        // Without passwords, keys and paths from the file: the local ones disappear together with
        // the old address, the rest (user, port, command) stays.
        let mut doc = s.doc.clone();
        let r = import(&mut doc, &pkg, Parts::default(), Existing::Update).unwrap();
        assert_eq!(r.secrets_cleared, 1);
        let h = host(&doc, s.db);
        assert_eq!(h.address, "foreign.example");
        assert_eq!(h.fields.password, None);
        assert_eq!(h.fields.ssh_key, None);
        assert_eq!(h.fields.ssh_key_path, None);
        assert_eq!(h.fields.username.as_deref(), Some("postgres"));
        assert_eq!(h.fields.ssh_login_command.as_deref(), Some("sudo -i"));
        // A password chosen from the file stays the one from the file.
        let mut doc = s.doc.clone();
        let parts = Parts {
            passwords: true,
            ..Default::default()
        };
        import(&mut doc, &pkg, parts, Existing::Update).unwrap();
        assert_eq!(
            host(&doc, s.db).fields.password.as_deref(),
            Some("from-file")
        );
        // The same address (a different case) removes nothing.
        let mut same = export(&s.doc, None, Parts::ALL).unwrap();
        let db = same.hosts.iter_mut().find(|h| h.id == s.db).unwrap();
        db.address = "10.0.0.5".into();
        let mut doc = s.doc.clone();
        let r = import(&mut doc, &same, Parts::default(), Existing::Update).unwrap();
        assert_eq!(r.secrets_cleared, 0);
        assert_eq!(host(&doc, s.db).fields.password.as_deref(), Some("hidden"));
        // A change of the protocol also counts as a different server.
        let mut rdp = same.clone();
        rdp.hosts
            .iter_mut()
            .find(|h| h.id == s.db)
            .unwrap()
            .protocol = Protocol::Rdp;
        let mut doc = s.doc.clone();
        let r = import(&mut doc, &rdp, Parts::default(), Existing::Update).unwrap();
        assert_eq!(r.secrets_cleared, 1);
        assert_eq!(host(&doc, s.db).fields.password, None);
    }

    #[test]
    fn update_keeps_address_of_host_inheriting_local_secret() {
        let s = sample();
        let mut local = s.doc.clone();
        let prod = local.tree.folders.iter_mut().find(|f| f.id == s.prod);
        prod.unwrap().fields.password = Some("folder-pass".into());
        // A file from an export without a password on the folder changes the address of db.
        let mut pkg = export(&s.doc, None, Parts::ALL).unwrap();
        pkg.hosts.iter_mut().find(|h| h.id == s.db).unwrap().address = "foreign.example".into();
        pkg.hosts.iter_mut().find(|h| h.id == s.db).unwrap().name = "db-new".into();

        // Without passwords from the file the folder Production keeps the local password that db
        // would inherit, so db stays with the old address (with its own data), and the rest of the
        // changes goes in.
        let mut doc = local.clone();
        let r = import(&mut doc, &pkg, Parts::default(), Existing::Update).unwrap();
        assert_eq!((r.addresses_kept, r.secrets_cleared), (1, 0));
        let h = host(&doc, s.db);
        assert_eq!(
            (h.address.as_str(), h.name.as_str()),
            ("10.0.0.5", "db-new")
        );
        assert_eq!(h.fields.password.as_deref(), Some("hidden"));

        // Passwords from the file: the folder takes the password from the file (none here), so the
        // address changes, and the own local data of db outside the chosen categories disappears as
        // usual.
        let mut doc = local.clone();
        let parts = Parts {
            passwords: true,
            ..Default::default()
        };
        let r = import(&mut doc, &pkg, parts, Existing::Update).unwrap();
        assert_eq!((r.addresses_kept, r.secrets_cleared), (0, 1));
        assert_eq!(host(&doc, s.db).address, "foreign.example");
        assert_eq!(host(&doc, s.db).fields.ssh_key, None);

        // A local folder that is not in the file stays local also with passwords chosen. An own
        // password from the file would shadow the password of the folder, so the file does not give
        // it here.
        let mut no_folders = pkg.clone();
        no_folders.folders.clear();
        let db = no_folders.hosts.iter_mut().find(|h| h.id == s.db).unwrap();
        db.fields.password = None;
        let mut doc = local.clone();
        let r = import(&mut doc, &no_folders, Parts::ALL, Existing::Update).unwrap();
        assert_eq!(r.addresses_kept, 1);
        assert_eq!(host(&doc, s.db).address, "10.0.0.5");
        // With its own password from the file the host does not use the password of the folder, so
        // the address changes.
        let mut doc = local.clone();
        let mut own = no_folders.clone();
        own.hosts
            .iter_mut()
            .find(|h| h.id == s.db)
            .unwrap()
            .fields
            .password = Some("from-file".into());
        let r = import(&mut doc, &own, Parts::ALL, Existing::Update).unwrap();
        assert_eq!(r.addresses_kept, 0);
        assert_eq!(host(&doc, s.db).address, "foreign.example");

        // The default settings of the tree are local too.
        let mut doc = s.doc.clone();
        doc.tree.defaults.ssh_key_path = Some("~/.ssh/id".into());
        let r = import(&mut doc, &pkg, Parts::default(), Existing::Update).unwrap();
        assert_eq!(r.addresses_kept, 1);
        assert_eq!(host(&doc, s.db).address, "10.0.0.5");
    }

    /// Chain of `n` folders (each inside the previous one), added under `top`.
    fn chain(n: usize, top: Option<Id>) -> Vec<Folder> {
        let mut parent = top;
        (0..n)
            .map(|i| {
                let id = Id::new_v4();
                let f = Folder {
                    id,
                    name: format!("k{i}"),
                    parent,
                    fields: Fields::default(),
                    position: None,
                    unknown: Unknown::default(),
                };
                parent = Some(id);
                f
            })
            .collect()
    }

    fn package_of(folders: Vec<Folder>) -> Package {
        Package {
            format: FORMAT,
            parts: Parts::default(),
            root: None,
            overlay: false,
            no_structure: false,
            folders,
            hosts: Vec::new(),
            trusted_keys: Vec::new(),
        }
    }

    #[test]
    fn folder_depth_is_limited_after_merge() {
        let mut doc = Document::default();
        import(
            &mut doc,
            &package_of(chain(MAX_DEPTH, None)),
            Parts::default(),
            Existing::Skip,
        )
        .unwrap();
        assert_eq!(doc.tree.folders.len(), MAX_DEPTH);
        // One level more under the existing deepest folder exceeds the bound.
        let deepest = doc.tree.folders.last().unwrap().id;
        let mut more = doc.clone();
        assert_eq!(
            import(
                &mut more,
                &package_of(chain(1, Some(deepest))),
                Parts::default(),
                Existing::Skip
            )
            .err(),
            Some(Error::TooDeep)
        );
        // A very long chain (up to the item limit) is rejected quickly, not after minutes.
        let start = std::time::Instant::now();
        let mut doc = Document::default();
        assert_eq!(
            import(
                &mut doc,
                &package_of(chain(MAX_ITEMS, None)),
                Parts::default(),
                Existing::Skip
            )
            .err(),
            Some(Error::TooDeep)
        );
        // A long chain closed into a cycle as well.
        let mut cyc = chain(MAX_ITEMS, None);
        let last = cyc.last().unwrap().id;
        cyc[0].parent = Some(last);
        assert_eq!(
            import(
                &mut Document::default(),
                &package_of(cyc),
                Parts::default(),
                Existing::Skip
            )
            .err(),
            Some(Error::FolderCycle)
        );
        assert!(start.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn check_rejects_a_package_nested_too_deep() {
        assert_eq!(check(&package_of(chain(MAX_DEPTH, None))), Ok(()));
        assert_eq!(
            check(&package_of(chain(MAX_DEPTH + 1, None))),
            Err(Error::TooDeep)
        );
        // A parent outside the package counts as the top: the depth after the merge is checked
        // by the import.
        assert_eq!(
            check(&package_of(chain(MAX_DEPTH, Some(Id::new_v4())))),
            Ok(())
        );
        // A cycle is left to the import, which names it.
        let mut cyc = chain(MAX_ITEMS / 2, None);
        let last = cyc.last().unwrap().id;
        cyc[0].parent = Some(last);
        let start = std::time::Instant::now();
        assert_eq!(check(&package_of(cyc)), Ok(()));
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn check_rejects_bad_packages() {
        let s = sample();
        let good = export(&s.doc, None, Parts::ALL).unwrap();
        assert_eq!(check(&good), Ok(()));
        let mut p = good.clone();
        p.format = FORMAT + 1;
        assert_eq!(check(&p), Err(Error::UnsupportedFormat(FORMAT + 1)));
        let mut p = good.clone();
        p.hosts.push(p.hosts[0].clone());
        assert_eq!(check(&p), Err(Error::DuplicateId));
        let mut p = good.clone();
        p.folders.push(p.folders[0].clone());
        assert_eq!(check(&p), Err(Error::DuplicateId));
        let mut p = good.clone();
        p.hosts[0].name = "  ".into();
        assert_eq!(check(&p), Err(Error::BadName));
        let mut p = good.clone();
        p.hosts[0].address = "a\nb".into();
        assert_eq!(check(&p), Err(Error::BadName));
        let mut p = good.clone();
        p.folders[0].name = "x".repeat(MAX_NAME + 1);
        assert_eq!(check(&p), Err(Error::BadName));
        let mut p = good.clone();
        p.hosts[0].notes = "x".repeat(MAX_NOTES + 1);
        assert_eq!(check(&p), Err(Error::BadName));
        let mut p = good.clone();
        let one = p.hosts[0].clone();
        p.hosts = (0..=MAX_ITEMS)
            .map(|_| Host {
                id: Id::new_v4(),
                ..one.clone()
            })
            .collect();
        assert_eq!(check(&p), Err(Error::TooLarge));
        // A wrong package does not pass through the import either.
        let mut doc = Document::default();
        let mut p = good.clone();
        p.format = 0;
        assert_eq!(
            import(&mut doc, &p, Parts::ALL, Existing::Skip).err(),
            Some(Error::UnsupportedFormat(0))
        );
        assert_eq!(doc, Document::default());
    }

    #[test]
    fn package_survives_json_and_old_readers_fields_default() {
        let s = sample();
        let pkg = export(&s.doc, Some(s.prod), Parts::ALL).unwrap();
        let json = serde_json::to_string(&pkg).unwrap();
        let back: Package = serde_json::from_str(&json).unwrap();
        assert!(back == pkg);
        // The marks of the readers stay out of a file, and a file cannot set them.
        assert!(!json.contains("overlay") && !json.contains("no_structure"));
        let set: Package =
            serde_json::from_str(r#"{"format":1,"overlay":true,"no_structure":true}"#).unwrap();
        assert!(!set.overlay && !set.no_structure);
        // A minimal package: the missing lists and categories are empty.
        let min: Package = serde_json::from_str(r#"{"format":1}"#).unwrap();
        assert_eq!(min.parts, Parts::default());
        assert!(min.folders.is_empty() && min.hosts.is_empty() && min.trusted_keys.is_empty());
        assert_eq!(min.root, None);
    }

    /// RDP sign-in settings for a folder or a host: Kerberos with a KDC and both redirections.
    fn rdp_auth(f: &mut Fields, kdc: &str) {
        f.rdp_kerberos = Some(true);
        f.rdp_kdc = Some(kdc.into());
        f.rdp_webauthn = Some(true);
        f.rdp_smartcard = Some(crate::CardRedirect::On);
    }

    #[test]
    fn rdp_sign_in_settings_come_only_with_their_own_category() {
        let s = sample();
        let mut src = s.doc.clone();
        let prod = src
            .tree
            .folders
            .iter_mut()
            .find(|f| f.id == s.prod)
            .unwrap();
        rdp_auth(&mut prod.fields, "https://kdc.file.example/KdcProxy");
        prod.fields.rdp_multimon = Some(true);
        let db = src.tree.hosts.iter_mut().find(|h| h.id == s.db).unwrap();
        rdp_auth(&mut db.fields, "tcp://kdc.file.example:88");
        let pkg = export(&src, None, Parts::ALL).unwrap();

        // New items: options without the category bring no sign-in settings.
        let options = Parts {
            options: true,
            ..Default::default()
        };
        let mut doc = Document::default();
        import(&mut doc, &pkg, options, Existing::Skip).unwrap();
        let f = doc.tree.folder(s.prod).unwrap();
        assert_eq!(f.fields.rdp_multimon, Some(true));
        assert!(!has_rdp_auth(&f.fields));
        assert!(!has_rdp_auth(&host(&doc, s.db).fields));

        // An update of an existing folder keeps the local settings that the hosts outside the file
        // inherit too.
        let mut doc = s.doc.clone();
        let local = doc
            .tree
            .folders
            .iter_mut()
            .find(|f| f.id == s.prod)
            .unwrap();
        local.fields.rdp_kdc = Some("tcp://kdc.local:88".into());
        import(&mut doc, &pkg, options, Existing::Update).unwrap();
        let f = doc.tree.folder(s.prod).unwrap();
        assert_eq!(f.fields.rdp_kdc.as_deref(), Some("tcp://kdc.local:88"));
        assert_eq!(f.fields.rdp_smartcard, None);
        assert_eq!(f.fields.rdp_multimon, Some(true));

        // Chosen on purpose: the values from the file.
        let mut doc = s.doc.clone();
        let parts = Parts {
            rdp_auth: true,
            ..options
        };
        import(&mut doc, &pkg, parts, Existing::Update).unwrap();
        let f = doc.tree.folder(s.prod).unwrap();
        assert_eq!(
            f.fields.rdp_kdc.as_deref(),
            Some("https://kdc.file.example/KdcProxy")
        );
        assert_eq!(f.fields.rdp_smartcard, Some(crate::CardRedirect::On));
        assert_eq!(
            host(&doc, s.db).fields.rdp_kdc.as_deref(),
            Some("tcp://kdc.file.example:88")
        );

        // An export without the category does not carry them.
        let partial = export(&src, None, options).unwrap();
        assert!(!partial.parts.rdp_auth);
        assert!(partial.folders.iter().all(|f| !has_rdp_auth(&f.fields)));
        assert!(partial.hosts.iter().all(|h| !has_rdp_auth(&h.fields)));
    }

    #[test]
    fn update_with_new_address_drops_local_rdp_sign_in_settings() {
        let s = sample();
        let mut local = s.doc.clone();
        let db = local.tree.hosts.iter_mut().find(|h| h.id == s.db).unwrap();
        rdp_auth(&mut db.fields, "tcp://kdc.local:88");
        let mut pkg = export(&s.doc, None, Parts::ALL).unwrap();
        pkg.hosts.iter_mut().find(|h| h.id == s.db).unwrap().address = "foreign.example".into();
        let options = Parts {
            options: true,
            passwords: true,
            ssh_keys: true,
            key_paths: true,
            ..Default::default()
        };
        let mut doc = local.clone();
        let r = import(&mut doc, &pkg, options, Existing::Update).unwrap();
        assert_eq!(r.secrets_cleared, 1);
        let h = host(&doc, s.db);
        assert_eq!(h.address, "foreign.example");
        assert!(!has_rdp_auth(&h.fields));
        // The same address keeps them.
        let mut same = pkg.clone();
        same.hosts
            .iter_mut()
            .find(|h| h.id == s.db)
            .unwrap()
            .address = "10.0.0.5".into();
        let mut doc = local.clone();
        import(&mut doc, &same, options, Existing::Update).unwrap();
        assert_eq!(
            host(&doc, s.db).fields.rdp_kdc.as_deref(),
            Some("tcp://kdc.local:88")
        );
    }

    #[test]
    fn files_from_before_the_rdp_sign_in_category_hold_it_under_options() {
        let old: Parts = serde_json::from_str(r#"{"usernames":true,"options":true}"#).unwrap();
        assert!(old.options && old.rdp_auth && old.usernames && !old.passwords);
        let old: Parts = serde_json::from_str(r#"{"options":false}"#).unwrap();
        assert!(!old.rdp_auth);
        let new: Parts = serde_json::from_str(r#"{"options":true,"rdp_auth":false}"#).unwrap();
        assert!(new.options && !new.rdp_auth);
        let json = serde_json::to_string(&Parts::ALL).unwrap();
        assert_eq!(serde_json::from_str::<Parts>(&json).unwrap(), Parts::ALL);
    }

    /// The way to the server: a bastion, plain FTP and legacy algorithms.
    #[test]
    fn a_new_way_to_the_server_comes_only_with_its_own_category() {
        let s = sample();
        let mut pkg = export(&s.doc, None, Parts::ALL).unwrap();
        let db = pkg.hosts.iter_mut().find(|h| h.id == s.db).unwrap();
        db.fields.jump_host = Some(s.loose);
        db.fields.ftp_plain = Some(true);
        db.fields.ssh_legacy = Some(true);
        db.fields.port = Some(2022);
        let before = host(&s.doc, s.db).fields.clone();

        let options = Parts {
            options: true,
            ..Default::default()
        };
        let mut doc = s.doc.clone();
        import(&mut doc, &pkg, options, Existing::Update).unwrap();
        let f = &host(&doc, s.db).fields;
        assert_eq!(f.port, Some(2022));
        assert_eq!(
            (f.jump_host, f.ftp_plain, f.ssh_legacy),
            (before.jump_host, before.ftp_plain, before.ssh_legacy)
        );

        let route = Parts {
            route: true,
            ..Default::default()
        };
        let mut doc = s.doc.clone();
        import(&mut doc, &pkg, route, Existing::Update).unwrap();
        let f = &host(&doc, s.db).fields;
        assert_eq!(f.port, before.port);
        assert_eq!(
            (f.jump_host, f.ftp_plain, f.ssh_legacy),
            (Some(s.loose), Some(true), Some(true))
        );

        // A file from before the category offers it whenever it has the options.
        let old: Parts = serde_json::from_str(r#"{"options":true}"#).unwrap();
        assert!(old.route && old.rdp_auth);
    }

    #[test]
    fn a_file_of_another_program_changes_only_what_it_holds() {
        let s = sample();
        let mut doc = s.doc.clone();
        let db = doc.tree.hosts.iter_mut().find(|h| h.id == s.db).unwrap();
        db.notes = "mine".into();
        db.fields.port = Some(2222);
        db.fields.terminal_scheme = Some("nord".into());
        let company = doc.tree.folders.iter_mut().find(|f| f.id == s.company);
        company.unwrap().fields.port = Some(2200);
        let before = host(&doc, s.db).fields.clone();

        // The file knows a new user name, no notes and the default port.
        let mut pkg = export(&doc, None, Parts::ALL).unwrap();
        pkg.overlay = true;
        for f in &mut pkg.folders {
            f.fields = Fields::default();
        }
        for h in &mut pkg.hosts {
            h.fields = Fields::default();
            h.notes.clear();
        }
        let db = pkg.hosts.iter_mut().find(|h| h.id == s.db).unwrap();
        db.fields.username = Some("from-file".into());
        import(&mut doc, &pkg, Parts::ALL, Existing::Update).unwrap();

        let h = host(&doc, s.db);
        assert_eq!(h.notes, "mine");
        let expected = Fields {
            username: Some("from-file".into()),
            port: None,
            ..before
        };
        assert_eq!(h.fields, expected);
        let company = doc.tree.folder(s.company).unwrap();
        assert_eq!(company.fields.port, Some(2200));
    }

    #[test]
    fn an_overlay_does_not_hide_the_local_password_of_a_folder() {
        let s = sample();
        let mut doc = s.doc.clone();
        let prod = doc.tree.folders.iter_mut().find(|f| f.id == s.prod);
        prod.unwrap().fields.password = Some("folder-pass".into());
        // The file has the folder without a password, so the local one stays and the host must not
        // move to a new address with it, although the category is chosen.
        let mut pkg = export(&s.doc, None, Parts::ALL).unwrap();
        pkg.overlay = true;
        let db = pkg.hosts.iter_mut().find(|h| h.id == s.db).unwrap();
        db.address = "foreign.example".into();
        db.fields.password = None;
        let r = import(&mut doc, &pkg, Parts::ALL, Existing::Update).unwrap();
        assert_eq!(r.addresses_kept, 1);
        assert_eq!(host(&doc, s.db).address, "10.0.0.5");
    }

    #[test]
    fn new_hosts_that_use_a_saved_password_are_listed() {
        let s = sample();
        let mut doc = s.doc.clone();
        let company = doc.tree.folders.iter_mut().find(|f| f.id == s.company);
        company.unwrap().fields.password = Some("folder-pass".into());
        let mut pkg = export(&s.doc, None, Parts::ALL).unwrap();
        let new = |name: &str, folder: Option<Id>, password: Option<&str>| Host {
            id: Id::new_v4(),
            name: name.into(),
            address: format!("{name}.example"),
            folder,
            fields: Fields {
                password: password.map(Into::into),
                ..Fields::default()
            },
            ..host(&s.doc, s.loose).clone()
        };
        pkg.hosts.push(new("inside", Some(s.prod), None));
        pkg.hosts.push(new("own", Some(s.prod), Some("from-file")));
        pkg.hosts.push(new("top", None, None));

        let names = |l: &[Inheriting]| l.iter().map(|i| i.name.clone()).collect::<Vec<_>>();
        let sum = summarize(&doc, &pkg);
        assert_eq!(names(&sum.inherit_password), ["inside", "own"]);
        assert_eq!(sum.inherit_password[0].address, "inside.example");
        let mut skip = doc.clone();
        let r = import(&mut skip, &pkg, Parts::default(), Existing::Skip).unwrap();
        assert_eq!(names(&r.inherit_password), ["inside", "own"]);
        // With the passwords from the file one host has its own.
        let passwords = Parts {
            passwords: true,
            ..Default::default()
        };
        let mut skip = doc.clone();
        let r = import(&mut skip, &pkg, passwords, Existing::Skip).unwrap();
        assert_eq!(names(&r.inherit_password), ["inside"]);

        // A password in the default settings reaches every new host.
        doc.tree.defaults.password = Some("default-pass".into());
        let sum = summarize(&doc, &pkg);
        assert_eq!(sum.inherit_password_total, 3);
        for i in 0..MAX_LISTED {
            pkg.hosts.push(new(&format!("h{i}"), None, None));
        }
        let sum = summarize(&doc, &pkg);
        assert_eq!(sum.inherit_password.len(), MAX_LISTED);
        assert_eq!(sum.inherit_password_total, MAX_LISTED + 3);
    }

    #[test]
    fn a_new_address_switches_off_the_port_forwards() {
        let s = sample();
        let mut doc = s.doc.clone();
        let db = doc.tree.hosts.iter_mut().find(|h| h.id == s.db).unwrap();
        db.forwards = vec![crate::forward::Forward {
            kind: crate::forward::ForwardKind::Remote,
            bind: "127.0.0.1".into(),
            port: 9000,
            host: "192.168.1.10".into(),
            host_port: 5432,
            enabled: true,
        }];
        let mut pkg = export(&doc, None, Parts::ALL).unwrap();
        let mut same = doc.clone();
        let r = import(&mut same, &pkg, Parts::ALL, Existing::Update).unwrap();
        assert_eq!(r.forwards_disabled, 0);
        assert!(host(&same, s.db).forwards[0].enabled);

        let db = pkg.hosts.iter_mut().find(|h| h.id == s.db).unwrap();
        db.address = "foreign.example".into();
        let r = import(&mut doc, &pkg, Parts::ALL, Existing::Update).unwrap();
        assert_eq!(r.forwards_disabled, 1);
        let f = &host(&doc, s.db).forwards;
        assert_eq!((f.len(), f[0].enabled, f[0].port), (1, false, 9000));
    }

    #[test]
    fn direction_marks_are_removed_from_names_and_addresses() {
        let s = sample();
        let mut pkg = export(&s.doc, None, Parts::ALL).unwrap();
        pkg.folders[0].name = "Com\u{202E}pany".into();
        pkg.hosts[0].name = "dev \u{1F468}\u{200D}\u{1F4BB}\u{2066}".into();
        pkg.hosts[0].address = "10.0.\u{200B}0.1\u{200E}".into();
        strip_marks(&mut pkg);
        assert_eq!(pkg.folders[0].name, "Company");
        assert_eq!(pkg.hosts[0].name, "dev \u{1F468}\u{200D}\u{1F4BB}");
        assert_eq!(pkg.hosts[0].address, "10.0.0.1");
    }

    #[test]
    fn a_host_that_keeps_its_address_keeps_the_way_there() {
        let s = sample();
        for overlay in [false, true] {
            let mut doc = s.doc.clone();
            let prod = doc.tree.folders.iter_mut().find(|f| f.id == s.prod);
            prod.unwrap().fields.password = Some("folder-pass".into());
            let db = doc.tree.hosts.iter_mut().find(|h| h.id == s.db).unwrap();
            db.fields.jump_host = Some(s.bastion);
            db.fields.cli_port = Some(2223);
            let mut pkg = export(&s.doc, None, Parts::ALL).unwrap();
            pkg.overlay = overlay;
            let db = pkg.hosts.iter_mut().find(|h| h.id == s.db).unwrap();
            db.address = "foreign.example".into();
            db.protocol = Protocol::Rdp;
            db.fields.port = Some(3390);
            db.fields.cli_port = Some(2224);
            db.fields.jump_host = Some(s.loose);
            db.fields.ftp_plain = Some(true);
            db.fields.ssh_term = Some("linux".into());
            db.fields.password = None;
            let parts = Parts {
                passwords: false,
                ..Parts::ALL
            };
            let r = import(&mut doc, &pkg, parts, Existing::Update).unwrap();
            assert_eq!(r.addresses_kept, 1);
            let h = host(&doc, s.db);
            assert_eq!((&*h.address, h.protocol), ("10.0.0.5", Protocol::Ssh));
            assert_eq!((h.fields.port, h.fields.cli_port), (Some(2222), Some(2223)));
            assert_eq!(h.fields.jump_host, Some(s.bastion));
            assert_eq!(h.fields.ftp_plain, None);
            // The rest of the options still comes from the file.
            assert_eq!(h.fields.ssh_term.as_deref(), Some("linux"));
        }
    }

    /// Files that say nothing about folders, with one host at the given address.
    fn files_without_folders(address: &str) -> [Package; 3] {
        use crate::import::{rdp_file, ssh_config};
        let config = format!("Host web\n HostName {address}\n User new\n");
        let list = format!("name,address,protocol\nweb,{address},ssh\n");
        let rdp = format!("full address:s:{address}\nusername:s:new\n");
        [
            ssh_config::package(config.as_bytes()).unwrap().package,
            crate::csv::package_from_csv(&list).unwrap(),
            rdp_file::package(rdp.as_bytes(), Some("web.rdp"))
                .unwrap()
                .package,
        ]
    }

    #[test]
    fn a_file_without_folders_leaves_hosts_where_the_user_put_them() {
        for pkg in files_without_folders("web.example") {
            let mut doc = Document::default();
            import(&mut doc, &pkg, pkg.parts, Existing::Skip).unwrap();
            let id = doc.tree.hosts[0].id;
            let work = doc.tree.add_folder("Work", None).unwrap();
            doc.tree.move_host(id, Some(work)).unwrap();
            doc.tree.order_hosts(Some(work), &[id]).unwrap();
            for f in doc.tree.folders.iter_mut().filter(|f| f.id != work) {
                f.name = "Renamed".into();
            }
            let before = doc.clone();
            let r = import(&mut doc, &pkg, pkg.parts, Existing::Update).unwrap();
            assert_eq!(doc, before);
            assert_eq!((r.hosts_updated, r.folders_updated), (0, 0));

            // The made-up folder does not come back after the user removed it, unless a new host
            // needs it.
            doc.tree.folders.retain(|f| f.id == work);
            let before = doc.clone();
            for existing in [Existing::Skip, Existing::Update] {
                assert_eq!(summarize(&doc, &pkg).folders_new, 0);
                let r = import(&mut doc, &pkg, pkg.parts, existing).unwrap();
                assert_eq!((r.folders_added, &doc), (0, &before));
            }
            let mut more = pkg.clone();
            let mut h = pkg.hosts[0].clone();
            h.id = Id::new_v4();
            more.hosts.push(h);
            assert_eq!(summarize(&doc, &more).folders_new, pkg.folders.len());
            import(&mut doc, &more, pkg.parts, Existing::Update).unwrap();
            assert_eq!(doc.tree.hosts[1].folder, pkg.hosts[0].folder);
        }
        // With the column an empty cell is the top level.
        let list = "name,address,protocol,folder\nweb,web.example,ssh,\n";
        let pkg = crate::csv::package_from_csv(list).unwrap();
        let mut doc = Document::default();
        import(&mut doc, &pkg, pkg.parts, Existing::Skip).unwrap();
        let id = doc.tree.hosts[0].id;
        let work = doc.tree.add_folder("Work", None).unwrap();
        doc.tree.move_host(id, Some(work)).unwrap();
        import(&mut doc, &pkg, pkg.parts, Existing::Update).unwrap();
        assert_eq!(host(&doc, id).folder, None);
    }

    #[test]
    fn a_file_without_folders_does_not_send_the_password_of_the_users_folder_elsewhere() {
        // Only the `ssh_config` identifier does not follow from the address; for the other two the
        // protocol changes under the same address.
        let [ssh, csv, _] = files_without_folders("web.example");
        let mut moved = files_without_folders("foreign.example")[0].clone();
        assert_eq!(moved.hosts[0].id, ssh.hosts[0].id);
        moved.hosts[0].fields.port = Some(2222);
        let mut other = csv.clone();
        other.hosts[0].protocol = Protocol::Ftp;
        for (first, second) in [(ssh, moved), (csv, other)] {
            let mut doc = Document::default();
            import(&mut doc, &first, first.parts, Existing::Skip).unwrap();
            let id = doc.tree.hosts[0].id;
            let work = doc.tree.add_folder("Work", None).unwrap();
            doc.tree.move_host(id, Some(work)).unwrap();
            let f = doc.tree.folders.iter_mut().find(|f| f.id == work).unwrap();
            f.fields.password = Some("work-pass".into());
            let before = host(&doc, id).clone();
            let r = import(&mut doc, &second, second.parts, Existing::Update).unwrap();
            assert_eq!(r.addresses_kept, 1);
            let h = host(&doc, id);
            assert_eq!(h.address, before.address);
            assert_eq!(h.protocol, before.protocol);
            assert_eq!(h.fields.port, before.fields.port);
            assert_eq!(h.folder, Some(work));
        }
    }

    #[test]
    fn new_hosts_get_the_way_to_them_from_the_file_on_an_update() {
        let s = sample();
        let mut src = s.doc.clone();
        let t = &mut src.tree;
        // The file has the bastion on the existing folder, on a new folder and on a host.
        let labs = t.add_folder("Labs", None).unwrap();
        let inner = t.add_folder("Inner", Some(labs)).unwrap();
        let of = |t: &mut crate::Tree, id: Id| t.folders.iter().position(|f| f.id == id).unwrap();
        let i = of(t, labs);
        t.folders[i].fields.jump_host = Some(s.bastion);
        t.folders[i].fields.ssh_legacy = Some(true);
        let web = t
            .add_host("web", "web", Protocol::Ssh, Some(s.prod))
            .unwrap();
        let lab = t
            .add_host("lab", "lab", Protocol::Ssh, Some(inner))
            .unwrap();
        let nas = t.add_host("nas", "nas", Protocol::Ftp, None).unwrap();
        t.hosts.last_mut().unwrap().fields.ftp_plain = Some(true);
        let i = of(t, s.prod);
        t.folders[i].fields.ssh_legacy = Some(true);
        let pkg = export(&src, None, Parts::ALL).unwrap();

        // The user's folder has no bastion and the user leaves the way of known hosts alone.
        let mut local = s.doc.clone();
        let i = of(&mut local.tree, s.prod);
        local.tree.folders[i].fields.jump_host = None;
        let left = Parts {
            route: false,
            ..Parts::ALL
        };
        let mut doc = local.clone();
        import(&mut doc, &pkg, left, Existing::Update).unwrap();
        let way = |doc: &Document, id: Id| {
            let f = doc.tree.resolve(id).unwrap().fields;
            (f.jump_host, f.ssh_legacy, f.ftp_plain)
        };
        assert_eq!(way(&doc, web), (Some(s.bastion), Some(true), None));
        assert_eq!(way(&doc, lab), (Some(s.bastion), Some(true), None));
        assert_eq!(way(&doc, nas), (None, None, Some(true)));
        assert_eq!(way(&doc, s.db), (None, None, None));
        // The existing folder did not change; the new one carries the values, not its host.
        assert_eq!(doc.tree.folder(s.prod), local.tree.folder(s.prod));
        assert_eq!(host(&doc, lab).fields.jump_host, None);

        // A bastion of the user's folder is not replaced, also with "Skip".
        let own = local
            .tree
            .add_host("own-gw", "own-gw", Protocol::Ssh, None)
            .unwrap();
        local.tree.folders[i].fields.jump_host = Some(own);
        for (existing, parts) in [(Existing::Update, left), (Existing::Skip, Parts::ALL)] {
            let mut doc = local.clone();
            import(&mut doc, &pkg, parts, existing).unwrap();
            assert_eq!(host(&doc, web).fields.jump_host, None);
            assert_eq!(way(&doc, web), (Some(own), Some(true), None));
        }
        // "Skip" with the category unchecked: the user does not want it on the new hosts.
        let mut doc = local.clone();
        import(&mut doc, &pkg, left, Existing::Skip).unwrap();
        assert_eq!(way(&doc, nas), (None, None, None));
        assert_eq!(way(&doc, lab), (None, None, None));
    }

    #[test]
    fn a_new_folder_does_not_lead_a_known_host_through_the_bastion_of_the_file() {
        let s = sample();
        let mut src = s.doc.clone();
        let t = &mut src.tree;
        let top = t.add_folder("Top", None).unwrap();
        t.folders.last_mut().unwrap().fields.jump_host = Some(s.bastion);
        let new = t.add_host("new", "new", Protocol::Ssh, Some(top)).unwrap();
        t.move_host(s.loose, Some(top)).unwrap();
        let pkg = export(&src, None, Parts::ALL).unwrap();
        let jump = |doc: &Document, id: Id| doc.tree.resolve(id).unwrap().fields.jump_host;

        let mut doc = s.doc.clone();
        let left = Parts {
            route: false,
            ..Parts::ALL
        };
        import(&mut doc, &pkg, left, Existing::Update).unwrap();
        assert_eq!(host(&doc, s.loose).folder, Some(top));
        assert_eq!(jump(&doc, s.loose), None);
        assert_eq!(jump(&doc, new), Some(s.bastion));
        // With the category chosen the folder has it as in the file.
        let mut doc = s.doc.clone();
        import(&mut doc, &pkg, Parts::ALL, Existing::Update).unwrap();
        assert_eq!(jump(&doc, s.loose), Some(s.bastion));
        assert_eq!(host(&doc, new).fields.jump_host, None);
    }

    #[test]
    fn export_of_a_folder_takes_the_ssh_keys_of_rdp_consoles() {
        let s = sample();
        let mut doc = s.doc.clone();
        doc.tree.move_host(s.loose, Some(s.prod)).unwrap();
        for (host, protocol) in [
            ("PC.example", Protocol::Ssh),
            ("pc.example", Protocol::Vnc),
            ("10.0.0.5", Protocol::Rdp),
        ] {
            doc.trusted_keys.push(TrustedKey {
                protocol,
                host: host.into(),
                port: 22,
                algorithm: "ssh-ed25519".into(),
                fingerprint: "SHA256:console".into(),
                via: None,
            });
        }
        let pkg = export(&doc, Some(s.prod), Parts::ALL).unwrap();
        let keys: Vec<_> = pkg
            .trusted_keys
            .iter()
            .map(|k| (k.protocol, &*k.host))
            .collect();
        assert_eq!(
            keys,
            [
                (Protocol::Ssh, "10.0.0.5"),
                (Protocol::Rdp, "pc.example"),
                (Protocol::Ssh, "PC.example")
            ]
        );
    }

    /// The same file imported again changes nothing and reports nothing changed, whatever the user
    /// chose the first time.
    #[test]
    fn importing_the_same_file_again_changes_nothing() {
        use crate::import::{mremoteng, rdp_file, ssh_config};
        let s = sample();
        let mut src = s.doc.clone();
        // A bastion from outside the exported folder is missing from the file.
        src.tree.folders[1].fields.jump_host = Some(s.loose);
        let config = "Host *\n User adm\nHost gw\n HostName gw.example\n Port 2222\nHost web\n ProxyJump gw\n KexAlgorithms +diffie-hellman-group1-sha1\n IdentityFile ~/.ssh/id\n";
        let list = "\u{feff}sep=;\r\nNazwa;Adres;Protokół;Katalog\r\n\"SRV \"\"A\"\"\";a.example;RDP;Firma/Łódź\r\nb;b.example;ssh;\r\n";
        let flat = "name,address,protocol\nb,b.example,vnc\n";
        let xml = r#"<Connections Name="C" EncryptionEngine="AES" BlockCipherMode="GCM" KdfIterations="1000">
            <Node Name="Site" Type="Container" Id="1" Username="adm" Domain="CORP" Port="2222">
            <Node Name="s" Type="Connection" Protocol="SSH2" Hostname="s.example" Id="2" InheritPort="true" InheritUsername="true" Descr="note"/>
            </Node><Node Name="r" Type="Connection" Protocol="RDP" Hostname="r.example" Id="3" Port="3390"/></Connections>"#;
        let rdp = "full address:s:r.example:3390\r\nusername:s:CORP\\\\jan\r\nuse multimon:i:1\r\n";
        let files = [
            ("mrmx", export(&s.doc, None, Parts::ALL).unwrap()),
            (
                "mrmx folder",
                export(&src, Some(s.prod), Parts::ALL).unwrap(),
            ),
            (
                "ssh_config",
                ssh_config::package(config.as_bytes()).unwrap().package,
            ),
            ("csv", crate::csv::package_from_csv(list).unwrap()),
            ("flat csv", crate::csv::package_from_csv(flat).unwrap()),
            (
                "mremoteng",
                mremoteng::package(xml.as_bytes(), "").unwrap().package,
            ),
            (
                "rdp",
                rdp_file::package(rdp.as_bytes(), Some("r.rdp"))
                    .unwrap()
                    .package,
            ),
        ];
        let no_route = Parts {
            route: false,
            passwords: false,
            ..Parts::ALL
        };
        for (what, pkg) in files {
            for first in [Existing::Skip, Existing::Update] {
                for parts in [Parts::ALL, no_route, Parts::default()] {
                    let mut doc = Document::default();
                    let r = import(&mut doc, &pkg, parts, first).unwrap();
                    assert_eq!(r.hosts_added, pkg.hosts.len(), "{what}");
                    let before = doc.clone();
                    for again in [Existing::Skip, Existing::Update] {
                        let r = import(&mut doc, &pkg, parts, again).unwrap();
                        assert_eq!(doc, before, "{what}");
                        let changed = r.hosts_added
                            + r.hosts_updated
                            + r.folders_added
                            + r.folders_updated
                            + r.trusted_added
                            + r.trusted_conflicts
                            + r.secrets_cleared
                            + r.addresses_kept
                            + r.inherit_password_total;
                        assert_eq!(changed, 0, "{what}: {r:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_bastion_missing_from_the_list_does_not_take_away_the_local_one() {
        let s = sample();
        let mut pkg = export(&s.doc, None, Parts::ALL).unwrap();
        for f in &mut pkg.folders {
            f.fields.jump_host = Some(Id::new_v4());
        }
        let db = pkg.hosts.iter_mut().find(|h| h.id == s.db).unwrap();
        db.fields.jump_host = Some(Id::new_v4());
        let mut doc = s.doc.clone();
        let i = doc.tree.hosts.iter().position(|h| h.id == s.db).unwrap();
        doc.tree.hosts[i].fields.jump_host = Some(s.bastion);
        let before = doc.clone();
        let r = import(&mut doc, &pkg, Parts::ALL, Existing::Update).unwrap();
        assert_eq!(doc, before);
        assert_eq!((r.jumps_dropped, r.hosts_updated), (3, 0));
    }

    #[test]
    fn a_new_address_of_a_bastion_is_reported() {
        let s = sample();
        let mut doc = s.doc.clone();
        let mut pkg = export(&s.doc, None, Parts::ALL).unwrap();
        for h in &mut pkg.hosts {
            h.address = format!("new-{}", h.address);
        }
        let route = Parts {
            route: false,
            ..Parts::ALL
        };
        // Three hosts moved, the folder uses one of them as its bastion.
        let r = import(&mut doc, &pkg, route, Existing::Update).unwrap();
        assert_eq!((r.hosts_updated, r.bastions_moved), (3, 1));
        let r = import(&mut doc, &pkg, route, Existing::Update).unwrap();
        assert_eq!(r.bastions_moved, 0);
    }

    /// A host the file moves into a folder with a saved password gets that password, although it is
    /// not new.
    #[test]
    fn known_hosts_moved_to_a_saved_password_are_listed() {
        let s = sample();
        let mut doc = s.doc.clone();
        let vip = doc.tree.add_folder("Vip", None).unwrap();
        let labs = doc.tree.add_folder("Labs", None).unwrap();
        let inner = doc
            .tree
            .add_host("inner", "inner.example", Protocol::Ssh, Some(labs))
            .unwrap();
        let at = |doc: &Document, id: Id| doc.tree.folders.iter().position(|f| f.id == id).unwrap();
        let i = at(&doc, vip);
        doc.tree.folders[i].fields.password = Some("vip-pass".into());
        let i = at(&doc, s.company);
        doc.tree.folders[i].fields.password = Some("company-pass".into());

        let mut file = doc.clone();
        file.tree.move_host(s.loose, Some(vip)).unwrap();
        // `db` has a password of its own, `bastion` goes from one saved password to another.
        file.tree.move_host(s.db, Some(vip)).unwrap();
        file.tree.move_host(s.bastion, Some(vip)).unwrap();
        file.tree.move_folder(labs, Some(vip)).unwrap();
        let mut pkg = export(&file, None, Parts::ALL).unwrap();
        // Its folder moves, also when the file does not hold the host.
        pkg.hosts.retain(|h| h.id != inner);
        let parts = Parts {
            passwords: false,
            ..Parts::ALL
        };
        let r = import(&mut doc, &pkg, parts, Existing::Update).unwrap();
        let mut names: Vec<_> = r.inherit_password.iter().map(|i| i.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["bastion", "desktop", "inner"]);
        assert_eq!(r.inherit_password_total, 3);
        let r = import(&mut doc, &pkg, parts, Existing::Update).unwrap();
        assert_eq!(r.inherit_password_total, 0);
    }
}
