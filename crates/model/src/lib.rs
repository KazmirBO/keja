//! Tree of folders and hosts with inheritance of settings.
//!
//! Order in which a field is resolved: host -> folder -> parent folder -> ... -> default settings
//! -> built-in value. An empty field (`None`) means inheritance.

use std::collections::{BTreeMap, HashMap, HashSet};

pub mod csv;
pub mod diff;
pub mod forward;
pub mod import;
pub mod lineage;
pub mod link;
pub mod merge;
pub mod mfa;
mod secret;
pub mod snippet;
pub mod transfer;
mod unknown;

pub use secret::Secret;
pub use unknown::{Unknown, wipe};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub type Id = Uuid;

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("{}", lang::tr!("there is no such folder", "nie ma takiego katalogu"))]
    NoFolder(Id),
    #[error("{}", lang::tr!("there is no such host", "nie ma takiego hosta"))]
    NoHost(Id),
    #[error("{}", lang::tr!("the move would create a folder cycle", "przeniesienie utworzyłoby cykl katalogów"))]
    FolderCycle,
    #[error("{}", lang::tr!("cycle in the bastion chain", "cykl w łańcuchu bastionów"))]
    JumpCycle,
    #[error("{}", lang::tr!("a bastion must be an SSH host", "bastion musi być hostem SSH"))]
    JumpNotSsh,
    #[error("{}", lang::tr!("the order does not match the contents of the folder", "kolejność nie pasuje do zawartości katalogu"))]
    BadOrder,
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Ssh,
    Rdp,
    /// Files only: explicit FTPS, or plain FTP with `ftp_plain`. A file with an FTP host cannot be
    /// read by versions before 0.2.2-rc6.
    Ftp,
    /// A remote desktop over RFB (`rfb`), with the VNC password or, with a user name, Apple Remote
    /// Desktop authentication. Older versions cannot read a file with a VNC host.
    Vnc,
}

impl Protocol {
    pub fn default_port(self) -> u16 {
        match self {
            Protocol::Ssh => 22,
            Protocol::Rdp => 3389,
            Protocol::Ftp => 21,
            Protocol::Vnc => 5900,
        }
    }
}

/// Where the value of a field comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "lowercase")]
pub enum Source {
    Host,
    Folder(Id),
    Defaults,
    /// No layer set the field (a built-in value or none).
    Builtin,
}

/// Link profile of an RDP session: the choice of performance settings (wallpaper, animations,
/// themes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LinkProfile {
    /// Local network or a fast link.
    #[default]
    Fast,
    /// Slow link: without wallpaper, animations and themes.
    Slow,
}

/// Redirection of the smart card readers of this computer to an RDP session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CardRedirect {
    #[default]
    Off,
    /// Readers under their real names.
    On,
    /// Readers under neutral names, for programs that skip readers by name.
    Neutral,
}

/// When an RDP session captures the system keys (Win, Alt+Tab etc.).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RdpKeys {
    /// Never: the local system handles the system keys.
    #[default]
    Never,
    /// Only in full screen mode.
    Fullscreen,
    /// Always when the session has focus.
    Always,
}

/// Shell of the CLI console of a Windows host (an SSH connection to OpenSSH Server on Windows). The
/// command comes only from this list, never from text typed by the user.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CliShell {
    /// Windows PowerShell 5.1.
    #[default]
    Powershell,
    /// PowerShell 7.
    Pwsh,
    /// Command Prompt.
    Cmd,
    /// Shell set in sshd on the server (an ordinary shell request).
    Server,
}

impl CliShell {
    /// Command run in the PTY instead of the default shell; `None` = the default shell of the
    /// server.
    pub fn command(self) -> Option<&'static str> {
        match self {
            CliShell::Powershell => Some("powershell.exe -NoLogo"),
            CliShell::Pwsh => Some("pwsh.exe -NoLogo"),
            CliShell::Cmd => Some("cmd.exe"),
            CliShell::Server => None,
        }
    }
}

/// Default port of the CLI console (SSH) of RDP hosts.
pub const CLI_DEFAULT_PORT: u16 = 22;

/// SSH private key stored in the hosts file: the decrypted OpenSSH text (a secret) and the public
/// key data computed at import. Only the master password of the file protects it.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StoredKey {
    /// Secret: the text "-----BEGIN OPENSSH PRIVATE KEY-----" without a passphrase. It must not be
    /// logged.
    pub openssh: Secret,
    /// E.g. "ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-rsa".
    pub algorithm: String,
    /// E.g. "SHA256:AbC...".
    pub fingerprint: String,
}

impl std::fmt::Debug for StoredKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredKey")
            .field("algorithm", &self.algorithm)
            .field("fingerprint", &self.fingerprint)
            .field("openssh", &"***")
            .finish()
    }
}

macro_rules! fields {
    ($($(#[$attr:meta])* $name:ident : $ty:ty),* $(,)?) => {
        /// Overridable settings. `None` = inherit.
        #[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
        pub struct Fields {
            $(
                $(#[$attr])*
                #[serde(default, skip_serializing_if = "Option::is_none")]
                pub $name: Option<$ty>,
            )*
            /// Fields of a newer version of the program; never inherited.
            #[serde(flatten)]
            pub unknown: Unknown,
        }

        /// Manual `Debug`: the `password` field is masked so that `{:?}` on a document, host or
        /// folder (which take `Debug` from here) does not reveal the password.
        impl std::fmt::Debug for Fields {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let mut d = f.debug_struct("Fields");
                $(
                    if stringify!($name) == "password" {
                        d.field(stringify!($name), &self.$name.as_ref().map(|_| "***"));
                    } else {
                        d.field(stringify!($name), &self.$name);
                    }
                )*
                d.field("unknown", &self.unknown);
                d.finish()
            }
        }

        /// Fields with a known source of the value, for marking inheritance in the interface.
        #[derive(Debug, Clone, Default, PartialEq, Serialize)]
        pub struct Sources {
            $(pub $name: Option<Source>,)*
        }

        #[cfg(test)]
        impl Sources {
            fn all(&self, s: Source) -> bool {
                true $(&& self.$name == Some(s))*
            }
        }

        impl Fields {
            /// Marks the fields set directly (on the host) as own. The list of fields comes from
            /// the same macro, so a new field cannot be left out here.
            fn mark_own(&self, src: &mut Sources) {
                $(if self.$name.is_some() {
                    src.$name = Some(Source::Host);
                })*
            }

            /// All fields set (for completeness tests).
            #[cfg(test)]
            fn all_set() -> Self {
                Self { $($name: Some(<$ty>::default()),)* unknown: Unknown::default() }
            }

            /// Fills the empty fields with values from `lower`, recording the source in `src`.
            fn fill_from(&mut self, lower: &Fields, origin: Source, src: &mut Sources) {
                $(if self.$name.is_none() {
                    if let Some(v) = &lower.$name {
                        self.$name = Some(v.clone());
                        src.$name = Some(origin);
                    }
                })*
            }
        }
    };
}

fields! {
    port: u16,
    username: String,
    domain: String,
    // Secret: it must not be logged.
    password: Secret,
    // Secret: the decrypted SSH private key from the hosts file.
    ssh_key: StoredKey,
    // Path to an SSH private key file on disk, read when connecting.
    ssh_key_path: String,
    // Terminal type reported to the SSH server (the TERM variable), e.g. vt100 or aixterm.
    ssh_term: String,
    // Legacy SSH algorithms (SHA-1 key exchange and hashes, CBC ciphers) for old servers.
    ssh_legacy: bool,
    jump_host: Id,
    // Terminal scheme identifier (see `scheme_id`); files written by 0.1.x use the old identifiers.
    #[serde(deserialize_with = "de_opt_scheme")]
    terminal_scheme: String,
    rdp_multimon: bool,
    rdp_kerberos: bool,
    rdp_kdc: String,
    rdp_profile: LinkProfile,
    rdp_webauthn: bool,
    rdp_smartcard: CardRedirect,
    // Playback of the RDP session sound on this computer; without it on.
    rdp_audio: bool,
    // Clipboard shared with the RDP session; without it on. The switch in the settings of the
    // application stands above it.
    rdp_clipboard: bool,
    // RDP image scaled to the window at a fixed desktop size (like smart sizing); without it off,
    // and the desktop size follows the window.
    rdp_scale: bool,
    // Terminal font size (px) for a host or folder; without it the size from Settings.
    terminal_font_size: u8,
    // Command sent to the shell after login (only the target of an SSH connection, not the
    // bastions). Stored in the hosts file; it is not a secret, but it must not be logged.
    ssh_login_command: String,
    // Port of the CLI console (SSH) of an RDP host; without it `CLI_DEFAULT_PORT`.
    cli_port: u16,
    // Shell of the CLI console of an RDP host; without it `CliShell::default()`.
    cli_shell: CliShell,
    // Plain FTP without TLS (the password and the files travel unencrypted); without it explicit
    // FTPS.
    ftp_plain: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Folder {
    pub id: Id,
    pub name: String,
    pub parent: Option<Id>,
    #[serde(default)]
    pub fields: Fields,
    /// Place among its siblings in the custom order of the tree (`TreeSort::Custom`); folders and
    /// hosts are ordered separately. An item without it comes after the placed ones, by name. Not
    /// written when empty, so a file without a custom order looks as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<u32>,
    /// Fields of a newer version of the program.
    #[serde(flatten)]
    pub unknown: Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Host {
    pub id: Id,
    pub name: String,
    pub address: String,
    pub protocol: Protocol,
    pub folder: Option<Id>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub fields: Fields,
    /// Place among its siblings in the custom order of the tree (`TreeSort::Custom`); folders and
    /// hosts are ordered separately. An item without it comes after the placed ones, by name. Not
    /// written when empty, so a file without a custom order looks as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<u32>,
    /// Port forwards started with an SSH session of this host (`forward`); host-only, never
    /// inherited. Not written when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwards: Vec<forward::Forward>,
    /// Fields of a newer version of the program.
    #[serde(flatten)]
    pub unknown: Unknown,
}

/// Numbers the identifiers of `order` in turn; `sibling` says whether an id belongs to the ordered
/// group (or fails when the item does not exist).
fn places(order: &[Id], sibling: impl Fn(Id) -> Result<bool>) -> Result<HashMap<Id, u32>> {
    let mut out = HashMap::with_capacity(order.len());
    for (i, &id) in order.iter().enumerate() {
        if !sibling(id)? {
            return Err(Error::BadOrder);
        }
        let place = u32::try_from(i).map_err(|_| Error::BadOrder)?;
        if out.insert(id, place).is_some() {
            return Err(Error::BadOrder);
        }
    }
    Ok(out)
}

/// Result of resolving the inheritance.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Resolved {
    pub fields: Fields,
    pub sources: Sources,
    /// Effective port (taking the default port of the protocol into account).
    pub port: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Tree {
    #[serde(default)]
    pub defaults: Fields,
    #[serde(default)]
    pub folders: Vec<Folder>,
    #[serde(default)]
    pub hosts: Vec<Host>,
}

impl Tree {
    pub fn folder(&self, id: Id) -> Option<&Folder> {
        self.folders.iter().find(|f| f.id == id)
    }

    pub fn host(&self, id: Id) -> Option<&Host> {
        self.hosts.iter().find(|h| h.id == id)
    }

    pub fn add_folder(&mut self, name: impl Into<String>, parent: Option<Id>) -> Result<Id> {
        if let Some(p) = parent {
            self.folder(p).ok_or(Error::NoFolder(p))?;
        }
        let id = Uuid::new_v4();
        self.folders.push(Folder {
            id,
            name: name.into(),
            parent,
            fields: Fields::default(),
            position: None,
            unknown: Unknown::default(),
        });
        Ok(id)
    }

    pub fn add_host(
        &mut self,
        name: impl Into<String>,
        address: impl Into<String>,
        protocol: Protocol,
        folder: Option<Id>,
    ) -> Result<Id> {
        if let Some(f) = folder {
            self.folder(f).ok_or(Error::NoFolder(f))?;
        }
        let id = Uuid::new_v4();
        self.hosts.push(Host {
            id,
            name: name.into(),
            address: address.into(),
            protocol,
            folder,
            favorite: false,
            notes: String::new(),
            fields: Fields::default(),
            position: None,
            forwards: Vec::new(),
            unknown: Unknown::default(),
        });
        Ok(id)
    }

    /// Moves a host to a folder (`None` = the top level). A host that changes its folder loses
    /// its place in the custom order, which belonged to the old siblings.
    pub fn move_host(&mut self, host: Id, folder: Option<Id>) -> Result<()> {
        if let Some(f) = folder {
            self.folder(f).ok_or(Error::NoFolder(f))?;
        }
        let h = self
            .hosts
            .iter_mut()
            .find(|h| h.id == host)
            .ok_or(Error::NoHost(host))?;
        if h.folder != folder {
            h.folder = folder;
            h.position = None;
        }
        Ok(())
    }

    /// Moves a folder; rejects a move into itself or into its own descendant.
    pub fn move_folder(&mut self, folder: Id, parent: Option<Id>) -> Result<()> {
        self.folder(folder).ok_or(Error::NoFolder(folder))?;
        if let Some(p) = parent {
            self.folder(p).ok_or(Error::NoFolder(p))?;
            let mut cur = Some(p);
            let mut seen = HashSet::new();
            while let Some(c) = cur {
                if c == folder {
                    return Err(Error::FolderCycle);
                }
                if !seen.insert(c) {
                    return Err(Error::FolderCycle);
                }
                cur = self.folder(c).and_then(|f| f.parent);
            }
        }
        let f = self
            .folders
            .iter_mut()
            .find(|f| f.id == folder)
            .expect("checked");
        if f.parent != parent {
            f.parent = parent;
            f.position = None;
        }
        Ok(())
    }

    /// Sets the custom order of the hosts lying directly in `folder` (`None` = the top level):
    /// `order` lists them in their new order. A host of that folder missing from the list loses its
    /// place and comes after the listed ones. An id from elsewhere or a repeated one is an error,
    /// and then nothing changes.
    pub fn order_hosts(&mut self, folder: Option<Id>, order: &[Id]) -> Result<()> {
        let places = places(order, |id| {
            Ok(self.host(id).ok_or(Error::NoHost(id))?.folder == folder)
        })?;
        for h in self.hosts.iter_mut().filter(|h| h.folder == folder) {
            h.position = places.get(&h.id).copied();
        }
        Ok(())
    }

    /// Like `order_hosts`, for the subfolders lying directly in `parent`.
    pub fn order_folders(&mut self, parent: Option<Id>, order: &[Id]) -> Result<()> {
        let places = places(order, |id| {
            Ok(self.folder(id).ok_or(Error::NoFolder(id))?.parent == parent)
        })?;
        for f in self.folders.iter_mut().filter(|f| f.parent == parent) {
            f.position = places.get(&f.id).copied();
        }
        Ok(())
    }

    /// Removes a folder together with its subfolders and the hosts in them. Returns the removed
    /// hosts. `jump_host` references to the removed hosts are cleared.
    pub fn remove_folder(&mut self, folder: Id) -> Result<Vec<Host>> {
        self.folder(folder).ok_or(Error::NoFolder(folder))?;
        let mut doomed: HashSet<Id> = HashSet::from([folder]);
        loop {
            let before = doomed.len();
            for f in &self.folders {
                if f.parent.is_some_and(|p| doomed.contains(&p)) {
                    doomed.insert(f.id);
                }
            }
            if doomed.len() == before {
                break;
            }
        }
        self.folders.retain(|f| !doomed.contains(&f.id));
        let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.hosts)
            .into_iter()
            .partition(|h| h.folder.is_some_and(|f| doomed.contains(&f)));
        self.hosts = kept;
        let gone_ids: HashSet<Id> = gone.iter().map(|h| h.id).collect();
        self.clear_jump_refs(&gone_ids);
        Ok(gone)
    }

    pub fn remove_host(&mut self, host: Id) -> Result<Host> {
        let i = self
            .hosts
            .iter()
            .position(|h| h.id == host)
            .ok_or(Error::NoHost(host))?;
        let h = self.hosts.remove(i);
        self.clear_jump_refs(&HashSet::from([host]));
        Ok(h)
    }

    fn clear_jump_refs(&mut self, gone: &HashSet<Id>) {
        let clear = |f: &mut Fields| {
            if f.jump_host.is_some_and(|j| gone.contains(&j)) {
                f.jump_host = None;
            }
        };
        clear(&mut self.defaults);
        self.folders.iter_mut().for_each(|f| clear(&mut f.fields));
        self.hosts.iter_mut().for_each(|h| clear(&mut h.fields));
    }

    /// Resolves the inheritance for a host.
    pub fn resolve(&self, host: Id) -> Result<Resolved> {
        let h = self.host(host).ok_or(Error::NoHost(host))?;
        let mut fields = h.fields.clone();
        let mut sources = Sources::default();
        // Fields set on the host have the source Host.
        h.fields.mark_own(&mut sources);
        // A bastion set on a folder also covers the bastion itself if it lies in that folder
        // (otherwise the whole folder would get a cycle). Only the level that points to this very
        // host is skipped: the inheritance goes further up, so the bastion still connects through
        // the gateway from the parent folder or from the default settings, and only without one
        // directly.
        let without_self = |f: &Fields| {
            let mut f = f.clone();
            if f.jump_host == Some(host) {
                f.jump_host = None;
            }
            f
        };
        let mut seen = HashSet::new();
        let mut cur = h.folder;
        while let Some(fid) = cur {
            if !seen.insert(fid) {
                return Err(Error::FolderCycle);
            }
            let f = self.folder(fid).ok_or(Error::NoFolder(fid))?;
            fields.fill_from(&without_self(&f.fields), Source::Folder(fid), &mut sources);
            cur = f.parent;
        }
        fields.fill_from(
            &without_self(&self.defaults),
            Source::Defaults,
            &mut sources,
        );
        let port = fields.port.unwrap_or_else(|| h.protocol.default_port());
        Ok(Resolved {
            fields,
            sources,
            port,
        })
    }

    /// Chain of bastions from the first (closest to the client) to the last before the target.
    /// The errors are those of `resolve` for the hosts on the way and `JumpCycle`, `NoHost` and
    /// `JumpNotSsh` for the first broken step.
    pub fn jump_chain(&self, host: Id) -> Result<Vec<Id>> {
        let mut index = JumpIndex::new(self);
        let mut chain = Vec::new();
        let mut seen = HashSet::from([host]);
        let mut cur = index.next(host)?;
        while let Some(j) = cur {
            if !seen.insert(j) {
                return Err(Error::JumpCycle);
            }
            index.step(j)?;
            chain.push(j);
            cur = index.next(j)?;
        }
        chain.reverse();
        Ok(chain)
    }

    /// For every host: whether its bastion chain is valid, the same answer as
    /// `jump_chain(host).map(|_| ())`. It goes through every host once, so checking the whole
    /// tree does not grow with the square of the chain length (`jump_chain` for every host of an
    /// imported chain of thousands of bastions stopped the program).
    pub fn jump_results(&self) -> HashMap<Id, Result<()>> {
        let mut index = JumpIndex::new(self);
        let mut out: HashMap<Id, Result<()>> = HashMap::with_capacity(self.hosts.len());
        // For a host whose chain stops at a step into a host outside SSH: that host. It is the only
        // host the chain reached without a result of its own, so a later path that starts there
        // closes a cycle instead of reusing the result.
        let mut blockers: HashMap<Id, Id> = HashMap::new();
        for start in &self.hosts {
            if out.contains_key(&start.id) {
                continue;
            }
            // The path from `start`: every host on it has one next host, so the path either ends,
            // meets a host already checked or comes back to itself (a cycle).
            let mut path: Vec<Id> = vec![start.id];
            let mut on_path: HashMap<Id, usize> = HashMap::from([(start.id, 0)]);
            let (tail, blocker): (Result<()>, Option<Id>) = loop {
                let last = *path.last().expect("not empty");
                let j = match index.next(last) {
                    Err(e) => break (Err(e), None),
                    Ok(None) => break (Ok(()), None),
                    Ok(Some(j)) => j,
                };
                if let Some(&at) = on_path.get(&j) {
                    // A cycle: every member reaches all other members before coming back to
                    // itself. Members after the first one passed `step` on the way here, so only
                    // the first host of the path may be outside SSH.
                    let members = path.split_off(at);
                    let not_ssh: Vec<Id> = members
                        .iter()
                        .copied()
                        .filter(|&m| index.step(m).is_err())
                        .collect();
                    for &m in &members {
                        let other_not_ssh = not_ssh.iter().any(|&n| n != m);
                        let r = if other_not_ssh {
                            Err(Error::JumpNotSsh)
                        } else {
                            Err(Error::JumpCycle)
                        };
                        out.insert(m, r);
                    }
                    // The host before the cycle (if any) checked the step into it already.
                    break if path.is_empty() {
                        (Ok(()), None)
                    } else {
                        (out[&members[0]].clone(), None)
                    };
                }
                if let Err(e) = index.step(j) {
                    let blocker = (e == Error::JumpNotSsh).then_some(j);
                    break (Err(e), blocker);
                }
                if let Some(done) = out.get(&j) {
                    let b = blockers.get(&j).copied();
                    if b == Some(start.id) {
                        // The checked chain from `j` stopped at the step into `start` (outside
                        // SSH), so this path is a cycle through `start`: `start` comes back to
                        // itself, and the other hosts stop at the step into `start`.
                        path.remove(0);
                        out.insert(start.id, Err(Error::JumpCycle));
                        break (Err(Error::JumpNotSsh), b);
                    }
                    break (done.clone(), b);
                }
                on_path.insert(j, path.len());
                path.push(j);
            };
            // Every host left on the path has the result of the host after it, so all of them
            // share the result at the end of the path.
            for h in path {
                out.insert(h, tail.clone());
                if let Some(b) = blocker {
                    blockers.insert(h, b);
                }
            }
        }
        out
    }
}

/// Lookups for the bastion chains: hosts and folders by identifier, and for every folder the
/// bastions inherited from it upwards (memoized), so that a chain of thousands of hosts in a deep
/// folder tree is checked in linear time instead of `resolve` for every step.
struct JumpIndex<'a> {
    tree: &'a Tree,
    hosts: HashMap<Id, &'a Host>,
    folders: HashMap<Id, &'a Folder>,
    /// For a folder: the first two different bastions set on it, its parents and the default
    /// settings, from the closest level. Two are enough, because `resolve` skips only the levels
    /// that point to the host being resolved.
    inherited: HashMap<Id, Result<[Option<Id>; 2]>>,
}

impl<'a> JumpIndex<'a> {
    fn new(tree: &'a Tree) -> Self {
        Self {
            tree,
            hosts: tree.hosts.iter().map(|h| (h.id, h)).collect(),
            folders: tree.folders.iter().map(|f| (f.id, f)).collect(),
            inherited: HashMap::new(),
        }
    }

    /// Adds one level (its own bastion) in front of the bastions inherited from above it.
    fn push_level(own: Option<Id>, above: [Option<Id>; 2]) -> [Option<Id>; 2] {
        match own {
            None => above,
            Some(j) => [Some(j), above.into_iter().flatten().find(|&a| a != j)],
        }
    }

    /// The bastions inherited from folder `start` upwards; the errors of the folder walk in
    /// `resolve` (`FolderCycle`, `NoFolder`).
    fn folder_jumps(&mut self, start: Id) -> Result<[Option<Id>; 2]> {
        let mut path: Vec<Id> = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = Some(start);
        let mut above = loop {
            let Some(fid) = cur else {
                break Ok(Self::push_level(self.tree.defaults.jump_host, [None, None]));
            };
            if let Some(done) = self.inherited.get(&fid) {
                break done.clone();
            }
            if !seen.insert(fid) {
                break Err(Error::FolderCycle);
            }
            let Some(f) = self.folders.get(&fid) else {
                break Err(Error::NoFolder(fid));
            };
            path.push(fid);
            cur = f.parent;
        };
        while let Some(fid) = path.pop() {
            above = above.map(|a| Self::push_level(self.folders[&fid].fields.jump_host, a));
            self.inherited.insert(fid, above.clone());
        }
        above
    }

    /// The bastion of `host` as `resolve(host)` gives it.
    fn next(&mut self, host: Id) -> Result<Option<Id>> {
        let h = *self.hosts.get(&host).ok_or(Error::NoHost(host))?;
        let above = match h.folder {
            Some(fid) => self.folder_jumps(fid)?,
            None => Self::push_level(self.tree.defaults.jump_host, [None, None]),
        };
        Ok(h.fields
            .jump_host
            .or_else(|| above.into_iter().flatten().find(|&j| j != host)))
    }

    /// A step to bastion `j`: it must exist and be an SSH host.
    fn step(&self, j: Id) -> Result<()> {
        match self.hosts.get(&j) {
            None => Err(Error::NoHost(j)),
            Some(h) if h.protocol != Protocol::Ssh => Err(Error::JumpNotSsh),
            Some(_) => Ok(()),
        }
    }
}

/// Trusted SSH host key, certificate, or an address accepted for VNC ([`VNC_ADDRESS`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TrustedKey {
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    /// For RDP always [`RDP_CERT_ALGORITHM`]; older files may hold the Polish label, which is
    /// mapped when the file is read (`algorithm_id`).
    #[serde(deserialize_with = "de_algorithm")]
    pub algorithm: String,
    pub fingerprint: String,
    /// Address and port of the bastion the server was reached through (`route`): private addresses
    /// repeat between networks, so behind another bastion the same address is another server.
    /// `None` for a direct connection and in entries of older versions, which did not save it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
}

/// The form of `TrustedKey::via` for a bastion.
pub fn route(host: &str, port: u16) -> String {
    format!("{}:{port}", host.to_ascii_lowercase())
}

/// An IPv6 address without the brackets it has in a URL (`[::1]`): the system finds no address for
/// one written with them. Anything else stays as it is.
pub fn bare_address(address: &str) -> &str {
    address
        .strip_prefix('[')
        .and_then(|a| a.strip_suffix(']'))
        .filter(|a| a.parse::<std::net::Ipv6Addr>().is_ok())
        .unwrap_or(address)
}

/// Identifier of an RDP certificate fingerprint among the trusted keys. It is stored in the file,
/// so it does not depend on the interface language: a translated label made the same certificate
/// look changed after a language switch or on a computer with another language.
pub const RDP_CERT_ALGORITHM: &str = "TLS certificate (SHA-256)";

/// "Algorithm" of a VNC address among the trusted keys. VNC servers have no key to check, so the
/// entry says only that the password of a folder may go to this address.
pub const VNC_ADDRESS: &str = "VNC address";
/// Stands in the place of the fingerprint of a [`VNC_ADDRESS`].
pub const VNC_NO_KEY: &str = "no server key";

/// The current identifier for an algorithm label read from a file. Versions up to 0.2.1-rc5 stored
/// the RDP certificate label in the interface language.
pub fn algorithm_id(label: &str) -> &str {
    match label {
        "certyfikat TLS (SHA-256)" => RDP_CERT_ALGORITHM,
        other => other,
    }
}

fn de_algorithm<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    let label = String::deserialize(d)?;
    Ok(algorithm_id(&label).to_owned())
}

/// Application settings stored in the file (they synchronize together with the hosts). Fields added
/// later have `serde(default)` so that older files still open.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    /// "dark", "light" or "system".
    pub theme: String,
    pub terminal_font_size: u8,
    /// Default terminal scheme ("default", "gray", "contrast" or "color"); see `scheme_id` for
    /// the identifiers of older files.
    #[serde(default = "default_terminal_scheme", deserialize_with = "de_scheme")]
    pub terminal_scheme: String,
    /// Overridden shortcuts: action id -> combination, e.g. "quick_connect" -> "Ctrl+K".
    #[serde(default)]
    pub shortcuts: BTreeMap<String, String>,
    /// Default RDP link profile when no level of the tree sets it.
    #[serde(default)]
    pub rdp_profile: LinkProfile,
    /// Capturing the system keys in an RDP session.
    #[serde(default)]
    pub rdp_keys: RdpKeys,
    /// Terminal font family.
    #[serde(default)]
    pub terminal_font: TerminalFont,
    /// Name of an installed font family for `TerminalFont::Custom` (see `valid_font_family`).
    #[serde(default)]
    pub terminal_font_custom: String,
    #[serde(default)]
    pub terminal_cursor: CursorShape,
    #[serde(default = "default_true")]
    pub terminal_cursor_blink: bool,
    /// Length of the scrollback in lines.
    #[serde(default = "default_scrollback")]
    pub terminal_scrollback: u32,
    #[serde(default)]
    pub terminal_copy_on_select: bool,
    #[serde(default)]
    pub terminal_paste_right_click: bool,
    /// TERM when neither the host nor a folder sets it. Must equal `ssh::DEFAULT_TERM`.
    #[serde(default = "default_ssh_term")]
    pub ssh_term: String,
    #[serde(default)]
    pub confirm_close_tab: bool,
    #[serde(default)]
    pub confirm_quit: bool,
    /// SSH keepalive interval in seconds; 0 turns it off.
    #[serde(default = "default_keepalive_secs")]
    pub ssh_keepalive_secs: u16,
    /// Automatic lock of the hosts file after this many minutes of inactivity; 0 turns it off.
    #[serde(default)]
    pub auto_lock_minutes: u16,
    /// Order of folders and hosts in the tree.
    #[serde(default)]
    pub tree_sort: TreeSort,
    /// Fields of a newer version of the program. The interface does not get them, so the commands
    /// that save the settings keep the ones from the file.
    #[serde(flatten)]
    pub unknown: Unknown,
}

/// Order of folders and hosts in the tree. Folders always come before the hosts of the same folder.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TreeSort {
    /// By name, A-Z.
    #[default]
    Name,
    /// By name, Z-A.
    NameDesc,
    /// The order set by dragging (`position`); items without a place come after, by name.
    Custom,
}

/// Terminal font family.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TerminalFont {
    /// JetBrains Mono bundled with the program.
    #[default]
    Bundled,
    /// System fixed-width font (`monospace`).
    System,
    /// Iosevka Term Nerd Font Mono bundled with the program (a subset with the Nerd Fonts icons).
    Iosevka,
    /// A font installed in the system, named in `Settings::terminal_font_custom`.
    Custom,
}

/// A family name for `Settings::terminal_font_custom`: 1 to 64 characters without spaces at the ends,
/// without control characters and without the characters that would close the name or start another
/// family in the CSS `font-family` list (quotes, backslash, comma, semicolon, braces, angle brackets).
/// The interface puts the name in quotes, so only one family can come out of it.
pub fn valid_font_family(name: &str) -> bool {
    let len = name.chars().count();
    (1..=64).contains(&len)
        && name.trim() == name
        && !name.chars().any(|c| {
            c.is_control() || matches!(c, '\'' | '"' | '\\' | ',' | ';' | '{' | '}' | '<' | '>')
        })
}

/// Shape of the terminal cursor (names as in `cursorStyle` of xterm.js).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CursorShape {
    #[default]
    Block,
    Bar,
    Underline,
}

fn default_true() -> bool {
    true
}

fn default_scrollback() -> u32 {
    5000
}

fn default_ssh_term() -> String {
    "xterm-256color".into()
}

fn default_keepalive_secs() -> u16 {
    30
}

fn default_terminal_scheme() -> String {
    "default".into()
}

/// Current identifier of a terminal scheme. Versions up to 0.1.x stored Polish words (`domyslny`,
/// `szary`, `kontrast`, `kolorowy`); hosts files and export files written by them are still read,
/// and the next save writes the current identifiers. Unknown values pass through unchanged.
pub fn scheme_id(id: &str) -> &str {
    match id {
        "domyslny" => "default",
        "szary" => "gray",
        "kontrast" => "contrast",
        "kolorowy" => "color",
        other => other,
    }
}

fn de_scheme<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    let id = String::deserialize(d)?;
    Ok(scheme_id(&id).to_owned())
}

fn de_opt_scheme<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    let id = Option::<String>::deserialize(d)?;
    Ok(id.map(|id| scheme_id(&id).to_owned()))
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: "system".into(),
            terminal_font_size: 13,
            terminal_scheme: default_terminal_scheme(),
            shortcuts: BTreeMap::new(),
            rdp_profile: LinkProfile::default(),
            rdp_keys: RdpKeys::default(),
            terminal_font: TerminalFont::default(),
            terminal_font_custom: String::new(),
            terminal_cursor: CursorShape::default(),
            terminal_cursor_blink: true,
            terminal_scrollback: default_scrollback(),
            terminal_copy_on_select: false,
            terminal_paste_right_click: false,
            ssh_term: default_ssh_term(),
            // A new file asks before disconnecting sessions (closing a tab, the program, a lock). A
            // file saved earlier has these fields written and keeps its choice, and a file from
            // before they were introduced gets `false` from `serde(default)`.
            confirm_close_tab: true,
            confirm_quit: true,
            ssh_keepalive_secs: default_keepalive_secs(),
            auto_lock_minutes: 0,
            tree_sort: TreeSort::default(),
            unknown: Unknown::default(),
        }
    }
}

/// The whole content of the encrypted file.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Document {
    #[serde(default)]
    pub tree: Tree,
    #[serde(default)]
    pub trusted_keys: Vec<TrustedKey>,
    #[serde(default)]
    pub settings: Settings,
    /// Additional factor required when the file is opened. An empty one is not saved, so a file
    /// without it looks exactly as it did before this field was introduced.
    #[serde(default, skip_serializing_if = "mfa::Mfa::is_empty")]
    pub mfa: mfa::Mfa,
    /// Command snippets (`snippet`). An empty list is not saved, so a file without snippets looks
    /// as before; versions before 0.2.2-rc8 drop the snippets when they save the file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snippets: Vec<snippet::Snippet>,
    /// Fingerprints of the earlier files of this document (`lineage`), for the order of versions in
    /// sync. An empty list is not saved. Versions before 0.2.2 drop the list when they save the
    /// file; the order is then unknown and the user is asked.
    #[serde(default, skip_serializing_if = "lineage::Lineage::is_empty")]
    pub lineage: lineage::Lineage,
    /// Fields of a newer version of the program.
    #[serde(flatten)]
    pub unknown: Unknown,
}

impl Document {
    /// Keys that count for a server reached through the bastion `via` (`None`: directly): the ones
    /// remembered on the same way, then the entries without a way, because older versions did not
    /// save it.
    pub fn trusted(
        &self,
        protocol: Protocol,
        host: &str,
        port: u16,
        via: Option<&str>,
    ) -> Vec<&TrustedKey> {
        let (mut keys, other): (Vec<_>, Vec<_>) = self
            .trusted_keys
            .iter()
            .filter(|k| {
                k.protocol == protocol && k.host.eq_ignore_ascii_case(host) && k.port == port
            })
            .partition(|k| k.via.as_deref() == via);
        keys.extend(other.into_iter().filter(|k| k.via.is_none()));
        keys
    }

    /// Remembers a key (replacing the previous one for this host, way and algorithm).
    pub fn trust(&mut self, key: TrustedKey) {
        self.trusted_keys.retain(|k| {
            !(k.protocol == key.protocol
                && k.host.eq_ignore_ascii_case(&key.host)
                && k.port == key.port
                && k.via == key.via
                && k.algorithm == key.algorithm)
        });
        self.trusted_keys.push(key);
    }

    /// Remembers a key as the only trusted one for this host, port and way (all algorithms). Used
    /// after a changed key is accepted: an old key of another algorithm must not stay trusted,
    /// because presented later it would pass verification without a question. An entry without a way
    /// stays when the key came through a bastion: it may belong to a server of another network.
    pub fn trust_only(&mut self, key: TrustedKey) {
        self.trusted_keys.retain(|k| {
            !(k.protocol == key.protocol
                && k.host.eq_ignore_ascii_case(&key.host)
                && k.port == key.port
                && k.via == key.via)
        });
        self.trusted_keys.push(key);
    }

    /// Removes the remembered keys equal to the given ones (the host case-insensitively, the rest
    /// exactly, the fingerprint too) and returns the number removed. The next connection to such a
    /// host asks about the key again. The fingerprint in the comparison protects against removing a
    /// key that in the meantime replaced the one shown on the list.
    pub fn forget_trusted(&mut self, keys: &[TrustedKey]) -> usize {
        let before = self.trusted_keys.len();
        self.trusted_keys.retain(|k| {
            !keys.iter().any(|x| {
                k.protocol == x.protocol
                    && k.host.eq_ignore_ascii_case(&x.host)
                    && k.port == x.port
                    && k.algorithm == x.algorithm
                    && k.fingerprint == x.fingerprint
                    && k.via == x.via
            })
        });
        before - self.trusted_keys.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn only_an_ipv6_address_loses_its_brackets() {
        assert_eq!(bare_address("[2001:db8::1]"), "2001:db8::1");
        for same in [
            "::1",
            "srv.example",
            "[srv]",
            "[10.0.0.1]",
            "[::1",
            "[::1]:22",
        ] {
            assert_eq!(bare_address(same), same);
        }
    }

    fn tree_with_chain() -> (Tree, Id, Id, Id, Id) {
        let mut t = Tree::default();
        let root = t.add_folder("root", None).unwrap();
        let sub = t.add_folder("sub", Some(root)).unwrap();
        let h = t
            .add_host("srv", "10.0.0.1", Protocol::Ssh, Some(sub))
            .unwrap();
        (t, root, sub, h, Uuid::nil())
    }

    #[test]
    fn host_overrides_folder_overrides_defaults() {
        let (mut t, root, sub, h, _) = tree_with_chain();
        t.defaults.username = Some("def".into());
        t.defaults.domain = Some("DEF".into());
        t.folders
            .iter_mut()
            .find(|f| f.id == root)
            .unwrap()
            .fields
            .username = Some("root-user".into());
        t.folders
            .iter_mut()
            .find(|f| f.id == sub)
            .unwrap()
            .fields
            .domain = Some("SUB".into());
        let r = t.resolve(h).unwrap();
        assert_eq!(r.fields.username.as_deref(), Some("root-user"));
        assert_eq!(r.sources.username, Some(Source::Folder(root)));
        assert_eq!(r.fields.domain.as_deref(), Some("SUB"));
        assert_eq!(r.sources.domain, Some(Source::Folder(sub)));

        t.hosts[0].fields.username = Some("me".into());
        let r = t.resolve(h).unwrap();
        assert_eq!(r.fields.username.as_deref(), Some("me"));
        assert_eq!(r.sources.username, Some(Source::Host));
    }

    #[test]
    fn default_port_follows_protocol_and_source_is_none() {
        let (mut t, _, _, h, _) = tree_with_chain();
        assert_eq!(t.resolve(h).unwrap().port, 22);
        assert_eq!(t.resolve(h).unwrap().sources.port, None);
        t.hosts[0].protocol = Protocol::Rdp;
        assert_eq!(t.resolve(h).unwrap().port, 3389);
    }

    #[test]
    fn folder_cycle_rejected_on_move() {
        let (mut t, root, sub, _, _) = tree_with_chain();
        assert_eq!(t.move_folder(root, Some(sub)), Err(Error::FolderCycle));
        assert_eq!(t.move_folder(root, Some(root)), Err(Error::FolderCycle));
    }

    #[test]
    fn corrupted_folder_cycle_detected_on_resolve() {
        let (mut t, root, sub, h, _) = tree_with_chain();
        t.folders.iter_mut().find(|f| f.id == root).unwrap().parent = Some(sub);
        assert_eq!(t.resolve(h).unwrap_err(), Error::FolderCycle);
    }

    #[test]
    fn jump_chain_ordered_and_cycle_detected() {
        let mut t = Tree::default();
        let a = t.add_host("a", "a", Protocol::Ssh, None).unwrap();
        let b = t.add_host("b", "b", Protocol::Ssh, None).unwrap();
        let c = t.add_host("c", "c", Protocol::Ssh, None).unwrap();
        t.hosts[2].fields.jump_host = Some(b);
        t.hosts[1].fields.jump_host = Some(a);
        assert_eq!(t.jump_chain(c).unwrap(), vec![a, b]);
        t.hosts[0].fields.jump_host = Some(c);
        assert_eq!(t.jump_chain(c).unwrap_err(), Error::JumpCycle);
    }

    #[test]
    fn remove_folder_cascades_and_clears_jump_refs() {
        let (mut t, root, _, h, _) = tree_with_chain();
        let other = t.add_host("o", "o", Protocol::Ssh, None).unwrap();
        t.hosts
            .iter_mut()
            .find(|x| x.id == other)
            .unwrap()
            .fields
            .jump_host = Some(h);
        let gone = t.remove_folder(root).unwrap();
        assert_eq!(gone.len(), 1);
        assert!(t.folders.is_empty());
        assert_eq!(t.host(other).unwrap().fields.jump_host, None);
    }

    #[test]
    fn remove_host_clears_bastion_refs_on_folders_defaults_and_hosts() {
        let mut t = Tree::default();
        let dir = t.add_folder("Dir", None).unwrap();
        let gateway = t.add_host("gateway", "b", Protocol::Ssh, None).unwrap();
        let other = t.add_host("other", "i", Protocol::Ssh, None).unwrap();
        let web = t.add_host("web", "w", Protocol::Ssh, Some(dir)).unwrap();
        t.defaults.jump_host = Some(gateway);
        t.folders[0].fields.jump_host = Some(gateway);
        t.hosts[1].fields.jump_host = Some(gateway);
        t.hosts[2].fields.jump_host = Some(other);
        t.remove_host(gateway).unwrap();
        assert_eq!(t.defaults.jump_host, None);
        assert_eq!(t.folders[0].fields.jump_host, None);
        assert_eq!(t.host(other).unwrap().fields.jump_host, None);
        // A reference to another, existing host stays.
        assert_eq!(t.host(web).unwrap().fields.jump_host, Some(other));
        assert_eq!(t.remove_host(gateway), Err(Error::NoHost(gateway)));
    }

    #[test]
    fn custom_order_numbers_siblings_and_drops_the_unlisted() {
        let mut t = Tree::default();
        let f = t.add_folder("F", None).unwrap();
        let other = t.add_folder("G", None).unwrap();
        let a = t.add_host("a", "a", Protocol::Ssh, Some(f)).unwrap();
        let b = t.add_host("b", "b", Protocol::Ssh, Some(f)).unwrap();
        let c = t.add_host("c", "c", Protocol::Ssh, Some(f)).unwrap();
        let top = t.add_host("top", "top", Protocol::Ssh, None).unwrap();
        t.order_hosts(Some(f), &[c, a, b]).unwrap();
        let pos = |t: &Tree, id| t.host(id).unwrap().position;
        assert_eq!(
            (pos(&t, c), pos(&t, a), pos(&t, b)),
            (Some(0), Some(1), Some(2))
        );
        // A host of the folder missing from the list loses its place; other folders stay.
        t.order_hosts(Some(f), &[b, c]).unwrap();
        assert_eq!(
            (pos(&t, b), pos(&t, c), pos(&t, a)),
            (Some(0), Some(1), None)
        );
        assert_eq!(pos(&t, top), None);
        // A host from another folder, a repeated one or a missing one changes nothing.
        let before = t.clone();
        assert_eq!(t.order_hosts(Some(f), &[a, top]), Err(Error::BadOrder));
        assert_eq!(t.order_hosts(Some(f), &[a, a]), Err(Error::BadOrder));
        let missing = Uuid::new_v4();
        assert_eq!(
            t.order_hosts(Some(f), &[missing]),
            Err(Error::NoHost(missing))
        );
        assert_eq!(t, before);
        // Folders are ordered among their siblings in the same way.
        t.order_folders(None, &[other, f]).unwrap();
        assert_eq!(t.folder(other).unwrap().position, Some(0));
        assert_eq!(t.folder(f).unwrap().position, Some(1));
        assert_eq!(t.order_folders(Some(f), &[other]), Err(Error::BadOrder));
    }

    #[test]
    fn moving_to_another_parent_drops_the_place_and_staying_keeps_it() {
        let mut t = Tree::default();
        let f = t.add_folder("F", None).unwrap();
        let sub = t.add_folder("S", Some(f)).unwrap();
        let h = t.add_host("h", "h", Protocol::Ssh, Some(f)).unwrap();
        t.order_hosts(Some(f), &[h]).unwrap();
        t.order_folders(Some(f), &[sub]).unwrap();
        t.move_host(h, Some(f)).unwrap();
        t.move_folder(sub, Some(f)).unwrap();
        assert_eq!(t.host(h).unwrap().position, Some(0));
        assert_eq!(t.folder(sub).unwrap().position, Some(0));
        t.move_host(h, None).unwrap();
        t.move_folder(sub, None).unwrap();
        assert_eq!(t.host(h).unwrap().position, None);
        assert_eq!(t.folder(sub).unwrap().position, None);
    }

    #[test]
    fn place_is_written_only_when_set_and_old_files_read_without_it() {
        let mut t = Tree::default();
        let h = t.add_host("h", "h", Protocol::Ssh, None).unwrap();
        let json = serde_json::to_string(&t).unwrap();
        assert!(!json.contains("position"));
        t.order_hosts(None, &[h]).unwrap();
        let json = serde_json::to_string(&t).unwrap();
        assert!(json.contains(r#""position":0"#));
        let back: Tree = serde_json::from_str(&json).unwrap();
        assert_eq!(back, t);
        let st: Settings =
            serde_json::from_str(r#"{"theme":"dark","terminal_font_size":13}"#).unwrap();
        assert_eq!(st.tree_sort, TreeSort::Name);
        let st = Settings {
            tree_sort: TreeSort::NameDesc,
            ..Settings::default()
        };
        let json = serde_json::to_string(&st).unwrap();
        assert!(json.contains(r#""tree_sort":"name_desc""#));
        assert_eq!(serde_json::from_str::<Settings>(&json).unwrap(), st);
    }

    #[test]
    fn orphaned_host_folder_survives_serde_and_fails_on_resolve() {
        let (mut t, _, _, h, _) = tree_with_chain();
        let missing = Uuid::new_v4();
        t.hosts[0].folder = Some(missing);
        let back: Tree = serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
        assert_eq!(back, t);
        assert_eq!(back.resolve(h).unwrap_err(), Error::NoFolder(missing));
        assert_eq!(back.jump_chain(h).unwrap_err(), Error::NoFolder(missing));
    }

    #[test]
    fn orphaned_folder_parent_fails_on_resolve_but_folder_can_still_be_removed() {
        let (mut t, _, sub, h, _) = tree_with_chain();
        let missing = Uuid::new_v4();
        t.folders.iter_mut().find(|f| f.id == sub).unwrap().parent = Some(missing);
        let back: Tree = serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
        assert_eq!(back.resolve(h).unwrap_err(), Error::NoFolder(missing));
        // Removing an orphaned folder still works and takes its hosts.
        let mut t = back;
        assert_eq!(t.remove_folder(sub).unwrap().len(), 1);
        assert!(t.hosts.is_empty());
    }

    #[test]
    fn document_reads_missing_and_empty_sections() {
        let d: Document = serde_json::from_str("{}").unwrap();
        assert_eq!(d, Document::default());
        let d: Document = serde_json::from_str(r#"{"tree":{},"trusted_keys":[]}"#).unwrap();
        assert_eq!(d, Document::default());
        // Current behavior: the `settings` section, if present, must have `theme` and
        // `terminal_font_size` (the other fields have default values); an empty object is rejected.
        assert!(serde_json::from_str::<Document>(r#"{"settings":{}}"#).is_err());
        let d: Document =
            serde_json::from_str(r#"{"settings":{"theme":"dark","terminal_font_size":14}}"#)
                .unwrap();
        assert_eq!(d.settings.theme, "dark");
        let d: Document = serde_json::from_str(r#"{"tree":{"hosts":[]}}"#).unwrap();
        assert!(d.tree.folders.is_empty() && d.trusted_keys.is_empty());
    }

    #[test]
    fn move_host_to_missing_folder_is_refused_and_changes_nothing() {
        let (mut t, _, sub, h, _) = tree_with_chain();
        let missing = Uuid::new_v4();
        assert_eq!(t.move_host(h, Some(missing)), Err(Error::NoFolder(missing)));
        assert_eq!(t.host(h).unwrap().folder, Some(sub));
        assert_eq!(t.move_host(missing, None), Err(Error::NoHost(missing)));
    }

    #[test]
    fn trust_replaces_same_host_and_algorithm() {
        let mut d = Document::default();
        let k = |fp: &str| TrustedKey {
            protocol: Protocol::Ssh,
            host: "Srv".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            fingerprint: fp.into(),
            via: None,
        };
        d.trust(k("SHA256:a"));
        d.trust(k("SHA256:b"));
        let t = d.trusted(Protocol::Ssh, "srv", 22, None);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].fingerprint, "SHA256:b");
        assert!(d.trusted(Protocol::Rdp, "srv", 22, None).is_empty());
    }

    #[test]
    fn forget_trusted_removes_only_exact_keys() {
        let mut d = Document::default();
        let k = |protocol, host: &str, port: u16, alg: &str, fp: &str| TrustedKey {
            protocol,
            host: host.into(),
            port,
            algorithm: alg.into(),
            fingerprint: fp.into(),
            via: None,
        };
        d.trust(k(Protocol::Ssh, "srv", 22, "ssh-ed25519", "a"));
        d.trust(k(Protocol::Ssh, "srv", 22, "ssh-rsa", "b"));
        d.trust(k(Protocol::Ssh, "srv", 2222, "ssh-ed25519", "a"));
        d.trust(k(Protocol::Rdp, "srv", 3389, "sha256", "c"));
        // A different fingerprint, port or protocol does not match; the case of the host does not
        // matter.
        let removed = d.forget_trusted(&[
            k(Protocol::Ssh, "SRV", 22, "ssh-ed25519", "a"),
            k(Protocol::Ssh, "srv", 22, "ssh-rsa", "other"),
            k(Protocol::Rdp, "srv", 22, "ssh-ed25519", "a"),
            k(Protocol::Ssh, "unknown", 22, "ssh-ed25519", "a"),
        ]);
        assert_eq!(removed, 1);
        assert_eq!(d.trusted_keys.len(), 3);
        let left = d.trusted(Protocol::Ssh, "srv", 22, None);
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].algorithm, "ssh-rsa");
        assert_eq!(d.forget_trusted(&[]), 0);
    }

    #[test]
    fn the_same_address_behind_two_bastions_is_two_servers() {
        let key = |fp: &str, via: Option<&str>| TrustedKey {
            protocol: Protocol::Ssh,
            host: "192.168.1.10".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            fingerprint: fp.into(),
            via: via.map(Into::into),
        };
        let prints = |doc: &Document, via: Option<&str>| -> Vec<String> {
            doc.trusted(Protocol::Ssh, "192.168.1.10", 22, via)
                .iter()
                .map(|k| k.fingerprint.clone())
                .collect()
        };
        let (a, b) = (route("Bastion-A", 22), route("bastion-b", 2222));
        assert_eq!(a, "bastion-a:22");
        // An entry of an older version, accepted for one of the two servers.
        let mut doc = Document::default();
        doc.trust(key("one", None));
        assert_eq!(prints(&doc, Some(&a)), ["one"]);
        assert_eq!(prints(&doc, Some(&b)), ["one"]);
        // The other server shows a different key; accepting it does not forget the first one.
        doc.trust_only(key("two", Some(&b)));
        assert_eq!(prints(&doc, Some(&b)), ["two", "one"]);
        assert_eq!(prints(&doc, Some(&a)), ["one"]);
        assert_eq!(prints(&doc, None), ["one"]);
        // A real change behind one bastion replaces only the entry of that bastion.
        doc.trust_only(key("three", Some(&b)));
        assert_eq!(prints(&doc, Some(&b)), ["three", "one"]);
        assert_eq!(doc.forget_trusted(&[key("one", Some(&b))]), 0);
        // A file without the field reads as before, and an entry without a way saves without it.
        let json = serde_json::to_string(&key("one", None)).unwrap();
        assert!(!json.contains("via"));
        assert_eq!(serde_json::from_str::<TrustedKey>(&json).unwrap().via, None);
    }

    #[test]
    fn trust_only_drops_other_algorithms_of_the_same_host() {
        let mut d = Document::default();
        let k = |host: &str, port: u16, alg: &str, fp: &str| TrustedKey {
            protocol: Protocol::Ssh,
            host: host.into(),
            port,
            algorithm: alg.into(),
            fingerprint: fp.into(),
            via: None,
        };
        d.trust(k("srv", 22, "ssh-rsa", "SHA256:old"));
        d.trust(k("srv", 2222, "ssh-rsa", "SHA256:other-port"));
        d.trust(k("other", 22, "ssh-rsa", "SHA256:other-host"));
        d.trust_only(k("SRV", 22, "ssh-ed25519", "SHA256:new"));
        let t = d.trusted(Protocol::Ssh, "srv", 22, None);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].fingerprint, "SHA256:new");
        assert_eq!(d.trusted(Protocol::Ssh, "srv", 2222, None).len(), 1);
        assert_eq!(d.trusted(Protocol::Ssh, "other", 22, None).len(), 1);
    }

    #[test]
    fn serde_round_trip_skips_empty_fields() {
        let (t, ..) = tree_with_chain();
        let json = serde_json::to_string(&t).unwrap();
        assert!(!json.contains("password"));
        assert!(!json.contains("ssh_key"));
        assert_eq!(serde_json::from_str::<Tree>(&json).unwrap(), t);
    }

    /// `jump_chain` as it was before the index: `resolve` for every step. The reference for the
    /// indexed version and for `jump_results`.
    fn reference_jump_chain(t: &Tree, host: Id) -> Result<Vec<Id>> {
        let mut chain = Vec::new();
        let mut seen = HashSet::from([host]);
        let mut cur = t.resolve(host)?.fields.jump_host;
        while let Some(j) = cur {
            if !seen.insert(j) {
                return Err(Error::JumpCycle);
            }
            if t.host(j).ok_or(Error::NoHost(j))?.protocol != Protocol::Ssh {
                return Err(Error::JumpNotSsh);
            }
            chain.push(j);
            cur = t.resolve(j)?.fields.jump_host;
        }
        chain.reverse();
        Ok(chain)
    }

    /// A pointer in a generated tree: nothing, one of the first items, or an identifier of nothing.
    fn pick(choice: Option<usize>, ids: &[Id], missing: Id) -> Option<Id> {
        choice.map(|i| ids.get(i).copied().unwrap_or(missing))
    }

    proptest! {
        /// The indexed bastion check gives the same chains and errors as walking `resolve`, also
        /// with folder cycles, missing folders and hosts, RDP bastions and bastion cycles.
        #[test]
        fn jump_check_matches_reference(
            folder_parents in proptest::collection::vec(proptest::option::of(0usize..6), 0..5),
            folder_jumps in proptest::collection::vec(proptest::option::of(0usize..8), 5),
            default_jump in proptest::option::of(0usize..8),
            hosts in proptest::collection::vec(
                (any::<bool>(), proptest::option::of(0usize..6), proptest::option::of(0usize..8)),
                1..8,
            ),
        ) {
            let missing = Uuid::new_v4();
            let mut t = Tree::default();
            let folder_ids: Vec<Id> = (0..folder_parents.len())
                .map(|i| t.add_folder(format!("f{i}"), None).unwrap())
                .collect();
            let host_ids: Vec<Id> = hosts
                .iter()
                .enumerate()
                .map(|(i, (ssh, ..))| {
                    let p = if *ssh { Protocol::Ssh } else { Protocol::Rdp };
                    t.add_host(format!("h{i}"), "a", p, None).unwrap()
                })
                .collect();
            for (i, parent) in folder_parents.iter().enumerate() {
                t.folders[i].parent = pick(*parent, &folder_ids, missing);
                t.folders[i].fields.jump_host = pick(folder_jumps[i], &host_ids, missing);
            }
            for (i, (_, folder, jump)) in hosts.iter().enumerate() {
                t.hosts[i].folder = pick(*folder, &folder_ids, missing);
                t.hosts[i].fields.jump_host = pick(*jump, &host_ids, missing);
            }
            t.defaults.jump_host = pick(default_jump, &host_ids, missing);
            let results = t.jump_results();
            prop_assert_eq!(results.len(), host_ids.len());
            for &h in &host_ids {
                let expected = reference_jump_chain(&t, h);
                prop_assert_eq!(&t.jump_chain(h), &expected);
                prop_assert_eq!(&results[&h], &expected.map(|_| ()));
            }
        }
    }

    /// A cycle through an RDP host: the SSH host stops at the step into it, and the RDP host comes
    /// back to itself through the SSH one. Found by `jump_check_matches_reference`, where the
    /// result of the SSH host was reused for the RDP one.
    #[test]
    fn cycle_through_an_rdp_host_gives_each_side_its_own_error() {
        for rdp_first in [false, true] {
            let mut t = Tree::default();
            let (s, r) = if rdp_first {
                let r = t.add_host("r", "r", Protocol::Rdp, None).unwrap();
                (t.add_host("s", "s", Protocol::Ssh, None).unwrap(), r)
            } else {
                let s = t.add_host("s", "s", Protocol::Ssh, None).unwrap();
                (s, t.add_host("r", "r", Protocol::Rdp, None).unwrap())
            };
            t.hosts.iter_mut().for_each(|h| {
                h.fields.jump_host = Some(if h.id == s { r } else { s });
            });
            let results = t.jump_results();
            assert_eq!(results[&s], Err(Error::JumpNotSsh));
            assert_eq!(results[&r], Err(Error::JumpCycle));
            assert_eq!(t.jump_chain(s), reference_jump_chain(&t, s));
            assert_eq!(t.jump_chain(r), reference_jump_chain(&t, r));
        }
    }

    /// A chain as long as the largest import is checked in one pass; walking `resolve` for every
    /// host of it took minutes.
    #[test]
    fn long_bastion_chain_is_checked_in_one_pass() {
        let mut t = Tree::default();
        let f = t.add_folder("deep", None).unwrap();
        let n = transfer::MAX_ITEMS - 1;
        let ids: Vec<Id> = (0..n)
            .map(|i| {
                t.add_host(format!("h{i}"), "a", Protocol::Ssh, Some(f))
                    .unwrap()
            })
            .collect();
        for i in 1..n {
            t.hosts[i].fields.jump_host = Some(ids[i - 1]);
        }
        let results = t.jump_results();
        assert!(results.values().all(Result::is_ok));
        assert_eq!(t.jump_chain(ids[n - 1]).unwrap().len(), n - 1);
        // Closing the chain into a ring makes every host a member of one cycle.
        t.hosts[0].fields.jump_host = Some(ids[n - 1]);
        let results = t.jump_results();
        assert!(results.values().all(|r| *r == Err(Error::JumpCycle)));
    }

    proptest! {
        /// The port comes from the first layer with a value set: the host, the folders from the
        /// nearest one, the defaults.
        #[test]
        fn port_resolution_matches_reference(
            host_port in proptest::option::of(1u16..),
            folder_ports in proptest::collection::vec(proptest::option::of(1u16..), 0..6),
            default_port in proptest::option::of(1u16..),
        ) {
            let mut t = Tree::default();
            t.defaults.port = default_port;
            let mut parent = None;
            for (i, p) in folder_ports.iter().enumerate() {
                let id = t.add_folder(format!("f{i}"), parent).unwrap();
                t.folders.last_mut().unwrap().fields.port = *p;
                parent = Some(id);
            }
            let h = t.add_host("h", "h", Protocol::Ssh, parent).unwrap();
            t.hosts[0].fields.port = host_port;
            let expected = host_port
                .or_else(|| folder_ports.iter().rev().copied().flatten().next())
                .or(default_port)
                .unwrap_or(22);
            prop_assert_eq!(t.resolve(h).unwrap().port, expected);
        }
    }

    #[test]
    fn settings_keep_scheme_and_shortcuts_and_read_old_files() {
        let mut st = Settings {
            terminal_scheme: "gray".into(),
            ..Settings::default()
        };
        st.shortcuts
            .insert("quick_connect".into(), "Ctrl+Shift+K".into());
        let back: Settings = serde_json::from_str(&serde_json::to_string(&st).unwrap()).unwrap();
        assert_eq!(back, st);
        // A file saved before the fields were added.
        let old: Settings =
            serde_json::from_str(r#"{"theme":"dark","terminal_font_size":14}"#).unwrap();
        assert_eq!(old.terminal_scheme, "default");
        assert!(old.shortcuts.is_empty());
    }

    #[test]
    fn rdp_certificate_label_of_older_files_is_read_as_the_identifier() {
        for (stored, current) in [
            ("certyfikat TLS (SHA-256)", RDP_CERT_ALGORITHM),
            (RDP_CERT_ALGORITHM, RDP_CERT_ALGORITHM),
            ("ssh-ed25519", "ssh-ed25519"),
        ] {
            let k: TrustedKey = serde_json::from_str(&format!(
                r#"{{"protocol":"rdp","host":"h","port":3389,"algorithm":"{stored}","fingerprint":"AA"}}"#
            ))
            .unwrap();
            assert_eq!(k.algorithm, current);
        }
    }

    #[test]
    fn scheme_identifiers_of_older_files_are_read_as_current_ones() {
        // Settings and host fields written by 0.1.x.
        let old: Settings = serde_json::from_str(
            r#"{"theme":"dark","terminal_font_size":14,"terminal_scheme":"kolorowy"}"#,
        )
        .unwrap();
        assert_eq!(old.terminal_scheme, "color");
        for (stored, current) in [
            ("domyslny", "default"),
            ("szary", "gray"),
            ("kontrast", "contrast"),
            ("kolorowy", "color"),
            ("gray", "gray"),
            ("something-else", "something-else"),
        ] {
            let f: Fields =
                serde_json::from_str(&format!(r#"{{"terminal_scheme":"{stored}"}}"#)).unwrap();
            assert_eq!(f.terminal_scheme.as_deref(), Some(current));
        }
        // No value and an explicit null both mean "inherit".
        let none: Fields = serde_json::from_str("{}").unwrap();
        assert_eq!(none.terminal_scheme, None);
        let null: Fields = serde_json::from_str(r#"{"terminal_scheme":null}"#).unwrap();
        assert_eq!(null.terminal_scheme, None);
        // What is written back uses the current identifiers.
        let saved = serde_json::to_string(&old).unwrap();
        assert!(saved.contains(r#""terminal_scheme":"color""#), "{saved}");
    }

    #[test]
    fn new_settings_default_roundtrip_and_old_documents() {
        let old: Settings =
            serde_json::from_str(r#"{"theme":"dark","terminal_font_size":14}"#).unwrap();
        assert_eq!(old.rdp_profile, LinkProfile::Fast);
        assert_eq!(old.rdp_keys, RdpKeys::Never);
        // A whole old document (without the new fields in the settings and in the tree fields)
        // still reads.
        let doc: Document = serde_json::from_str(
            r#"{"tree":{"folders":[],"hosts":[]},"settings":{"theme":"dark","terminal_font_size":14}}"#,
        )
        .unwrap();
        assert_eq!(doc.settings.rdp_keys, RdpKeys::Never);
        let st = Settings {
            rdp_profile: LinkProfile::Slow,
            rdp_keys: RdpKeys::Fullscreen,
            ..Settings::default()
        };
        let json = serde_json::to_string(&st).unwrap();
        assert!(
            json.contains(r#""rdp_profile":"slow""#) && json.contains(r#""rdp_keys":"fullscreen""#)
        );
        assert_eq!(serde_json::from_str::<Settings>(&json).unwrap(), st);
        assert_eq!(
            serde_json::from_str::<RdpKeys>(r#""always""#).unwrap(),
            RdpKeys::Always
        );
    }

    #[test]
    fn old_settings_get_new_defaults_and_roundtrip() {
        let old: Settings =
            serde_json::from_str(r#"{"theme":"dark","terminal_font_size":14}"#).unwrap();
        assert_eq!(old.terminal_font, TerminalFont::Bundled);
        assert_eq!(old.terminal_cursor, CursorShape::Block);
        assert!(old.terminal_cursor_blink);
        assert_eq!(old.terminal_scrollback, 5000);
        assert!(!old.terminal_copy_on_select && !old.terminal_paste_right_click);
        assert_eq!(old.ssh_term, "xterm-256color");
        assert!(!old.confirm_close_tab && !old.confirm_quit);
        // A new file asks before disconnecting sessions; an old one keeps its choice (above).
        assert!(Settings::default().confirm_close_tab && Settings::default().confirm_quit);
        assert_eq!(old.ssh_keepalive_secs, 30);
        assert_eq!(old.auto_lock_minutes, 0);
        assert_eq!(old.terminal_font_size, 14);
        let st = Settings {
            terminal_font: TerminalFont::System,
            terminal_cursor: CursorShape::Underline,
            terminal_cursor_blink: false,
            terminal_scrollback: 0,
            ssh_term: "vt100".into(),
            ssh_keepalive_secs: 0,
            auto_lock_minutes: 15,
            confirm_quit: true,
            ..Settings::default()
        };
        let json = serde_json::to_string(&st).unwrap();
        assert!(json.contains(r#""terminal_font":"system""#));
        assert_eq!(
            serde_json::from_str::<TerminalFont>(r#""iosevka""#).unwrap(),
            TerminalFont::Iosevka
        );
        assert_eq!(
            serde_json::from_str::<TerminalFont>(r#""custom""#).unwrap(),
            TerminalFont::Custom
        );
        assert_eq!(old.terminal_font_custom, "");
        assert!(json.contains(r#""terminal_cursor":"underline""#));
        assert_eq!(serde_json::from_str::<Settings>(&json).unwrap(), st);
        assert!(serde_json::from_str::<Settings>(r#"{}"#).is_err());
        assert!(serde_json::from_str::<Document>(r#"{"settings":{}}"#).is_err());
    }

    #[test]
    fn font_family_names() {
        for ok in [
            "FiraCode Nerd Font",
            "Iosevka",
            "Zażółć 2.0 (Mono)",
            "Ubuntu Mono-Bold",
        ] {
            assert!(valid_font_family(ok), "{ok}");
        }
        let long = "a".repeat(65);
        for bad in [
            "",
            " Iosevka",
            "Iosevka ",
            "a'b",
            "a\"b",
            "a\\b",
            "Iosevka, monospace",
            "a;b",
            "a{b}",
            "<b>",
            "a\nb",
            long.as_str(),
        ] {
            assert!(!valid_font_family(bad), "{bad:?}");
        }
        assert!(valid_font_family(&"ż".repeat(64)));
    }

    #[test]
    fn cli_fields_are_inherited() {
        let mut t = Tree::default();
        let f = t.add_folder("Windows", None).unwrap();
        let h = t.add_host("srv", "srv", Protocol::Rdp, Some(f)).unwrap();
        let r = t.resolve(h).unwrap();
        assert_eq!((r.fields.cli_port, r.fields.cli_shell), (None, None));
        t.folders[0].fields.cli_port = Some(2222);
        t.folders[0].fields.cli_shell = Some(CliShell::Pwsh);
        let r = t.resolve(h).unwrap();
        assert_eq!(r.fields.cli_port, Some(2222));
        assert_eq!(r.sources.cli_shell, Some(Source::Folder(f)));
        // The CLI port does not change the RDP port.
        assert_eq!(r.port, 3389);
        t.hosts[0].fields.cli_shell = Some(CliShell::Server);
        let r = t.resolve(h).unwrap();
        assert_eq!(r.fields.cli_shell, Some(CliShell::Server));
        assert_eq!(r.sources.cli_shell, Some(Source::Host));
        let json = serde_json::to_string(&t.hosts[0].fields).unwrap();
        assert_eq!(json, r#"{"cli_shell":"server"}"#);
    }

    #[test]
    fn cli_shell_commands_come_from_a_fixed_list() {
        assert_eq!(CliShell::default(), CliShell::Powershell);
        assert_eq!(
            CliShell::Powershell.command(),
            Some("powershell.exe -NoLogo")
        );
        assert_eq!(CliShell::Pwsh.command(), Some("pwsh.exe -NoLogo"));
        assert_eq!(CliShell::Cmd.command(), Some("cmd.exe"));
        assert_eq!(CliShell::Server.command(), None);
        assert!(serde_json::from_str::<CliShell>(r#""bash""#).is_err());
    }

    #[test]
    fn font_size_and_login_command_are_inherited() {
        let mut t = Tree::default();
        let parent = t.add_folder("P", None).unwrap();
        let child = t.add_folder("C", Some(parent)).unwrap();
        let h = t.add_host("h", "h", Protocol::Ssh, Some(child)).unwrap();
        let r = t.resolve(h).unwrap();
        assert_eq!(r.fields.terminal_font_size, None);
        assert_eq!(r.fields.ssh_login_command, None);
        t.folders[0].fields.terminal_font_size = Some(18);
        t.folders[0].fields.ssh_login_command = Some("tmux new -A -s main".into());
        let r = t.resolve(h).unwrap();
        assert_eq!(r.fields.terminal_font_size, Some(18));
        assert_eq!(r.sources.terminal_font_size, Some(Source::Folder(parent)));
        assert_eq!(r.sources.ssh_login_command, Some(Source::Folder(parent)));
        t.hosts[0].fields.terminal_font_size = Some(11);
        let r = t.resolve(h).unwrap();
        assert_eq!(r.fields.terminal_font_size, Some(11));
        assert_eq!(r.sources.terminal_font_size, Some(Source::Host));
        // An old file without the new tree fields reads with None.
        let f: Fields = serde_json::from_str(r#"{"port":22}"#).unwrap();
        assert_eq!(f.terminal_font_size, None);
        assert_eq!(f.ssh_login_command, None);
    }

    #[test]
    fn rdp_profile_is_inherited_host_folder_none() {
        let mut t = Tree::default();
        let f = t.add_folder("F", None).unwrap();
        let h = t.add_host("h", "h", Protocol::Rdp, Some(f)).unwrap();
        // Nobody sets it: no value and no source.
        let r = t.resolve(h).unwrap();
        assert_eq!(r.fields.rdp_profile, None);
        assert_eq!(r.sources.rdp_profile, None);
        t.folders[0].fields.rdp_profile = Some(LinkProfile::Slow);
        let r = t.resolve(h).unwrap();
        assert_eq!(r.fields.rdp_profile, Some(LinkProfile::Slow));
        assert_eq!(r.sources.rdp_profile, Some(Source::Folder(f)));
        // The host overrides the folder.
        t.hosts[0].fields.rdp_profile = Some(LinkProfile::Fast);
        let r = t.resolve(h).unwrap();
        assert_eq!(r.fields.rdp_profile, Some(LinkProfile::Fast));
        assert_eq!(r.sources.rdp_profile, Some(Source::Host));
    }

    fn stored_key(tag: &str) -> StoredKey {
        StoredKey {
            openssh: format!("hidden-{tag}").into(),
            algorithm: "ssh-ed25519".into(),
            fingerprint: format!("SHA256:{tag}"),
        }
    }

    #[test]
    fn ssh_key_fields_inherit_host_folder_none() {
        let mut t = Tree::default();
        let f = t.add_folder("F", None).unwrap();
        let h = t.add_host("h", "h", Protocol::Ssh, Some(f)).unwrap();
        let r = t.resolve(h).unwrap();
        assert_eq!(r.fields.ssh_key, None);
        assert_eq!(r.sources.ssh_key, None);
        assert_eq!(r.fields.ssh_key_path, None);
        assert_eq!(r.sources.ssh_key_path, None);

        // A key on the folder, a path on the host: the fields are inherited independently.
        t.folders[0].fields.ssh_key = Some(stored_key("a"));
        t.hosts[0].fields.ssh_key_path = Some("~/.ssh/id".into());
        let r = t.resolve(h).unwrap();
        assert_eq!(r.fields.ssh_key, Some(stored_key("a")));
        assert_eq!(r.sources.ssh_key, Some(Source::Folder(f)));
        assert_eq!(r.fields.ssh_key_path.as_deref(), Some("~/.ssh/id"));
        assert_eq!(r.sources.ssh_key_path, Some(Source::Host));

        // A path on the folder, a key on the host overrides the key of the folder.
        t.folders[0].fields.ssh_key_path = Some("/k".into());
        t.hosts[0].fields.ssh_key_path = None;
        t.hosts[0].fields.ssh_key = Some(stored_key("b"));
        let r = t.resolve(h).unwrap();
        assert_eq!(r.fields.ssh_key, Some(stored_key("b")));
        assert_eq!(r.sources.ssh_key, Some(Source::Host));
        assert_eq!(r.fields.ssh_key_path.as_deref(), Some("/k"));
        assert_eq!(r.sources.ssh_key_path, Some(Source::Folder(f)));
    }

    #[test]
    fn stored_key_debug_hides_secret() {
        let fields = Fields {
            ssh_key: Some(stored_key("print1")),
            ..Fields::default()
        };
        let dbg = format!("{fields:?}");
        assert!(!dbg.contains("hidden-"), "{dbg}");
        assert!(dbg.contains("SHA256:print1"), "{dbg}");
    }

    #[test]
    fn fields_debug_hides_password() {
        let fields = Fields {
            password: Some("HIDDEN-PASS".into()),
            username: Some("john".into()),
            ..Fields::default()
        };
        let dbg = format!("{fields:?}");
        assert!(!dbg.contains("HIDDEN-PASS"), "{dbg}");
        assert!(dbg.contains("***") && dbg.contains("john"), "{dbg}");
        let mut t = Tree::default();
        t.add_host("h", "h", Protocol::Ssh, None).unwrap();
        t.hosts[0].fields = fields;
        assert!(!format!("{t:?}").contains("HIDDEN-PASS"));
    }

    #[test]
    fn every_field_set_on_host_has_host_source() {
        let mut t = Tree::default();
        let h = t.add_host("h", "h", Protocol::Ssh, None).unwrap();
        t.hosts[0].fields = Fields::all_set();
        let r = t.resolve(h).unwrap();
        assert!(r.sources.all(Source::Host), "{:?}", r.sources);
    }

    #[test]
    fn bastion_inside_folder_with_that_bastion_connects_directly() {
        let mut t = Tree::default();
        let prod = t.add_folder("Prod", None).unwrap();
        let b = t
            .add_host("bastion", "b", Protocol::Ssh, Some(prod))
            .unwrap();
        let web = t.add_host("web", "w", Protocol::Ssh, Some(prod)).unwrap();
        t.folders[0].fields.jump_host = Some(b);
        assert_eq!(t.jump_chain(b).unwrap(), Vec::<Id>::new());
        assert_eq!(t.resolve(b).unwrap().sources.jump_host, None);
        assert_eq!(t.jump_chain(web).unwrap(), vec![b]);
        // A bastion set explicitly on itself is still an error.
        t.hosts[0].fields.jump_host = Some(b);
        assert_eq!(t.jump_chain(b), Err(Error::JumpCycle));
    }

    #[test]
    fn bastion_in_own_folder_keeps_gateway_from_outer_folder() {
        let mut t = Tree::default();
        let company = t.add_folder("Company", None).unwrap();
        let prod = t.add_folder("Prod", Some(company)).unwrap();
        let gateway = t.add_host("gateway", "x", Protocol::Ssh, None).unwrap();
        let b = t
            .add_host("bastion", "b", Protocol::Ssh, Some(prod))
            .unwrap();
        let web = t.add_host("web", "w", Protocol::Ssh, Some(prod)).unwrap();
        t.folders[0].fields.jump_host = Some(gateway);
        t.folders[1].fields.jump_host = Some(b);
        // A bastion skips only the level that points to itself and goes on through the gateway.
        assert_eq!(t.jump_chain(b).unwrap(), vec![gateway]);
        assert_eq!(
            t.resolve(b).unwrap().sources.jump_host,
            Some(Source::Folder(company))
        );
        assert_eq!(t.jump_chain(web).unwrap(), vec![gateway, b]);
        // The same for a gateway from the default settings.
        t.folders[0].fields.jump_host = None;
        t.defaults.jump_host = Some(gateway);
        assert_eq!(t.jump_chain(web).unwrap(), vec![gateway, b]);
        // Default settings that point to the host itself are skipped too.
        t.defaults.jump_host = Some(b);
        assert_eq!(t.jump_chain(b).unwrap(), Vec::<Id>::new());
    }

    #[test]
    fn rdp_host_cannot_be_a_bastion() {
        let mut t = Tree::default();
        let r = t.add_host("rdp", "r", Protocol::Rdp, None).unwrap();
        let s = t.add_host("ssh", "s", Protocol::Ssh, None).unwrap();
        t.hosts[1].fields.jump_host = Some(r);
        assert_eq!(t.jump_chain(s), Err(Error::JumpNotSsh));
    }
}
