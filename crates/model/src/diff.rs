//! Comparison of two versions of the document (the local one and the one from the sync folder) to
//! show to the user before a synchronization.
//!
//! Items are matched by their identifiers. The result names the differences, but it does not carry
//! the values of the inherited fields: a change of a password, key or command is only the name of a
//! category. The interface knows the names, addresses, protocol and position anyway, so for them
//! the result gives both values, and so it does for the port forwards.

use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::forward::Forward;
use crate::transfer::{FieldPart, differing};
use crate::{Document, Folder, Host, Id, Protocol, Tree, TrustedKey, Unknown};

/// On which side the item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    /// Only in the local version.
    LocalOnly,
    /// Only in the version from the folder.
    RemoteOnly,
    /// On both sides, but different.
    Changed,
}

/// One difference in an item that is on both sides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Change {
    Name {
        local: String,
        remote: String,
    },
    Address {
        local: String,
        remote: String,
    },
    Protocol {
        local: Protocol,
        remote: Protocol,
    },
    /// Position in the tree: the path of folders, empty at the top level.
    Location {
        local: String,
        remote: String,
    },
    Favorite,
    Notes,
    /// Port forwards of a host with their values: one of them can open this computer to others, so
    /// it has to be visible before it is taken over.
    Forwards {
        local: Vec<Forward>,
        remote: Vec<Forward>,
    },
    /// Place in the custom order of the tree; without values, because a number says little alone.
    Order,
    /// Category of inherited fields; without a value, because it may be a password or a key.
    Part {
        part: FieldPart,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Item {
    pub id: Id,
    /// The local name, and for an item only in the folder the name from the folder.
    pub name: String,
    /// Path of folders on the same side as the name; empty at the top level.
    pub path: String,
    /// Hosts only.
    pub address: Option<String>,
    /// Hosts only.
    pub protocol: Option<Protocol>,
    pub side: Side,
    /// For items that exist on one side only at most the port forwards of a host.
    pub changes: Vec<Change>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DocDiff {
    pub folders: Vec<Item>,
    pub hosts: Vec<Item>,
    /// Categories of the default settings of the tree that differ.
    pub defaults: Vec<FieldPart>,
    pub trusted_local_only: usize,
    pub trusted_remote_only: usize,
    /// The program settings, or fields of the document that this version does not know.
    pub settings_differ: bool,
    /// The requirement of an additional factor when the file is opened differs (without details).
    pub mfa_differ: bool,
    /// The command snippets differ (without details).
    pub snippets_differ: bool,
}

impl DocDiff {
    pub fn is_empty(&self) -> bool {
        self.folders.is_empty()
            && self.hosts.is_empty()
            && self.defaults.is_empty()
            && self.trusted_local_only == 0
            && self.trusted_remote_only == 0
            && !self.settings_differ
            && !self.mfa_differ
            && !self.snippets_differ
    }
}

/// Path of folder names from the top level; resistant to a cycle in the data.
pub(crate) fn folder_path(tree: &Tree, folder: Option<Id>) -> String {
    let mut names = Vec::new();
    let mut seen = HashSet::new();
    let mut cur = folder;
    while let Some(id) = cur {
        if !seen.insert(id) {
            break;
        }
        let Some(f) = tree.folder(id) else { break };
        names.push(f.name.as_str());
        cur = f.parent;
    }
    names.reverse();
    names.join(" / ")
}

fn parts(a: &crate::Fields, b: &crate::Fields) -> impl Iterator<Item = Change> {
    differing(a, b)
        .into_iter()
        .map(|part| Change::Part { part })
}

/// A field that only a newer version of the program knows is shown as other settings: without it the
/// item would look the same on both sides.
fn note_unknown(changes: &mut Vec<Change>, l: &Unknown, r: &Unknown) {
    let options = Change::Part {
        part: FieldPart::Options,
    };
    if l != r && !changes.contains(&options) {
        changes.push(options);
    }
}

pub(crate) fn folder_changes(local: &Tree, l: &Folder, remote: &Tree, r: &Folder) -> Vec<Change> {
    let mut out = Vec::new();
    if l.name != r.name {
        out.push(Change::Name {
            local: l.name.clone(),
            remote: r.name.clone(),
        });
    }
    if l.parent != r.parent {
        out.push(Change::Location {
            local: folder_path(local, l.parent),
            remote: folder_path(remote, r.parent),
        });
    }
    if l.position != r.position {
        out.push(Change::Order);
    }
    out.extend(parts(&l.fields, &r.fields));
    note_unknown(&mut out, &l.unknown, &r.unknown);
    out
}

pub(crate) fn host_changes(local: &Tree, l: &Host, remote: &Tree, r: &Host) -> Vec<Change> {
    let mut out = Vec::new();
    if l.name != r.name {
        out.push(Change::Name {
            local: l.name.clone(),
            remote: r.name.clone(),
        });
    }
    if l.address != r.address {
        out.push(Change::Address {
            local: l.address.clone(),
            remote: r.address.clone(),
        });
    }
    if l.protocol != r.protocol {
        out.push(Change::Protocol {
            local: l.protocol,
            remote: r.protocol,
        });
    }
    if l.folder != r.folder {
        out.push(Change::Location {
            local: folder_path(local, l.folder),
            remote: folder_path(remote, r.folder),
        });
    }
    if l.favorite != r.favorite {
        out.push(Change::Favorite);
    }
    if l.notes != r.notes {
        out.push(Change::Notes);
    }
    if l.forwards != r.forwards {
        out.push(Change::Forwards {
            local: l.forwards.clone(),
            remote: r.forwards.clone(),
        });
    }
    if l.position != r.position {
        out.push(Change::Order);
    }
    out.extend(parts(&l.fields, &r.fields));
    note_unknown(&mut out, &l.unknown, &r.unknown);
    out
}

pub(crate) fn folder_item(tree: &Tree, f: &Folder, side: Side, changes: Vec<Change>) -> Item {
    Item {
        id: f.id,
        name: f.name.clone(),
        path: folder_path(tree, f.parent),
        address: None,
        protocol: None,
        side,
        changes,
    }
}

pub(crate) fn host_item(tree: &Tree, h: &Host, side: Side, mut changes: Vec<Change>) -> Item {
    if side != Side::Changed && !h.forwards.is_empty() {
        let (own, none) = (h.forwards.clone(), Vec::new());
        let (local, remote) = match side {
            Side::LocalOnly => (own, none),
            _ => (none, own),
        };
        changes.push(Change::Forwards { local, remote });
    }
    Item {
        id: h.id,
        name: h.name.clone(),
        path: folder_path(tree, h.folder),
        address: Some(h.address.clone()),
        protocol: Some(h.protocol),
        side,
        changes,
    }
}

fn sort(items: &mut [Item]) {
    items.sort_by_cached_key(|i| (i.path.to_lowercase(), i.name.to_lowercase(), i.id));
}

/// Differences between the local version and the version from the folder.
pub fn diff(local: &Document, remote: &Document) -> DocDiff {
    let (lt, rt) = (&local.tree, &remote.tree);

    let remote_folders: HashMap<Id, &Folder> = rt.folders.iter().map(|f| (f.id, f)).collect();
    let local_folder_ids: HashSet<Id> = lt.folders.iter().map(|f| f.id).collect();
    let mut folders = Vec::new();
    for l in &lt.folders {
        match remote_folders.get(&l.id) {
            None => folders.push(folder_item(lt, l, Side::LocalOnly, Vec::new())),
            Some(r) => {
                let changes = folder_changes(lt, l, rt, r);
                if !changes.is_empty() {
                    folders.push(folder_item(lt, l, Side::Changed, changes));
                }
            }
        }
    }
    for r in rt
        .folders
        .iter()
        .filter(|r| !local_folder_ids.contains(&r.id))
    {
        folders.push(folder_item(rt, r, Side::RemoteOnly, Vec::new()));
    }
    sort(&mut folders);

    let remote_hosts: HashMap<Id, &Host> = rt.hosts.iter().map(|h| (h.id, h)).collect();
    let local_host_ids: HashSet<Id> = lt.hosts.iter().map(|h| h.id).collect();
    let mut hosts = Vec::new();
    for l in &lt.hosts {
        match remote_hosts.get(&l.id) {
            None => hosts.push(host_item(lt, l, Side::LocalOnly, Vec::new())),
            Some(r) => {
                let changes = host_changes(lt, l, rt, r);
                if !changes.is_empty() {
                    hosts.push(host_item(lt, l, Side::Changed, changes));
                }
            }
        }
    }
    for r in rt.hosts.iter().filter(|r| !local_host_ids.contains(&r.id)) {
        hosts.push(host_item(rt, r, Side::RemoteOnly, Vec::new()));
    }
    sort(&mut hosts);

    // Sets instead of `contains` on the lists: both lists can hold thousands of keys.
    let local_keys: HashSet<&TrustedKey> = local.trusted_keys.iter().collect();
    let remote_keys: HashSet<&TrustedKey> = remote.trusted_keys.iter().collect();
    DocDiff {
        folders,
        hosts,
        defaults: differing(&lt.defaults, &rt.defaults),
        trusted_local_only: local
            .trusted_keys
            .iter()
            .filter(|k| !remote_keys.contains(k))
            .count(),
        trusted_remote_only: remote
            .trusted_keys
            .iter()
            .filter(|k| !local_keys.contains(k))
            .count(),
        settings_differ: local.settings != remote.settings || local.unknown != remote.unknown,
        mfa_differ: local.mfa != remote.mfa,
        snippets_differ: local.snippets != remote.snippets,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Fields, StoredKey, TrustedKey};

    struct Sample {
        doc: Document,
        company: Id,
        prod: Id,
        db: Id,
        web: Id,
    }

    fn sample() -> Sample {
        let mut doc = Document::default();
        let t = &mut doc.tree;
        let company = t.add_folder("Company", None).unwrap();
        let prod = t.add_folder("Production", Some(company)).unwrap();
        let db = t
            .add_host("db", "10.0.0.5", Protocol::Ssh, Some(prod))
            .unwrap();
        let web = t
            .add_host("web", "10.0.0.6", Protocol::Ssh, Some(prod))
            .unwrap();
        let h = t.hosts.iter_mut().find(|h| h.id == db).unwrap();
        h.fields.password = Some("old-pass".into());
        h.fields.username = Some("postgres".into());
        doc.trusted_keys.push(TrustedKey {
            protocol: Protocol::Ssh,
            host: "10.0.0.5".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:db".into(),
            via: None,
        });
        Sample {
            doc,
            company,
            prod,
            db,
            web,
        }
    }

    fn host_mut(doc: &mut Document, id: Id) -> &mut Host {
        doc.tree.hosts.iter_mut().find(|h| h.id == id).unwrap()
    }

    #[test]
    fn identical_documents_have_no_differences() {
        let s = sample();
        let d = diff(&s.doc, &s.doc.clone());
        assert!(d.is_empty());
        assert_eq!(d, DocDiff::default());
    }

    #[test]
    fn items_on_one_side_only() {
        let s = sample();
        let mut remote = s.doc.clone();
        // In the folder: a new folder with a host, and the host web removed.
        let test = remote.tree.add_folder("Test", Some(s.company)).unwrap();
        let new = remote
            .tree
            .add_host("new", "10.0.1.1", Protocol::Rdp, Some(test))
            .unwrap();
        remote.tree.remove_host(s.web).unwrap();
        let d = diff(&s.doc, &remote);
        assert_eq!(d.folders.len(), 1);
        assert_eq!(d.folders[0].side, Side::RemoteOnly);
        assert_eq!(
            (d.folders[0].name.as_str(), d.folders[0].path.as_str()),
            ("Test", "Company")
        );
        assert_eq!(d.hosts.len(), 2);
        let only_remote = d.hosts.iter().find(|h| h.id == new).unwrap();
        assert_eq!(only_remote.side, Side::RemoteOnly);
        assert_eq!(only_remote.path, "Company / Test");
        assert_eq!(only_remote.address.as_deref(), Some("10.0.1.1"));
        assert_eq!(only_remote.protocol, Some(Protocol::Rdp));
        assert!(only_remote.changes.is_empty());
        let only_local = d.hosts.iter().find(|h| h.id == s.web).unwrap();
        assert_eq!(only_local.side, Side::LocalOnly);
        assert_eq!(only_local.path, "Company / Production");
        // Swapping the sides only swaps the sides.
        let back = diff(&remote, &s.doc);
        assert_eq!(
            back.hosts.iter().find(|h| h.id == new).unwrap().side,
            Side::LocalOnly
        );
        assert_eq!(
            back.hosts.iter().find(|h| h.id == s.web).unwrap().side,
            Side::RemoteOnly
        );
    }

    #[test]
    fn changed_host_lists_each_kind_of_change_without_secret_values() {
        let s = sample();
        let mut remote = s.doc.clone();
        {
            let h = host_mut(&mut remote, s.db);
            h.name = "database".into();
            h.address = "10.0.0.50".into();
            h.protocol = Protocol::Rdp;
            h.folder = None;
            h.favorite = true;
            h.notes = "hidden note".into();
            h.forwards = vec![crate::forward::Forward {
                kind: crate::forward::ForwardKind::Dynamic,
                bind: "127.0.0.1".into(),
                port: 1080,
                host: String::new(),
                host_port: 0,
                enabled: true,
            }];
            h.position = Some(3);
            h.fields.password = Some("new-pass".into());
            h.fields.port = Some(3390);
            h.fields.ssh_login_command = Some("sudo -i".into());
            h.fields.ssh_key = Some(StoredKey {
                openssh: "KEYTEXT".into(),
                algorithm: "ssh-ed25519".into(),
                fingerprint: "SHA256:x".into(),
            });
        }
        let d = diff(&s.doc, &remote);
        assert!(d.folders.is_empty());
        assert_eq!(d.hosts.len(), 1);
        let item = &d.hosts[0];
        assert_eq!(item.side, Side::Changed);
        // The name, address and position of an entry are local.
        assert_eq!(
            (item.name.as_str(), item.path.as_str()),
            ("db", "Company / Production")
        );
        assert_eq!(
            item.changes,
            vec![
                Change::Name {
                    local: "db".into(),
                    remote: "database".into()
                },
                Change::Address {
                    local: "10.0.0.5".into(),
                    remote: "10.0.0.50".into()
                },
                Change::Protocol {
                    local: Protocol::Ssh,
                    remote: Protocol::Rdp
                },
                Change::Location {
                    local: "Company / Production".into(),
                    remote: String::new()
                },
                Change::Favorite,
                Change::Notes,
                Change::Forwards {
                    local: Vec::new(),
                    remote: remote.tree.hosts[0].forwards.clone()
                },
                Change::Order,
                Change::Part {
                    part: FieldPart::Passwords
                },
                Change::Part {
                    part: FieldPart::SshKeys
                },
                Change::Part {
                    part: FieldPart::Options
                },
                Change::Part {
                    part: FieldPart::LoginCommand
                },
            ]
        );
        // The result holds no value of a secret and no content of a note or command.
        let json = serde_json::to_string(&d).unwrap();
        for secret in [
            "old-pass",
            "new-pass",
            "KEYTEXT",
            "sudo -i",
            "hidden note",
            "postgres",
        ] {
            assert!(!json.contains(secret), "{secret} in the result: {json}");
        }
        assert!(
            json.contains(r#"{"kind":"part","part":"passwords"}"#),
            "{json}"
        );
        assert!(json.contains(r#""side":"changed""#), "{json}");
    }

    #[test]
    fn changed_folder_defaults_trusted_keys_and_settings() {
        let s = sample();
        let mut remote = s.doc.clone();
        {
            let f = remote
                .tree
                .folders
                .iter_mut()
                .find(|f| f.id == s.prod)
                .unwrap();
            f.name = "Prod".into();
            f.parent = None;
            f.fields.username = Some("admin".into());
        }
        remote.tree.defaults = Fields {
            port: Some(2222),
            ..Default::default()
        };
        remote.trusted_keys.clear();
        remote.trusted_keys.push(TrustedKey {
            protocol: Protocol::Rdp,
            host: "pc".into(),
            port: 3389,
            algorithm: "x509".into(),
            fingerprint: "SHA256:pc".into(),
            via: None,
        });
        remote.settings.theme = "light".into();
        let d = diff(&s.doc, &remote);
        assert_eq!(d.folders.len(), 1);
        assert_eq!(
            d.folders[0].changes,
            vec![
                Change::Name {
                    local: "Production".into(),
                    remote: "Prod".into()
                },
                Change::Location {
                    local: "Company".into(),
                    remote: String::new()
                },
                Change::Part {
                    part: FieldPart::Usernames
                },
            ]
        );
        // Moving a folder does not change the hosts in it (their folder is the same identifier).
        assert!(d.hosts.is_empty());
        assert_eq!(d.defaults, vec![FieldPart::Options]);
        assert_eq!((d.trusted_local_only, d.trusted_remote_only), (1, 1));
        assert!(d.settings_differ);
        assert!(!d.mfa_differ);
        assert!(!d.is_empty());
        // The requirement of an additional factor alone is a difference too, and its secret does
        // not reach the result.
        let mut with_totp = s.doc.clone();
        with_totp.mfa.totp = Some(crate::mfa::Totp::new(b"seed-value-12345678".to_vec(), &[]));
        let d = diff(&s.doc, &with_totp);
        assert!(d.mfa_differ && !d.is_empty());
        assert!(d.hosts.is_empty() && d.folders.is_empty());
        let json = serde_json::to_string(&d).unwrap();
        assert!(
            !json.contains("seed-value") && !json.contains("115"),
            "{json}"
        );
    }

    #[test]
    fn output_is_sorted_and_survives_folder_cycle() {
        let s = sample();
        let mut remote = s.doc.clone();
        for name in ["zebra", "Alpha", "beta"] {
            remote
                .tree
                .add_host(name, "x", Protocol::Ssh, None)
                .unwrap();
        }
        let d = diff(&s.doc, &remote);
        let names: Vec<&str> = d.hosts.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(names, ["Alpha", "beta", "zebra"]);
        // A cycle of folders in the data from the folder does not make the comparison loop.
        let mut cyc = s.doc.clone();
        cyc.tree
            .folders
            .iter_mut()
            .find(|f| f.id == s.company)
            .unwrap()
            .parent = Some(s.prod);
        let d = diff(&s.doc, &cyc);
        assert_eq!(d.folders.len(), 1);
        assert!(matches!(d.folders[0].changes[0], Change::Location { .. }));
    }

    #[test]
    fn fields_of_a_newer_version_are_a_difference() {
        let s = sample();
        let unknown = |text: &str| serde_json::from_str::<Unknown>(text).unwrap();
        let mut other = s.doc.clone();
        other.unknown = unknown(r#"{"later":1}"#);
        assert!(diff(&s.doc, &other).settings_differ);
        let options = vec![Change::Part {
            part: FieldPart::Options,
        }];
        let mut other = s.doc.clone();
        let host = other.tree.hosts.iter_mut().find(|h| h.id == s.db).unwrap();
        host.unknown = unknown(r#"{"later":1}"#);
        host.fields.unknown = unknown(r#"{"later":1}"#);
        let folder = other.tree.folders.iter_mut().find(|f| f.id == s.company);
        folder.unwrap().unknown = unknown(r#"{"later":1}"#);
        let d = diff(&s.doc, &other);
        assert_eq!((d.hosts.len(), d.folders.len()), (1, 1));
        assert_eq!(d.hosts[0].changes, options);
        assert_eq!(d.folders[0].changes, options);
    }
}
