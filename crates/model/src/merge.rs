//! Three-way merge of the document after a sync conflict: the local version and the version from
//! the folder are compared with the base, the version from the last synchronization.
//!
//! Items are matched by their identifiers: folders, hosts and command snippets by `id`, the
//! trusted keys by the protocol, host and port they belong to, and the default settings of the
//! tree, the program settings and the additional factor as single items. An item changed on one
//! side only takes that side; an item changed on both sides in different ways is a conflict that
//! the user resolves by choosing one of the two versions of that item. Removal is a change too: an
//! item removed on one side and changed on the other is a conflict. The place of a folder or host in
//! the custom order is joined apart from the rest of the item, because dragging one item numbers all
//! its siblings: a place changed on both sides takes the local one without a question.
//!
//! A merged tree must hold together. A folder or a host that one side removed and that the other
//! side still uses (a host or a subfolder inside the folder, a host as a bastion) is kept, in the
//! version of the side that still has it. A merge that would give a folder cycle or a new error in a
//! bastion chain, or that would turn off the one-time codes protecting the local file, is refused;
//! the user can still keep one whole version.
//!
//! Removing a folder also removes what is in it, and removing a host clears it as a bastion. When
//! the user resolves such a conflict by keeping the item, those effects of the removal are undone
//! with it (`undo_removals`), so a kept folder does not come back empty and a host does not
//! silently lose its bastion.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::diff::{self, Item, Side};
use crate::mfa::Mfa;
use crate::snippet::Snippet;
use crate::transfer::{FieldPart, differing};
use crate::{Document, Folder, Host, Id, Protocol, Tree, TrustedKey, Unknown};

/// Which version of a conflicting item wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Pick {
    Local,
    Remote,
}

/// What one side did with an item since the base.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Edit {
    Added,
    Changed,
    Removed,
}

/// Identifier of a merged item.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Key {
    Folder {
        id: Id,
    },
    Host {
        id: Id,
    },
    /// Default settings of the tree.
    Defaults,
    /// Program settings stored in the file.
    Settings,
    /// Trusted keys of one host and port on one way (`TrustedKey::via`); `host` in lower case.
    Trusted {
        protocol: Protocol,
        host: String,
        port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        via: Option<String>,
    },
    /// Additional factor required when the file is opened.
    Mfa,
    /// A command snippet.
    Snippet {
        id: Id,
    },
}

/// An item changed on both sides in different ways.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Conflict {
    pub key: Key,
    pub local: Edit,
    pub remote: Edit,
    /// Folders and hosts: name, place and the differences between the two versions, without the
    /// values of the inherited fields (as in `diff`). `side` is `LocalOnly` or `RemoteOnly` when
    /// one side removed the item.
    pub item: Option<Item>,
    /// Default settings of the tree: the categories in which the two versions differ.
    pub parts: Vec<FieldPart>,
    /// Snippets: the name, local version first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// What the merge does, shown to the user before it is applied.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Plan {
    pub conflicts: Vec<Conflict>,
    /// Items that take the local change.
    pub from_local: usize,
    /// Items that take the change from the folder.
    pub from_remote: usize,
    /// Folders and hosts kept although one side removed them, because the merged tree uses them.
    pub kept: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("{}", lang::tr!("choose a version for every item changed on both sides", "wybierz wersję każdego elementu zmienionego po obu stronach"))]
    Unresolved,
    #[error("{}", lang::tr!("the combined version would break the folder structure or a bastion chain; keep one whole version instead", "połączona wersja zepsułaby strukturę katalogów albo łańcuch bastionów; zachowaj zamiast tego jedną całą wersję"))]
    Broken,
    #[error("{}", lang::tr!("the combined version would turn off the one-time codes that protect the file on this computer; if they were turned off on purpose on another computer, turn them off here too and sync again", "połączona wersja wyłączyłaby kody jednorazowe, które chronią plik na tym komputerze; jeśli wyłączono je celowo na innym komputerze, wyłącz je także tutaj i zsynchronizuj ponownie"))]
    RemovesCodes,
    #[error("{}", lang::tr!("both versions change data that only a newer version of the program understands; keep one whole version or update the program", "obie wersje zmieniają dane, które rozumie dopiero nowsza wersja programu; zachowaj jedną całą wersję albo zaktualizuj program"))]
    Newer,
}

/// Result of one item: the chosen version and how it came about.
enum Outcome<T> {
    /// Both sides agree or none changed it.
    Same(Option<T>),
    Local(Option<T>),
    Remote(Option<T>),
    Conflict {
        local: Option<T>,
        remote: Option<T>,
    },
}

fn three<T: PartialEq + Clone>(b: Option<&T>, l: Option<&T>, r: Option<&T>) -> Outcome<T> {
    if l == r {
        Outcome::Same(l.cloned())
    } else if l == b {
        Outcome::Remote(r.cloned())
    } else if r == b {
        Outcome::Local(l.cloned())
    } else {
        Outcome::Conflict {
            local: l.cloned(),
            remote: r.cloned(),
        }
    }
}

/// A folder or a host as an item with a place among its siblings.
trait Placed: PartialEq + Clone {
    fn parent(&self) -> Option<Id>;
    fn position(&mut self) -> &mut Option<u32>;

    /// The item at another place.
    fn at(&self, position: Option<u32>) -> Self {
        let mut item = self.clone();
        *item.position() = position;
        item
    }
}

impl Placed for Folder {
    fn parent(&self) -> Option<Id> {
        self.parent
    }

    fn position(&mut self) -> &mut Option<u32> {
        &mut self.position
    }
}

impl Placed for Host {
    fn parent(&self) -> Option<Id> {
        self.folder
    }

    fn position(&mut self) -> &mut Option<u32> {
        &mut self.position
    }
}

/// `three` for an item that both sides have, with the place decided separately: the outcome has the
/// final place in every version it gives.
fn three_placed<T: Placed>(b: Option<&T>, l: Option<&T>, r: Option<&T>) -> Outcome<T> {
    let (Some(l), Some(r)) = (l, r) else {
        return three(b, l, r);
    };
    let place = |item: &T| *item.clone().position();
    let (pl, pr) = (place(l), place(r));
    if pl == pr {
        return three(b.map(|b| b.at(pl)).as_ref(), Some(l), Some(r));
    }
    let Some(b) = b else {
        // Without a common version nobody can tell who moved it: the local place wins, unless only
        // the other side has one.
        if l.parent() != r.parent() {
            return three(None, Some(l), Some(r));
        }
        let p = pl.or(pr);
        return match three(None, Some(&l.at(p)), Some(&r.at(p))) {
            Outcome::Same(item) if pl.is_none() => Outcome::Remote(item),
            Outcome::Same(item) => Outcome::Local(item),
            out => out,
        };
    };
    let pb = place(b);
    let remote_place = if l.parent() == r.parent() {
        pl == pb
    } else {
        // Moved to another folder on one side: the place belongs to that folder.
        l.parent() == b.parent()
    };
    let p = if remote_place { pr } else { pl };
    match three(Some(&b.at(p)), Some(&l.at(p)), Some(&r.at(p))) {
        // The place is the only difference.
        Outcome::Same(item) if remote_place => Outcome::Remote(item),
        Outcome::Same(item) => Outcome::Local(item),
        out => out,
    }
}

/// `three` for the additional factor. A backup code used on either side is used up, so when only the
/// lists of the unused codes differ, the codes that both sides still have stay and nothing is asked:
/// taking one whole side would bring back a code used on the other.
fn three_mfa(b: &Mfa, l: &Mfa, r: &Mfa) -> Outcome<Mfa> {
    let out = three(Some(b), Some(l), Some(r));
    if let (Outcome::Conflict { .. }, Some(lt), Some(rt)) = (&out, &l.totp, &r.totp)
        && lt.secret == rt.secret
    {
        let mut both = l.clone();
        if let Some(t) = &mut both.totp {
            t.recovery.retain(|code| rt.recovery.contains(code));
        }
        return Outcome::Local(Some(both));
    }
    out
}

/// The differences that a choice between the versions of an item decides about.
fn chosen(mut changes: Vec<diff::Change>) -> Vec<diff::Change> {
    changes.retain(|c| *c != diff::Change::Order);
    changes
}

fn edit<T>(b: Option<&T>, side: Option<&T>) -> Edit {
    match (b, side) {
        (None, _) => Edit::Added,
        (Some(_), None) => Edit::Removed,
        (Some(_), Some(_)) => Edit::Changed,
    }
}

/// The merge in progress: counters, conflicts and the choices.
struct Merger<'a> {
    picks: &'a HashMap<Key, Pick>,
    plan: Plan,
    unresolved: bool,
}

impl Merger<'_> {
    /// Takes the result of one item. A conflict without a choice takes the local version, so that
    /// the plan can be computed before the user decides; `unresolved` remembers it.
    fn take<T>(
        &mut self,
        out: Outcome<T>,
        key: Key,
        conflict: impl FnOnce(&Option<T>, &Option<T>) -> Conflict,
    ) -> Option<T> {
        match out {
            Outcome::Same(v) => v,
            Outcome::Local(v) => {
                self.plan.from_local += 1;
                v
            }
            Outcome::Remote(v) => {
                self.plan.from_remote += 1;
                v
            }
            Outcome::Conflict { local, remote } => {
                self.plan.conflicts.push(conflict(&local, &remote));
                match self.picks.get(&key) {
                    Some(Pick::Remote) => remote,
                    Some(Pick::Local) => local,
                    None => {
                        self.unresolved = true;
                        local
                    }
                }
            }
        }
    }
}

/// Identifiers in the order of the local version, then the remote one.
fn ids(local: impl Iterator<Item = Id>, remote: impl Iterator<Item = Id>) -> Vec<Id> {
    let mut seen = HashSet::new();
    local.chain(remote).filter(|id| seen.insert(*id)).collect()
}

fn by_id<T>(items: &[T], id: impl Fn(&T) -> Id) -> HashMap<Id, &T> {
    items.iter().map(|t| (id(t), t)).collect()
}

type TrustKey = (Protocol, String, u16, Option<String>);

/// Trusted keys grouped by host, port and way, each group sorted; with the order of the first
/// appearance of the groups.
fn trust_groups(keys: &[TrustedKey]) -> (Vec<TrustKey>, HashMap<TrustKey, Vec<TrustedKey>>) {
    let mut order = Vec::new();
    let mut groups: HashMap<TrustKey, Vec<TrustedKey>> = HashMap::new();
    for k in keys {
        let g = (
            k.protocol,
            k.host.to_ascii_lowercase(),
            k.port,
            k.via.clone(),
        );
        let entry = groups.entry(g.clone()).or_default();
        if entry.is_empty() {
            order.push(g);
        }
        entry.push(k.clone());
    }
    for g in groups.values_mut() {
        g.sort_by(|a, b| {
            (&a.algorithm, &a.fingerprint, &a.host).cmp(&(&b.algorithm, &b.fingerprint, &b.host))
        });
    }
    (order, groups)
}

fn conflict_item(
    item: impl Fn(&Tree, Side, Vec<diff::Change>) -> Option<Item>,
    local: &Document,
    remote: &Document,
    changes: impl FnOnce() -> Vec<diff::Change>,
    has_local: bool,
    has_remote: bool,
) -> Option<Item> {
    match (has_local, has_remote) {
        (true, true) => item(&local.tree, Side::Changed, changes()),
        (true, false) => item(&local.tree, Side::LocalOnly, Vec::new()),
        (false, true) => item(&remote.tree, Side::RemoteOnly, Vec::new()),
        (false, false) => None,
    }
}

/// Computes the merge with the given choices. A conflict without a choice takes the local version
/// and is reported in `Plan::conflicts` (it always is, chosen or not).
fn run(
    base: &Document,
    local: &Document,
    remote: &Document,
    picks: &HashMap<Key, Pick>,
) -> (Document, Plan, bool) {
    let mut m = Merger {
        picks,
        plan: Plan::default(),
        unresolved: false,
    };
    let (bt, lt, rt) = (&base.tree, &local.tree, &remote.tree);

    let (bf, lf, rf) = (
        by_id(&bt.folders, |f| f.id),
        by_id(&lt.folders, |f| f.id),
        by_id(&rt.folders, |f| f.id),
    );
    let mut folders: Vec<Folder> = Vec::new();
    for id in ids(
        lt.folders.iter().map(|f| f.id),
        rt.folders
            .iter()
            .map(|f| f.id)
            .chain(bt.folders.iter().map(|f| f.id)),
    ) {
        let (b, l, r) = (
            bf.get(&id).copied(),
            lf.get(&id).copied(),
            rf.get(&id).copied(),
        );
        let out = three_placed(b, l, r);
        let got = m.take(out, Key::Folder { id }, |_, _| Conflict {
            key: Key::Folder { id },
            local: edit(b, l),
            remote: edit(b, r),
            item: conflict_item(
                |tree, side, changes| {
                    let f = tree.folder(id)?;
                    Some(diff::folder_item(tree, f, side, changes))
                },
                local,
                remote,
                || {
                    chosen(diff::folder_changes(
                        lt,
                        l.expect("local"),
                        rt,
                        r.expect("remote"),
                    ))
                },
                l.is_some(),
                r.is_some(),
            ),
            parts: Vec::new(),
            name: None,
        });
        folders.extend(got);
    }

    let (bh, lh, rh) = (
        by_id(&bt.hosts, |h| h.id),
        by_id(&lt.hosts, |h| h.id),
        by_id(&rt.hosts, |h| h.id),
    );
    let mut hosts: Vec<Host> = Vec::new();
    for id in ids(
        lt.hosts.iter().map(|h| h.id),
        rt.hosts
            .iter()
            .map(|h| h.id)
            .chain(bt.hosts.iter().map(|h| h.id)),
    ) {
        let (b, l, r) = (
            bh.get(&id).copied(),
            lh.get(&id).copied(),
            rh.get(&id).copied(),
        );
        let out = three_placed(b, l, r);
        let got = m.take(out, Key::Host { id }, |_, _| Conflict {
            key: Key::Host { id },
            local: edit(b, l),
            remote: edit(b, r),
            item: conflict_item(
                |tree, side, changes| {
                    let h = tree.host(id)?;
                    Some(diff::host_item(tree, h, side, changes))
                },
                local,
                remote,
                || {
                    chosen(diff::host_changes(
                        lt,
                        l.expect("local"),
                        rt,
                        r.expect("remote"),
                    ))
                },
                l.is_some(),
                r.is_some(),
            ),
            parts: Vec::new(),
            name: None,
        });
        hosts.extend(got);
    }

    let defaults = m
        .take(
            three(Some(&bt.defaults), Some(&lt.defaults), Some(&rt.defaults)),
            Key::Defaults,
            |_, _| Conflict {
                key: Key::Defaults,
                local: Edit::Changed,
                remote: Edit::Changed,
                item: None,
                parts: differing(&lt.defaults, &rt.defaults),
                name: None,
            },
        )
        .unwrap_or_default();

    let settings = m
        .take(
            three(
                Some(&base.settings),
                Some(&local.settings),
                Some(&remote.settings),
            ),
            Key::Settings,
            |_, _| Conflict {
                key: Key::Settings,
                local: Edit::Changed,
                remote: Edit::Changed,
                item: None,
                parts: Vec::new(),
                name: None,
            },
        )
        .unwrap_or_default();

    let (_, bk) = trust_groups(&base.trusted_keys);
    let (lorder, lk) = trust_groups(&local.trusted_keys);
    let (rorder, rk) = trust_groups(&remote.trusted_keys);
    let (border, _) = trust_groups(&base.trusted_keys);
    let mut seen = HashSet::new();
    let mut trusted_keys = Vec::new();
    for g in lorder.into_iter().chain(rorder).chain(border) {
        if !seen.insert(g.clone()) {
            continue;
        }
        let (b, l, r) = (bk.get(&g), lk.get(&g), rk.get(&g));
        let key = Key::Trusted {
            protocol: g.0,
            host: g.1.clone(),
            port: g.2,
            via: g.3.clone(),
        };
        let got = m.take(three(b, l, r), key.clone(), |_, _| Conflict {
            key,
            local: edit(b, l),
            remote: edit(b, r),
            item: None,
            parts: Vec::new(),
            name: None,
        });
        trusted_keys.extend(got.into_iter().flatten());
    }

    let mfa = m
        .take(
            three_mfa(&base.mfa, &local.mfa, &remote.mfa),
            Key::Mfa,
            |_, _| Conflict {
                key: Key::Mfa,
                local: Edit::Changed,
                remote: Edit::Changed,
                item: None,
                parts: Vec::new(),
                name: None,
            },
        )
        .unwrap_or_default();

    let (bs, ls, rs) = (
        by_id(&base.snippets, |s| s.id),
        by_id(&local.snippets, |s| s.id),
        by_id(&remote.snippets, |s| s.id),
    );
    let mut snippets: Vec<Snippet> = Vec::new();
    for id in ids(
        local.snippets.iter().map(|s| s.id),
        remote
            .snippets
            .iter()
            .map(|s| s.id)
            .chain(base.snippets.iter().map(|s| s.id)),
    ) {
        let (b, l, r) = (
            bs.get(&id).copied(),
            ls.get(&id).copied(),
            rs.get(&id).copied(),
        );
        let got = m.take(three(b, l, r), Key::Snippet { id }, |_, _| Conflict {
            key: Key::Snippet { id },
            local: edit(b, l),
            remote: edit(b, r),
            item: None,
            parts: Vec::new(),
            name: l.or(r).or(b).map(|s| s.name.clone()),
        });
        snippets.extend(got);
    }

    let mut doc = Document {
        tree: Tree {
            defaults,
            folders,
            hosts,
        },
        trusted_keys,
        settings,
        mfa,
        snippets,
        // The caller knows the two files, so it fills this in (`Lineage::absorb`).
        lineage: Default::default(),
        // `check` refuses the ones that cannot be joined.
        unknown: Unknown::merge(&base.unknown, &local.unknown, &remote.unknown).unwrap_or_default(),
    };
    m.plan.kept = keep_used(&mut doc.tree, lt, rt);
    m.plan.conflicts.sort_by_cached_key(|c| match &c.item {
        Some(i) => (0, i.path.to_lowercase(), i.name.to_lowercase()),
        None => (1, String::new(), String::new()),
    });
    (doc, m.plan, m.unresolved)
}

/// Brings back the folders and hosts that the merged tree uses (a parent folder, the folder of a
/// host, a bastion) but that one side removed, in the version of the local side, or else of the
/// remote one. Returns how many came back. A reference that neither side can satisfy (damage from
/// before the merge) stays as it is.
fn keep_used(tree: &mut Tree, local: &Tree, remote: &Tree) -> usize {
    let mut kept = 0;
    let mut tried: HashSet<Id> = HashSet::new();
    loop {
        let folder_ids: HashSet<Id> = tree.folders.iter().map(|f| f.id).collect();
        let host_ids: HashSet<Id> = tree.hosts.iter().map(|h| h.id).collect();
        let mut folders: Vec<Id> = tree
            .folders
            .iter()
            .filter_map(|f| f.parent)
            .chain(tree.hosts.iter().filter_map(|h| h.folder))
            .filter(|id| !folder_ids.contains(id) && tried.insert(*id))
            .collect();
        let mut hosts: Vec<Id> = std::iter::once(&tree.defaults)
            .chain(tree.folders.iter().map(|f| &f.fields))
            .chain(tree.hosts.iter().map(|h| &h.fields))
            .filter_map(|f| f.jump_host)
            .filter(|id| !host_ids.contains(id) && tried.insert(*id))
            .collect();
        if folders.is_empty() && hosts.is_empty() {
            return kept;
        }
        folders.sort();
        folders.dedup();
        hosts.sort();
        hosts.dedup();
        for id in folders {
            if let Some(f) = local.folder(id).or_else(|| remote.folder(id)) {
                tree.folders.push(f.clone());
                kept += 1;
            }
        }
        for id in hosts {
            if let Some(h) = local.host(id).or_else(|| remote.host(id)) {
                tree.hosts.push(h.clone());
                kept += 1;
            }
        }
    }
}

fn has_folder_cycle(tree: &Tree) -> bool {
    let parent: HashMap<Id, Option<Id>> = tree.folders.iter().map(|f| (f.id, f.parent)).collect();
    tree.folders.iter().any(|f| {
        let mut seen = HashSet::from([f.id]);
        let mut cur = f.parent;
        while let Some(id) = cur {
            if !seen.insert(id) {
                return true;
            }
            cur = parent.get(&id).copied().flatten();
        }
        false
    })
}

/// Whether the merged tree has an error in a bastion chain that neither side had for that host.
fn new_jump_error(merged: &Tree, local: &Tree, remote: &Tree) -> bool {
    let (l, r) = (local.jump_results(), remote.jump_results());
    let fine = |results: &HashMap<Id, crate::Result<()>>, id: &Id| {
        results.get(id).is_none_or(|res| res.is_ok())
    };
    merged
        .jump_results()
        .iter()
        .any(|(id, res)| res.is_err() && fine(&l, id) && fine(&r, id))
}

fn check(
    merged: &Document,
    base: &Document,
    local: &Document,
    remote: &Document,
) -> Result<(), Error> {
    if Unknown::merge(&base.unknown, &local.unknown, &remote.unknown).is_none() {
        return Err(Error::Newer);
    }
    if has_folder_cycle(&merged.tree) || new_jump_error(&merged.tree, &local.tree, &remote.tree) {
        return Err(Error::Broken);
    }
    if !local.mfa.is_empty() && merged.mfa.is_empty() {
        return Err(Error::RemovesCodes);
    }
    Ok(())
}

/// What the merge would do. Without conflicts the merged version is checked right away, so that a
/// refusal shows before the user asks for the merge; with conflicts the check depends on the
/// choices and comes with `apply`.
pub fn plan(base: &Document, local: &Document, remote: &Document) -> Result<Plan, Error> {
    let (doc, plan, _) = run(base, local, remote, &HashMap::new());
    if plan.conflicts.is_empty() {
        check(&doc, base, local, remote)?;
    }
    Ok(plan)
}

/// For every folder or host that one side removed and the user keeps: brings back, on the side
/// that removed it, what went away together with it (the content of the folder, the item as a
/// bastion), in the version of the other side. An item with its own choice is left to that choice.
fn undo_removals(base: &Tree, local: &mut Tree, remote: &mut Tree, picks: &HashMap<Key, Pick>) {
    for (key, pick) in picks {
        let (keeper, remover, other) = match pick {
            Pick::Local => (&*local, &mut *remote, Pick::Remote),
            Pick::Remote => (&*remote, &mut *local, Pick::Local),
        };
        let mut folders: HashSet<Id> = HashSet::new();
        let mut hosts: HashSet<Id> = HashSet::new();
        match key {
            Key::Folder { id } if keeper.folder(*id).is_some() && remover.folder(*id).is_none() => {
                folders.insert(*id);
                // The whole subtree as it was before the removal.
                loop {
                    let more: Vec<Id> = base
                        .folders
                        .iter()
                        .filter(|f| f.parent.is_some_and(|p| folders.contains(&p)))
                        .map(|f| f.id)
                        .filter(|id| !folders.contains(id))
                        .collect();
                    if more.is_empty() {
                        break;
                    }
                    folders.extend(more);
                }
                hosts.extend(
                    base.hosts
                        .iter()
                        .filter(|h| h.folder.is_some_and(|f| folders.contains(&f)))
                        .map(|h| h.id),
                );
            }
            Key::Host { id } if keeper.host(*id).is_some() && remover.host(*id).is_none() => {
                hosts.insert(*id);
            }
            _ => continue,
        }
        folders.retain(|id| {
            remover.folder(*id).is_none() && picks.get(&Key::Folder { id: *id }) != Some(&other)
        });
        hosts.retain(|id| {
            remover.host(*id).is_none() && picks.get(&Key::Host { id: *id }) != Some(&other)
        });
        remover.folders.extend(
            keeper
                .folders
                .iter()
                .filter(|f| folders.contains(&f.id))
                .cloned(),
        );
        remover.hosts.extend(
            keeper
                .hosts
                .iter()
                .filter(|h| hosts.contains(&h.id))
                .cloned(),
        );
        let lost =
            |now: Option<Id>, was: Option<Id>| was.filter(|id| now.is_none() && hosts.contains(id));
        if let Some(id) = lost(remover.defaults.jump_host, base.defaults.jump_host) {
            remover.defaults.jump_host = Some(id);
        }
        for f in &mut remover.folders {
            let was = base.folder(f.id).and_then(|b| b.fields.jump_host);
            if let Some(id) = lost(f.fields.jump_host, was) {
                f.fields.jump_host = Some(id);
            }
        }
        for h in &mut remover.hosts {
            let was = base.host(h.id).and_then(|b| b.fields.jump_host);
            if let Some(id) = lost(h.fields.jump_host, was) {
                h.fields.jump_host = Some(id);
            }
        }
    }
}

/// The merged document with the user's choices; every conflict needs a choice.
pub fn apply(
    base: &Document,
    local: &Document,
    remote: &Document,
    picks: &HashMap<Key, Pick>,
) -> Result<Document, Error> {
    let (mut local, mut remote) = (local.clone(), remote.clone());
    undo_removals(&base.tree, &mut local.tree, &mut remote.tree, picks);
    let (local, remote) = (&local, &remote);
    let (doc, _, unresolved) = run(base, local, remote, picks);
    if unresolved {
        return Err(Error::Unresolved);
    }
    check(&doc, base, local, remote)?;
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mfa::Totp;

    struct Sample {
        doc: Document,
        office: Id,
        db: Id,
        web: Id,
    }

    fn sample() -> Sample {
        let mut doc = Document::default();
        let t = &mut doc.tree;
        let office = t.add_folder("Office", None).unwrap();
        let db = t
            .add_host("db", "10.0.0.5", Protocol::Ssh, Some(office))
            .unwrap();
        let web = t
            .add_host("web", "10.0.0.6", Protocol::Ssh, Some(office))
            .unwrap();
        doc.trusted_keys.push(TrustedKey {
            protocol: Protocol::Ssh,
            host: "10.0.0.5".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:one".into(),
            via: None,
        });
        Sample {
            doc,
            office,
            db,
            web,
        }
    }

    fn host(doc: &mut Document, id: Id) -> &mut Host {
        doc.tree.hosts.iter_mut().find(|h| h.id == id).unwrap()
    }

    fn none() -> HashMap<Key, Pick> {
        HashMap::new()
    }

    #[test]
    fn the_custom_order_does_not_conflict_with_other_changes() {
        let mut s = sample();
        let mail = s
            .doc
            .tree
            .add_host("mail", "10.0.0.7", Protocol::Ssh, Some(s.office))
            .unwrap();
        let mut local = s.doc.clone();
        let mut remote = s.doc.clone();
        // Dragging one host here numbers all three; there two of them change.
        local
            .tree
            .order_hosts(Some(s.office), &[s.web, s.db, mail])
            .unwrap();
        host(&mut remote, s.db).fields.password = Some("new-word".into());
        host(&mut remote, mail).name = "post".into();
        for (l, r) in [(&local, &remote), (&remote, &local)] {
            let p = plan(&s.doc, l, r).unwrap();
            assert!(p.conflicts.is_empty(), "{p:?}");
            assert_eq!(p.from_local + p.from_remote, 3);
            let mut got = apply(&s.doc, l, r, &none()).unwrap();
            assert_eq!(host(&mut got, s.web).position, Some(0));
            assert_eq!(host(&mut got, s.db).position, Some(1));
            assert_eq!(
                host(&mut got, s.db).fields.password.as_deref(),
                Some("new-word")
            );
            let post = host(&mut got, mail).clone();
            assert_eq!((post.name.as_str(), post.position), ("post", Some(2)));
        }
        // Ordered on both sides: the local order, no question.
        remote
            .tree
            .order_hosts(Some(s.office), &[mail, s.db, s.web])
            .unwrap();
        assert!(plan(&s.doc, &local, &remote).unwrap().conflicts.is_empty());
        let mut got = apply(&s.doc, &local, &remote, &none()).unwrap();
        assert_eq!(host(&mut got, s.web).position, Some(0));
        // A host moved to another folder takes its place there.
        remote.tree.move_host(s.web, None).unwrap();
        let mut got = apply(&s.doc, &local, &remote, &none()).unwrap();
        let web = host(&mut got, s.web);
        assert_eq!((web.folder, web.position), (None, None));
        // A real conflict does not name the order as something to choose.
        host(&mut local, s.db).fields.password = Some("another".into());
        let p = plan(&s.doc, &local, &remote).unwrap();
        assert_eq!(p.conflicts.len(), 1);
        let item = p.conflicts[0].item.as_ref().unwrap();
        assert!(!item.changes.contains(&diff::Change::Order));
    }

    #[test]
    fn the_order_is_not_asked_about_without_a_common_version_either() {
        let empty = Document::default();
        let mut s = sample();
        let mail = s
            .doc
            .tree
            .add_host("mail", "10.0.0.7", Protocol::Ssh, Some(s.office))
            .unwrap();
        let unordered = s.doc.clone();
        let mut local = s.doc.clone();
        local
            .tree
            .order_hosts(Some(s.office), &[s.web, s.db, mail])
            .unwrap();
        // Only one side has an order: it stays, whichever side it is.
        for (l, r) in [(&local, &unordered), (&unordered, &local)] {
            assert_eq!(plan(&empty, l, r).unwrap().conflicts, []);
            let mut got = apply(&empty, l, r, &none()).unwrap();
            assert_eq!(host(&mut got, s.web).position, Some(0));
            assert_eq!(host(&mut got, mail).position, Some(2));
        }
        // Both have one: the local order.
        let mut remote = unordered.clone();
        remote
            .tree
            .order_hosts(Some(s.office), &[mail, s.db, s.web])
            .unwrap();
        assert_eq!(plan(&empty, &local, &remote).unwrap().conflicts, []);
        let mut got = apply(&empty, &local, &remote, &none()).unwrap();
        assert_eq!(host(&mut got, s.web).position, Some(0));
        // Another difference is still asked about, and either version keeps the local place.
        host(&mut remote, s.web).name = "www".into();
        assert_eq!(plan(&empty, &local, &remote).unwrap().conflicts.len(), 1);
        let picks = HashMap::from([(Key::Host { id: s.web }, Pick::Remote)]);
        let mut got = apply(&empty, &local, &remote, &picks).unwrap();
        let web = host(&mut got, s.web);
        assert_eq!((web.name.as_str(), web.position), ("www", Some(0)));
    }

    #[test]
    fn a_backup_code_used_on_either_side_stays_used() {
        let texts = ["AAAAA-BBBBB", "CCCCC-DDDDD", "EEEEE-FFFFF"].map(String::from);
        let mut base = sample().doc;
        base.mfa.totp = Some(Totp::new(vec![7; crate::mfa::SECRET_LEN], &texts));
        let mut local = base.clone();
        let mut remote = base.clone();
        let totp = |d: &mut Document| d.mfa.totp.clone().unwrap();
        assert!(local.mfa.totp.as_mut().unwrap().use_recovery(&texts[0]));
        assert!(remote.mfa.totp.as_mut().unwrap().use_recovery(&texts[1]));
        for base in [&base, &Document::default()] {
            assert!(
                !plan(base, &local, &remote)
                    .unwrap()
                    .conflicts
                    .iter()
                    .any(|c| c.key == Key::Mfa)
            );
        }
        let mut got = apply(&base, &local, &remote, &none()).unwrap();
        let left = texts.map(|t| totp(&mut got).has_recovery(&t));
        assert_eq!(left, [false, false, true]);
        // Another secret is still a choice.
        remote.mfa.totp = Some(Totp::new(vec![8; crate::mfa::SECRET_LEN], &[]));
        assert_eq!(plan(&base, &local, &remote).unwrap().conflicts.len(), 1);
    }

    #[test]
    fn fields_of_a_newer_version_are_joined_or_refused() {
        let unknown = |text: &str| serde_json::from_str::<Unknown>(text).unwrap();
        let s = sample();
        let mut local = s.doc.clone();
        let mut remote = s.doc.clone();
        remote.unknown = unknown(r#"{"later":1}"#);
        host(&mut local, s.db).name = "database".into();
        let got = apply(&s.doc, &local, &remote, &none()).unwrap();
        assert_eq!(got.unknown, remote.unknown);
        local.unknown = unknown(r#"{"later":2}"#);
        assert_eq!(plan(&s.doc, &local, &remote), Err(Error::Newer));
        // In an item they are a difference like any other.
        local.unknown = remote.unknown.clone();
        host(&mut local, s.db).fields.unknown = unknown(r#"{"later":1}"#);
        host(&mut remote, s.db).fields.unknown = unknown(r#"{"later":2}"#);
        let p = plan(&s.doc, &local, &remote).unwrap();
        assert_eq!(p.conflicts.len(), 1);
    }

    #[test]
    fn changes_on_different_items_combine_without_conflicts() {
        let s = sample();
        let mut local = s.doc.clone();
        let mut remote = s.doc.clone();
        host(&mut local, s.db).name = "database".into();
        host(&mut remote, s.web).address = "10.0.0.60".into();
        let added = remote
            .tree
            .add_host("mail", "10.0.0.7", Protocol::Ssh, None)
            .unwrap();
        local.settings.terminal_font_size = 15;

        let p = plan(&s.doc, &local, &remote).unwrap();
        assert!(p.conflicts.is_empty());
        assert_eq!((p.from_local, p.from_remote, p.kept), (2, 2, 0));
        let doc = apply(&s.doc, &local, &remote, &none()).unwrap();
        assert_eq!(doc.tree.host(s.db).unwrap().name, "database");
        assert_eq!(doc.tree.host(s.web).unwrap().address, "10.0.0.60");
        assert!(doc.tree.host(added).is_some());
        assert_eq!(doc.settings.terminal_font_size, 15);
        // The local order first, the new item after it.
        let order: Vec<Id> = doc.tree.hosts.iter().map(|h| h.id).collect();
        assert_eq!(order, vec![s.db, s.web, added]);
    }

    #[test]
    fn snippets_merge_one_by_one() {
        let mut base = sample().doc;
        let kept = base.save_snippet(None, "uptime", "uptime", true).unwrap();
        let both = base
            .save_snippet(None, "load", "cat /proc/loadavg", true)
            .unwrap();
        let mut local = base.clone();
        let mut remote = base.clone();
        let added = local.save_snippet(None, "df", "df -h", true).unwrap();
        remote.remove_snippet(kept).unwrap();
        local
            .save_snippet(Some(both), "load", "uptime", true)
            .unwrap();
        remote
            .save_snippet(Some(both), "load average", "w", false)
            .unwrap();

        let p = plan(&base, &local, &remote).unwrap();
        assert_eq!(p.conflicts.len(), 1);
        let c = &p.conflicts[0];
        assert_eq!(c.key, Key::Snippet { id: both });
        assert_eq!(c.name.as_deref(), Some("load"));
        assert_eq!((c.local, c.remote), (Edit::Changed, Edit::Changed));
        // The removal and the added snippet.
        assert_eq!((p.from_local, p.from_remote), (1, 1));

        let picks = HashMap::from([(Key::Snippet { id: both }, Pick::Remote)]);
        let doc = apply(&base, &local, &remote, &picks).unwrap();
        let names: Vec<&str> = doc.snippets.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["load average", "df"]);
        assert!(doc.snippets.iter().all(|s| s.id != kept));
        assert!(doc.snippets.iter().any(|s| s.id == added));
        assert_eq!(
            apply(&base, &local, &remote, &none()),
            Err(Error::Unresolved)
        );
    }

    #[test]
    fn the_same_change_on_both_sides_is_not_a_conflict() {
        let s = sample();
        let mut local = s.doc.clone();
        host(&mut local, s.db).notes = "backup at 2:00".into();
        let remote = local.clone();
        let p = plan(&s.doc, &local, &remote).unwrap();
        assert_eq!(p, Plan::default());
        assert_eq!(apply(&s.doc, &local, &remote, &none()).unwrap(), local);
    }

    #[test]
    fn removal_on_one_side_wins_over_no_change() {
        let s = sample();
        let local = s.doc.clone();
        let mut remote = s.doc.clone();
        remote.tree.remove_host(s.web).unwrap();
        remote.trusted_keys.clear();
        let doc = apply(&s.doc, &local, &remote, &none()).unwrap();
        assert!(doc.tree.host(s.web).is_none());
        assert!(doc.trusted_keys.is_empty());
    }

    #[test]
    fn both_sides_changing_one_host_is_a_conflict_resolved_by_the_choice() {
        let s = sample();
        let mut local = s.doc.clone();
        let mut remote = s.doc.clone();
        host(&mut local, s.db).name = "db-local".into();
        host(&mut remote, s.db).name = "db-remote".into();
        host(&mut remote, s.db).fields.username = Some("postgres".into());

        let p = plan(&s.doc, &local, &remote).unwrap();
        assert_eq!(p.conflicts.len(), 1);
        let c = &p.conflicts[0];
        assert_eq!(c.key, Key::Host { id: s.db });
        assert_eq!((c.local, c.remote), (Edit::Changed, Edit::Changed));
        let item = c.item.as_ref().unwrap();
        assert_eq!(item.side, Side::Changed);
        assert!(item.changes.contains(&diff::Change::Name {
            local: "db-local".into(),
            remote: "db-remote".into()
        }));
        assert!(item.changes.contains(&diff::Change::Part {
            part: FieldPart::Usernames
        }));

        assert_eq!(
            apply(&s.doc, &local, &remote, &none()),
            Err(Error::Unresolved)
        );
        let picks = HashMap::from([(Key::Host { id: s.db }, Pick::Remote)]);
        let doc = apply(&s.doc, &local, &remote, &picks).unwrap();
        assert_eq!(doc.tree.host(s.db).unwrap().name, "db-remote");
        let picks = HashMap::from([(Key::Host { id: s.db }, Pick::Local)]);
        let doc = apply(&s.doc, &local, &remote, &picks).unwrap();
        assert_eq!(doc.tree.host(s.db).unwrap().name, "db-local");
    }

    #[test]
    fn removal_against_a_change_is_a_conflict() {
        let s = sample();
        let mut local = s.doc.clone();
        let mut remote = s.doc.clone();
        local.tree.remove_host(s.web).unwrap();
        host(&mut remote, s.web).favorite = true;
        let p = plan(&s.doc, &local, &remote).unwrap();
        assert_eq!(p.conflicts.len(), 1);
        let c = &p.conflicts[0];
        assert_eq!((c.local, c.remote), (Edit::Removed, Edit::Changed));
        assert_eq!(c.item.as_ref().unwrap().side, Side::RemoteOnly);
        let keep = HashMap::from([(Key::Host { id: s.web }, Pick::Remote)]);
        assert!(
            apply(&s.doc, &local, &remote, &keep)
                .unwrap()
                .tree
                .host(s.web)
                .unwrap()
                .favorite
        );
        let drop = HashMap::from([(Key::Host { id: s.web }, Pick::Local)]);
        assert!(
            apply(&s.doc, &local, &remote, &drop)
                .unwrap()
                .tree
                .host(s.web)
                .is_none()
        );
    }

    #[test]
    fn keeping_a_removed_folder_keeps_its_content() {
        let mut s = sample();
        let sub = s.doc.tree.add_folder("Sub", Some(s.office)).unwrap();
        let deep = s
            .doc
            .tree
            .add_host("deep", "10.0.0.8", Protocol::Ssh, Some(sub))
            .unwrap();
        let mut local = s.doc.clone();
        let mut remote = s.doc.clone();
        local
            .tree
            .folders
            .iter_mut()
            .find(|f| f.id == s.office)
            .unwrap()
            .name = "Head office".into();
        host(&mut local, s.web).favorite = true;
        remote.tree.remove_folder(s.office).unwrap();

        let p = plan(&s.doc, &local, &remote).unwrap();
        assert_eq!(p.conflicts.len(), 2, "the folder and the changed host");
        // The folder stays with everything in it, except the host the user gave up.
        let picks = HashMap::from([
            (Key::Folder { id: s.office }, Pick::Local),
            (Key::Host { id: s.web }, Pick::Remote),
        ]);
        let doc = apply(&s.doc, &local, &remote, &picks).unwrap();
        assert_eq!(doc.tree.folder(s.office).unwrap().name, "Head office");
        assert!(doc.tree.folder(sub).is_some());
        assert!(doc.tree.host(s.db).is_some() && doc.tree.host(deep).is_some());
        assert!(doc.tree.host(s.web).is_none());
        // The other choice removes all of it.
        let picks = HashMap::from([
            (Key::Folder { id: s.office }, Pick::Remote),
            (Key::Host { id: s.web }, Pick::Remote),
        ]);
        let doc = apply(&s.doc, &local, &remote, &picks).unwrap();
        assert!(doc.tree.folders.is_empty() && doc.tree.hosts.is_empty());
    }

    #[test]
    fn keeping_a_removed_bastion_keeps_its_users() {
        let mut s = sample();
        let (db, web) = (s.db, s.web);
        host(&mut s.doc, db).fields.jump_host = Some(web);
        let mut local = s.doc.clone();
        let mut remote = s.doc.clone();
        local.tree.remove_host(web).unwrap();
        assert_eq!(local.tree.host(db).unwrap().fields.jump_host, None);
        host(&mut remote, web).address = "10.0.0.66".into();
        let picks = HashMap::from([(Key::Host { id: web }, Pick::Remote)]);
        let doc = apply(&s.doc, &local, &remote, &picks).unwrap();
        assert_eq!(doc.tree.host(web).unwrap().address, "10.0.0.66");
        assert_eq!(doc.tree.jump_chain(db).unwrap(), vec![web]);
    }

    #[test]
    fn a_folder_removed_on_one_side_stays_when_the_other_adds_a_host_to_it() {
        let s = sample();
        let mut local = s.doc.clone();
        let mut remote = s.doc.clone();
        let printer = local
            .tree
            .add_host("printer", "10.0.0.9", Protocol::Ssh, Some(s.office))
            .unwrap();
        remote.tree.remove_folder(s.office).unwrap();

        let p = plan(&s.doc, &local, &remote).unwrap();
        assert!(p.conflicts.is_empty());
        assert_eq!(p.kept, 1);
        let doc = apply(&s.doc, &local, &remote, &none()).unwrap();
        assert!(doc.tree.folder(s.office).is_some());
        assert!(doc.tree.host(printer).is_some());
        // The hosts the other side removed together with the folder stay removed.
        assert!(doc.tree.host(s.db).is_none());
        assert!(doc.tree.resolve(printer).is_ok());
    }

    #[test]
    fn a_host_used_as_a_bastion_stays_when_the_other_side_removed_it() {
        let s = sample();
        let mut local = s.doc.clone();
        let mut remote = s.doc.clone();
        host(&mut local, s.db).fields.jump_host = Some(s.web);
        remote.tree.remove_host(s.web).unwrap();
        let doc = apply(&s.doc, &local, &remote, &none()).unwrap();
        assert!(doc.tree.host(s.web).is_some());
        assert_eq!(doc.tree.jump_chain(s.db).unwrap(), vec![s.web]);
    }

    #[test]
    fn folders_moved_into_each_other_are_refused() {
        let mut base = Document::default();
        let a = base.tree.add_folder("A", None).unwrap();
        let b = base.tree.add_folder("B", None).unwrap();
        let mut local = base.clone();
        let mut remote = base.clone();
        local.tree.move_folder(a, Some(b)).unwrap();
        remote.tree.move_folder(b, Some(a)).unwrap();
        assert_eq!(plan(&base, &local, &remote), Err(Error::Broken));
        assert_eq!(apply(&base, &local, &remote, &none()), Err(Error::Broken));
    }

    #[test]
    fn bastions_pointing_at_each_other_are_refused() {
        let s = sample();
        let mut local = s.doc.clone();
        let mut remote = s.doc.clone();
        host(&mut local, s.db).fields.jump_host = Some(s.web);
        host(&mut remote, s.web).fields.jump_host = Some(s.db);
        assert_eq!(plan(&s.doc, &local, &remote), Err(Error::Broken));
    }

    #[test]
    fn trusted_keys_merge_by_host_and_a_different_key_on_both_sides_is_a_conflict() {
        let s = sample();
        let key = |host: &str, fp: &str| TrustedKey {
            protocol: Protocol::Ssh,
            host: host.into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            fingerprint: fp.into(),
            via: None,
        };
        let mut local = s.doc.clone();
        let mut remote = s.doc.clone();
        local.trust(key("10.0.0.6", "SHA256:web"));
        remote.trust(key("10.0.0.7", "SHA256:mail"));
        let doc = apply(&s.doc, &local, &remote, &none()).unwrap();
        assert_eq!(doc.trusted_keys.len(), 3);

        // A changed key accepted on both sides with different fingerprints.
        local.trust_only(key("10.0.0.5", "SHA256:two"));
        remote.trust_only(key("10.0.0.5", "SHA256:three"));
        let p = plan(&s.doc, &local, &remote).unwrap();
        assert_eq!(p.conflicts.len(), 1);
        let k = Key::Trusted {
            protocol: Protocol::Ssh,
            host: "10.0.0.5".into(),
            port: 22,
            via: None,
        };
        assert_eq!(p.conflicts[0].key, k);
        let doc = apply(&s.doc, &local, &remote, &HashMap::from([(k, Pick::Remote)])).unwrap();
        let fps: Vec<&str> = doc
            .trusted(Protocol::Ssh, "10.0.0.5", 22, None)
            .iter()
            .map(|k| k.fingerprint.as_str())
            .collect();
        assert_eq!(fps, vec!["SHA256:three"]);
    }

    #[test]
    fn default_settings_conflict_names_the_parts() {
        let s = sample();
        let mut local = s.doc.clone();
        let mut remote = s.doc.clone();
        local.tree.defaults.username = Some("admin".into());
        remote.tree.defaults.username = Some("ops".into());
        let p = plan(&s.doc, &local, &remote).unwrap();
        assert_eq!(p.conflicts.len(), 1);
        assert_eq!(p.conflicts[0].key, Key::Defaults);
        assert_eq!(p.conflicts[0].parts, vec![FieldPart::Usernames]);
    }

    fn codes() -> Mfa {
        Mfa {
            totp: Some(Totp::new(vec![7; 20], &[])),
        }
    }

    #[test]
    fn turning_codes_off_on_the_other_side_is_refused() {
        let mut base = sample().doc;
        base.mfa = codes();
        let local = base.clone();
        let mut remote = base.clone();
        remote.mfa = Mfa::default();
        assert_eq!(plan(&base, &local, &remote), Err(Error::RemovesCodes));
        // Turning them on on the other side is taken.
        let mut base = sample().doc;
        base.mfa = Mfa::default();
        let mut remote = base.clone();
        remote.mfa = codes();
        let doc = apply(&base, &base.clone(), &remote, &none()).unwrap();
        assert!(!doc.mfa.is_empty());
    }

    #[test]
    fn keys_serialize_for_the_interface_and_back() {
        let id = Id::nil();
        let keys = [
            Key::Host { id },
            Key::Folder { id },
            Key::Defaults,
            Key::Settings,
            Key::Mfa,
            Key::Trusted {
                protocol: Protocol::Rdp,
                host: "srv".into(),
                port: 3389,
                via: None,
            },
        ];
        for k in keys {
            let json = serde_json::to_string(&k).unwrap();
            assert_eq!(serde_json::from_str::<Key>(&json).unwrap(), k);
        }
        assert_eq!(
            serde_json::to_string(&Key::Defaults).unwrap(),
            r#"{"kind":"defaults"}"#
        );
    }
}
