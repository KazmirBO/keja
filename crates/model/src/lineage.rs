//! Which version of the hosts file was made from which: the fingerprints of the earlier files,
//! kept inside the encrypted document.
//!
//! The hashes of the local file, the file in the sync folder and the last synchronized one are not
//! enough to order two versions. With Syncthing or Nextcloud every computer has its own copy of the
//! folder, so both may upload a change before either sees the other's, and the tool then keeps one
//! of the two files. Its hash is new to a computer whose version lost, just like the hash of a real
//! next version, but the changes of that computer are not in it. A file that was made from ours
//! has ours among its earlier files; anything else is not newer, whatever the time on it.
//!
//! The document is encrypted and authenticated, so a list cannot be added to an old version by
//! someone who has the folder but not the password.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

/// Most fingerprints kept. A computer that is this many saves behind is treated as one with no
/// known order, never as one that is up to date.
const MAX: usize = 512;

/// Length of a kept fingerprint: the first 128 bits of the SHA-256 hash, in hex.
const LEN: usize = 32;

/// Fingerprints of the earlier files of this document, oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Lineage(Vec<String>);

/// How the version from the folder relates to the local one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// The remote file was made from the local one: taking it loses nothing.
    RemoteNewer,
    /// The local file was made from the remote one.
    RemoteOlder,
    /// Both have a change that the other does not have.
    Diverged,
    /// Cannot be told: one of the files was saved by a version of the program that does not keep
    /// the list, or a list is full and has nothing in common with the other one.
    Unknown,
}

fn short(hash: &str) -> &str {
    hash.get(..LEN).unwrap_or(hash)
}

impl Lineage {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether the file with this SHA-256 hash (hex) is one of the earlier files.
    pub fn contains(&self, hash: &str) -> bool {
        let hash = short(hash);
        self.0.iter().any(|h| h == hash)
    }

    /// Place of the file with this hash in the list: a higher one is a later file.
    pub fn place(&self, hash: &str) -> Option<usize> {
        let hash = short(hash);
        self.0.iter().position(|h| h == hash)
    }

    /// Adds the file that the next save replaces.
    pub fn push(&mut self, hash: &str) {
        let hash = short(hash);
        self.0.retain(|h| h != hash);
        self.0.push(hash.to_owned());
        let extra = self.0.len().saturating_sub(MAX);
        self.0.drain(..extra);
    }

    /// Adds another version of the document (its list and its file), when the next save takes that
    /// version into account: a merge, or a decision to keep the local version instead of it.
    pub fn absorb(&mut self, other: &Lineage, hash: &str) {
        let mut all: Vec<String> = other
            .0
            .iter()
            .filter(|h| !self.0.contains(h))
            .cloned()
            .collect();
        all.append(&mut self.0);
        self.0 = all;
        self.push(hash);
    }
}

/// Order of two versions with different hashes. A full list lost its oldest entries, so a hash that
/// is not on it proves little, unless the lists have an entry in common: a file made from ours has
/// ours after everything that both lists know, so ours would have been dropped only together with
/// all of that.
pub fn relation(
    local: &Lineage,
    local_hash: &str,
    remote: &Lineage,
    remote_hash: &str,
) -> Relation {
    if remote.contains(local_hash) {
        Relation::RemoteNewer
    } else if local.contains(remote_hash) {
        Relation::RemoteOlder
    } else if local.is_empty()
        || remote.is_empty()
        || ((local.0.len() >= MAX || remote.0.len() >= MAX) && !share_a_file(local, remote))
    {
        Relation::Unknown
    } else {
        Relation::Diverged
    }
}

fn share_a_file(a: &Lineage, b: &Lineage) -> bool {
    let known: HashSet<&String> = a.0.iter().collect();
    b.0.iter().any(|h| known.contains(h))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(n: usize) -> String {
        format!("{n:064x}").chars().rev().collect()
    }

    fn after(files: &[usize]) -> Lineage {
        let mut l = Lineage::default();
        for n in files {
            l.push(&hash(*n));
        }
        l
    }

    #[test]
    fn order_of_two_versions() {
        // 1 -> 2 -> 3 on one computer, 1 -> 4 on another.
        let (two, three, four) = (after(&[1]), after(&[1, 2]), after(&[1]));
        let of = |l: &Lineage, lh, r: &Lineage, rh| relation(l, &hash(lh), r, &hash(rh));
        assert_eq!(of(&two, 2, &three, 3), Relation::RemoteNewer);
        assert_eq!(of(&three, 3, &two, 2), Relation::RemoteOlder);
        assert_eq!(of(&three, 3, &four, 4), Relation::Diverged);
        // Version 1 itself has no list (saved before the list existed).
        assert_eq!(of(&Lineage::default(), 1, &four, 4), Relation::RemoteNewer);
        assert_eq!(of(&Lineage::default(), 9, &four, 4), Relation::Unknown);
    }

    #[test]
    fn a_merge_is_newer_than_both_versions() {
        let mut merged = after(&[1, 2]);
        merged.push(&hash(3));
        merged.absorb(&after(&[1, 7]), &hash(4));
        for older in [1, 2, 3, 4, 7] {
            assert!(merged.contains(&hash(older)), "{older}");
        }
        assert_eq!(merged.0.len(), 5, "nothing twice");
        assert!(merged.place(&hash(1)) < merged.place(&hash(3)));
        assert_eq!(merged.place(&hash(9)), None);
    }

    #[test]
    fn a_full_list_drops_the_oldest_and_does_not_claim_an_order() {
        let long = after(&(0..MAX + 10).collect::<Vec<_>>());
        assert_eq!(long.0.len(), MAX);
        assert!(!long.contains(&hash(0)));
        assert!(long.contains(&hash(MAX + 9)));
        assert_eq!(
            relation(&after(&[600]), &hash(0), &long, &hash(9999)),
            Relation::Unknown
        );
    }

    #[test]
    fn full_lists_with_a_common_part_still_diverge() {
        // 600 common saves, then one more on each computer.
        let common: Vec<usize> = (0..600).collect();
        let (a, b) = (after(&common), after(&common));
        assert_eq!(
            relation(&a, &hash(9001), &b, &hash(9002)),
            Relation::Diverged
        );
        // The other computer went 600 saves further: ours dropped out of its list with the rest.
        let far = after(&(0..1300).collect::<Vec<_>>());
        assert_eq!(
            relation(&after(&common), &hash(600), &far, &hash(9002)),
            Relation::Unknown
        );
    }
}
