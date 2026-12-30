//! Copying a scanned tree to the disk (`fetch_to`) from a source without a network: sizes the server
//! did not say and names that do not exist on this system. A separate process, because
//! `remove_partial_downloads` in the unit tests removes the files of every download in progress.

use std::sync::atomic::AtomicBool;

use ssh::{FetchError, FetchOutcome, FetchRead, FetchSource, OpenError, Tree, TreeItem, TreeKind};

/// Every file has this many bytes.
struct Fixed(usize);
struct FixedFile(usize);

impl FetchSource for Fixed {
    type File = FixedFile;
    async fn open_file(&self, _: &str, _: Option<u64>) -> Result<FixedFile, OpenError> {
        Ok(FixedFile(self.0))
    }
}

impl FetchRead for FixedFile {
    async fn read_chunk(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        let n = self.0.min(buf.len());
        self.0 -= n;
        Ok(n)
    }
}

fn tree_of(items: &[(&str, TreeKind, Option<u64>)]) -> Tree {
    let mut tree = Tree {
        root: "/d".into(),
        name: "d".into(),
        kind: TreeKind::Dir,
        items: Vec::new(),
        size: 0,
        unsized_files: 0,
        files: 0,
        dirs: 0,
        skipped_links: 0,
        skipped_other: 0,
        unreadable: 0,
    };
    for (path, kind, size) in items {
        tree.items.push(TreeItem {
            rel: path.split('/').map(str::to_string).collect(),
            kind: *kind,
            size: *size,
        });
        if *kind == TreeKind::File {
            tree.add_file(*size);
        }
    }
    tree
}

async fn fetch(tree: &Tree, bytes: usize) -> Result<FetchOutcome, FetchError> {
    let dir = std::env::temp_dir().join(format!("keja-fetch-{}", ssh::temp_name()));
    let never = AtomicBool::new(false);
    let out = ssh::fetch_to(&Fixed(bytes), tree, &dir, &never, &|_, _| {}, true).await;
    let _ = std::fs::remove_dir_all(&dir);
    out
}

#[tokio::test]
async fn only_a_known_size_limits_the_download() {
    // More than the margin of `read_limit`.
    let bytes = (64 << 20) + 1000;
    let unknown = tree_of(&[("a", TreeKind::File, None)]);
    assert_eq!(fetch(&unknown, bytes).await.unwrap().bytes, bytes as u64);
    let empty = tree_of(&[("a", TreeKind::File, Some(0))]);
    assert!(fetch(&empty, bytes).await.is_err());
    let single = Tree {
        kind: TreeKind::File,
        ..unknown
    };
    assert_eq!(fetch(&single, bytes).await.unwrap().files, 1);
}

#[tokio::test]
async fn names_impossible_here_are_counted() {
    let tree = tree_of(&[
        ("...", TreeKind::Dir, None),
        (".../a", TreeKind::File, Some(1)),
        ("b", TreeKind::File, Some(1)),
    ]);
    let out = fetch(&tree, 1).await.unwrap();
    assert_eq!((out.files, out.unnamed), (1, 2));
}
