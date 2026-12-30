//! Downloading from the server over SFTP: scanning a directory tree (with limits), reading a file
//! and copying the tree to the local disk (`fetch_to`). The copying works with any source of files
//! (`FetchSource`), so the FTP client uses it too.
//!
//! Nothing local is overwritten: the target must be free, and a name that collides with another one
//! after cleaning gets a " (n)" suffix. Every file is first created as a hidden temporary file next
//! to it and gets its real name once everything has arrived. Names from the server are untrusted
//! (`local_name`).

use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use russh_sftp::client::fs::File;
use russh_sftp::protocol::FileType;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::sftp::{Sftp, describe, is_no_such_file, join, server_answered, temp_name};
use crate::{Error, Result};

/// The most items (files and directories) in one download.
pub const MAX_FETCH_ITEMS: usize = 20_000;
/// The deepest directory nesting in one download.
pub const MAX_FETCH_DEPTH: usize = 64;
/// The most directory entries read in one scan, including the skipped ones (links, special files,
/// names that cannot be reproduced).
const MAX_SCAN_ENTRIES: usize = 4 * MAX_FETCH_ITEMS;
/// The most bytes in the relative paths of all items of a scan (deeply nested long names from a
/// hostile server would otherwise take a lot of memory).
const MAX_SCAN_PATH_BYTES: usize = 64 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeKind {
    File,
    Dir,
}

/// A tree item: the path relative to the downloaded directory (names of the consecutive levels, as
/// the server gave them), the kind and the size.
#[derive(Debug, Clone)]
pub struct TreeItem {
    pub rel: Vec<String>,
    pub kind: TreeKind,
    /// `None` when the server did not say (and for a directory).
    pub size: Option<u64>,
}

/// The result of a scan: what exactly will be downloaded. A parent directory always comes before
/// its contents (`items` in depth-first order).
#[derive(Debug, Clone)]
pub struct Tree {
    /// Full path on the server (after resolving the link the user pointed at).
    pub root: String,
    /// Name of the last component of the path the user pointed at.
    pub name: String,
    pub kind: TreeKind,
    pub items: Vec<TreeItem>,
    /// Total size of the files, without the `unsized_files`.
    pub size: u64,
    /// Files whose size the server did not say.
    pub unsized_files: usize,
    pub files: usize,
    pub dirs: usize,
    /// Symbolic links skipped inside the directory.
    pub skipped_links: usize,
    /// Skipped special files (pipes, sockets, devices) and names that cannot be reproduced.
    pub skipped_other: usize,
    /// Subdirectories that could not be read (they will be created empty).
    pub unreadable: usize,
}

impl Tree {
    /// Counts one more file.
    pub fn add_file(&mut self, size: Option<u64>) {
        self.files += 1;
        match size {
            Some(size) => self.size = self.size.saturating_add(size),
            None => self.unsized_files += 1,
        }
    }

    /// Full path of the item on the server.
    pub fn remote_path(&self, item: &TreeItem) -> String {
        let mut p = self.root.trim_end_matches('/').to_string();
        for part in &item.rel {
            p.push('/');
            p.push_str(part);
        }
        // The root directory itself (e.g. an account with `ChrootDirectory`).
        if p.is_empty() {
            p.push('/');
        }
        p
    }
}

/// The last component of the path (empty for `/`).
fn last_part(path: &str) -> &str {
    path.trim_end_matches('/').rsplit('/').next().unwrap_or("")
}

/// A file opened for reading.
pub struct RemoteFile {
    file: File,
}

impl RemoteFile {
    /// Reads the next chunk; 0 means end of file. Reads are pipelined (the library reads ahead).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.file.read(buf).await.map_err(|e| {
            let e = crate::server_text(&e.to_string());
            Error::Sftp(lang::tr!("read: {e}", "odczyt: {e}"))
        })
    }
}

/// A source of files for `fetch_to`: opens a file on the server by its full path.
pub trait FetchSource: Sync {
    type File: FetchRead + Send;
    /// Opens a file for reading. `expected` is its size from the scan, if known.
    fn open_file(
        &self,
        path: &str,
        expected: Option<u64>,
    ) -> impl Future<Output = std::result::Result<Self::File, OpenError>> + Send;
}

/// Why a file could not be opened.
#[derive(Debug)]
pub enum OpenError {
    /// This one file (e.g. no permission): it counts as unreadable and the copying goes on.
    File,
    /// The connection: the other files would fail too, so the copying stops with this message.
    Source(String),
}

/// A file opened by a `FetchSource`.
pub trait FetchRead {
    /// Reads the next chunk; 0 means end of file. The error is a message for the user.
    fn read_chunk(
        &mut self,
        buf: &mut [u8],
    ) -> impl Future<Output = std::result::Result<usize, String>> + Send;
}

impl FetchSource for Sftp {
    type File = RemoteFile;
    async fn open_file(
        &self,
        path: &str,
        _: Option<u64>,
    ) -> std::result::Result<RemoteFile, OpenError> {
        match self.inner.open(path).await {
            Ok(file) => Ok(RemoteFile { file }),
            Err(e) if server_answered(&e) => Err(OpenError::File),
            Err(e) => Err(OpenError::Source(describe(&e))),
        }
    }
}

impl FetchRead for RemoteFile {
    async fn read_chunk(&mut self, buf: &mut [u8]) -> std::result::Result<usize, String> {
        self.read(buf).await.map_err(|e| e.to_string())
    }
}

impl Sftp {
    /// Scans the file or directory `path` before a download. A link pointed at directly is
    /// resolved, and links inside the directory are skipped (no loops and no leaving the
    /// directory). A tree that is too big (`MAX_FETCH_ITEMS`, `MAX_FETCH_DEPTH`) gives an error.
    pub async fn scan(&self, path: &str) -> Result<Tree> {
        // Without `trim`: spaces at the ends are part of a file name on the server.
        if !path.starts_with('/') || path.chars().any(char::is_control) {
            return Err(Error::Sftp(
                lang::pick(
                    "invalid path on the server",
                    "niepoprawna ścieżka na serwerze",
                )
                .into(),
            ));
        }
        let name = match last_part(path) {
            "" => lang::pick("root-directory", "katalog-glowny").to_string(),
            n => n.to_string(),
        };
        let root = match self.inner.canonicalize(path).await {
            Ok(p) => p,
            Err(e) => {
                return Err(Error::Sftp(lang::tr!(
                    "path: {}",
                    "ścieżka: {}",
                    describe(&e)
                )));
            }
        };
        let meta = match self.inner.metadata(root.as_str()).await {
            Ok(m) => m,
            Err(e) if is_no_such_file(&e) => {
                return Err(Error::Sftp(lang::tr!(
                    "{path}: no such file or directory",
                    "{path}: nie ma takiego pliku ani katalogu"
                )));
            }
            Err(e) => {
                return Err(Error::Sftp(lang::tr!(
                    "path: {}",
                    "ścieżka: {}",
                    describe(&e)
                )));
            }
        };
        let mut tree = Tree {
            root,
            name,
            kind: TreeKind::File,
            items: Vec::new(),
            size: 0,
            unsized_files: 0,
            files: 0,
            dirs: 0,
            skipped_links: 0,
            skipped_other: 0,
            unreadable: 0,
        };
        match meta.file_type() {
            FileType::File => {
                tree.add_file(meta.size);
                return Ok(tree);
            }
            FileType::Dir => tree.kind = TreeKind::Dir,
            _ => {
                return Err(Error::Sftp(
                    lang::pick(
                        "this is not a regular file or a directory",
                        "to nie jest zwykły plik ani katalog",
                    )
                    .to_string(),
                ));
            }
        }
        // Depth-first scan with a stack; a directory goes onto the list before it is read.
        // Directories are read with a limit (`read_dir_limited`), so a server that never ends the
        // listing will not take all the memory; every entry read, also a skipped one, uses up
        // `MAX_SCAN_ENTRIES`.
        let too_many = || {
            Error::Sftp(lang::tr!(
                "the directory has more than {MAX_FETCH_ITEMS} items",
                "katalog ma więcej niż {MAX_FETCH_ITEMS} elementów"
            ))
        };
        let mut seen = 0usize;
        let mut path_bytes = 0usize;
        let mut stack: Vec<Vec<String>> = vec![Vec::new()];
        while let Some(rel) = stack.pop() {
            let dir = Tree::remote_path(
                &tree,
                &TreeItem {
                    rel: rel.clone(),
                    kind: TreeKind::Dir,
                    size: None,
                },
            );
            let budget = MAX_SCAN_ENTRIES.saturating_sub(seen);
            let read = match self.read_dir_limited(dir.as_str(), budget, budget).await {
                Ok(d) => d,
                // Without an answer (a lost connection, a silent server) the other directories would
                // fail too, and the scan would report an almost empty tree.
                Err(e) if rel.is_empty() || !server_answered(&e) => {
                    return Err(Error::Sftp(lang::tr!(
                        "reading the directory: {}",
                        "odczyt katalogu: {}",
                        describe(&e)
                    )));
                }
                Err(_) => {
                    tree.unreadable += 1;
                    continue;
                }
            };
            if read.truncated {
                return Err(too_many());
            }
            seen += read.items.len() + read.bad + read.extra;
            tree.skipped_other += read.bad + read.extra;
            let mut children = Vec::new();
            for e in read.items {
                let mut meta = e.attrs;
                let mut kind = meta.file_type();
                let mut unconfirmed = false;
                // As in `plan_removal`: some servers fill the attributes of READDIR from stat
                // (following a link) or leave out the permissions, so a directory is confirmed with
                // lstat. Without it a link would lead out of the tree or in a circle.
                if matches!(kind, FileType::Dir | FileType::Other) {
                    match self.inner.symlink_metadata(join(&dir, &e.name)).await {
                        Ok(m) => (kind, meta) = (m.file_type(), m),
                        // Gone in the meantime. A name outside UTF-8 is there, but the server does
                        // not find it under its changed form: leaving it out in silence would hide
                        // that a whole directory is missing from the download.
                        Err(gone) if is_no_such_file(&gone) && !e.name.contains('\u{FFFD}') => {
                            continue;
                        }
                        // Not known what it is: a directory stays on the list, but nobody enters it.
                        Err(e) if server_answered(&e) => {
                            if kind == FileType::Dir {
                                unconfirmed = true;
                            }
                        }
                        Err(e) => {
                            return Err(Error::Sftp(lang::tr!(
                                "reading the directory: {}",
                                "odczyt katalogu: {}",
                                describe(&e)
                            )));
                        }
                    }
                }
                let mut child = rel.clone();
                child.push(e.name);
                if matches!(kind, FileType::Dir | FileType::File) {
                    path_bytes += child.iter().map(String::len).sum::<usize>();
                    if path_bytes > MAX_SCAN_PATH_BYTES {
                        return Err(Error::Sftp(
                            lang::pick(
                                "paths in the directory are too long to download",
                                "ścieżki w katalogu są za długie do pobrania",
                            )
                            .to_string(),
                        ));
                    }
                }
                match kind {
                    FileType::Dir => {
                        if child.len() > MAX_FETCH_DEPTH {
                            return Err(Error::Sftp(lang::tr!(
                                "the directory is nested deeper than {MAX_FETCH_DEPTH} levels",
                                "katalog jest zagnieżdżony głębiej niż {MAX_FETCH_DEPTH} poziomy"
                            )));
                        }
                        tree.dirs += 1;
                        tree.items.push(TreeItem {
                            rel: child.clone(),
                            kind: TreeKind::Dir,
                            size: None,
                        });
                        if unconfirmed {
                            tree.unreadable += 1;
                        } else {
                            children.push(child);
                        }
                    }
                    FileType::File => {
                        tree.add_file(meta.size);
                        tree.items.push(TreeItem {
                            rel: child,
                            kind: TreeKind::File,
                            size: meta.size,
                        });
                    }
                    FileType::Symlink => tree.skipped_links += 1,
                    FileType::Other => tree.skipped_other += 1,
                }
                if tree.items.len() > MAX_FETCH_ITEMS {
                    return Err(too_many());
                }
            }
            // Onto the stack in reverse, so that subdirectories are read in the server's order.
            stack.extend(children.into_iter().rev());
        }
        Ok(tree)
    }
}

/// Size of one read from the server while copying.
const CHUNK: usize = 256 * 1024;
/// Progress is reported at most this often.
const PROGRESS_EVERY: Duration = Duration::from_millis(100);

/// Names reserved in Windows (regardless of extension and letter case). Windows treats superscript
/// digits (`COM¹`) like ordinary ones (`COM1`).
const RESERVED: &[&str] = &[
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "CONIN$",
    "CONOUT$",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "COM\u{b9}",
    "COM\u{b2}",
    "COM\u{b3}",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
    "LPT\u{b9}",
    "LPT\u{b2}",
    "LPT\u{b3}",
];

/// A character that controls text direction (bidi). It is invisible and it reorders what is
/// displayed: a file manager shows `invoice` + U+202E + `fdp.exe` as `invoiceexe.pdf`.
pub(crate) fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// A name from the server turned into a safe local name. `None` for names that cannot be reproduced
/// (empty, `.`, `..`, with `/`). Control characters (also text direction ones) always, and on
/// Windows also `<>:"\|?*`, become `_`; on Windows trailing dots and spaces are cut off, and
/// reserved names get a leading `_`. The length is limited to 255 bytes.
pub fn local_name(raw: &str, windows: bool) -> Option<String> {
    if raw.is_empty() || raw == "." || raw == ".." || raw.contains('/') {
        return None;
    }
    let mut name: String = raw
        .chars()
        .map(|c| {
            let bad_win = matches!(c, '<' | '>' | ':' | '"' | '\\' | '|' | '?' | '*');
            if c.is_control() || is_bidi_control(c) || (windows && bad_win) {
                '_'
            } else {
                c
            }
        })
        .collect();
    if windows {
        name = name.trim_end_matches(['.', ' ']).to_string();
        if name.is_empty() {
            return None;
        }
        let stem = name.split('.').next().unwrap_or("").trim_end();
        if RESERVED.iter().any(|r| r.eq_ignore_ascii_case(stem)) {
            name.insert(0, '_');
        }
    }
    while name.len() > 255 {
        name.pop();
    }
    (name != "." && name != "..").then_some(name)
}

/// Whether anything occupies the path (also a dangling link).
pub fn path_taken(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// The longest local name in bytes (`NAME_MAX` in ext4; in NTFS 255 UTF-16 units, which is no less
/// than 255 bytes of UTF-8).
const MAX_LOCAL_NAME: usize = 255;
/// The longest extension kept with the " (n)" suffix; a longer one is treated as part of the name.
const MAX_EXT: usize = 32;

/// The longest prefix of `s` that fits in `max` bytes (on a character boundary).
fn truncate_at_char(s: &str, max: usize) -> &str {
    let mut end = max.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// The first free path: `path`, and when it is taken, `name (n).extension` (without an extension
/// for a directory). The name is shortened so that it fits in `MAX_LOCAL_NAME` bytes together with
/// the suffix. `None` when all of them up to 999 are taken.
pub fn unique_path(path: &Path, dir: bool) -> Option<PathBuf> {
    if !path_taken(path) {
        return Some(path.to_path_buf());
    }
    let name = path.file_name()?.to_string_lossy().into_owned();
    let (stem, ext) = match name.rfind('.') {
        Some(i) if !dir && i > 0 && name.len() - i <= MAX_EXT => {
            (name[..i].to_string(), name[i..].to_string())
        }
        _ => (name.clone(), String::new()),
    };
    (1..1000)
        .map(|n| {
            let suffix = format!(" ({n})");
            let room = MAX_LOCAL_NAME.saturating_sub(suffix.len() + ext.len());
            let stem = truncate_at_char(&stem, room);
            path.with_file_name(format!("{stem}{suffix}{ext}"))
        })
        .find(|p| !path_taken(p))
}

/// Temporary files of the downloads in progress (`remove_partial_downloads`).
static PARTIAL: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

fn partial() -> std::sync::MutexGuard<'static, Vec<PathBuf>> {
    PARTIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Temporary file of a download: it disappears from the disk on drop (also after a panic or when
/// the task is abandoned), and until then it is on the `PARTIAL` list.
struct TempFile(PathBuf);

impl TempFile {
    fn new(path: PathBuf) -> Self {
        partial().push(path.clone());
        TempFile(path)
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        partial().retain(|p| p != &self.0);
        // After naming with `rename` the file is no longer there; after a hard link the second name
        // stays.
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Removes the temporary files of the downloads in progress. Called just before the program exits,
/// which does not wait for download tasks and does not run destructors.
pub fn remove_partial_downloads() {
    for p in std::mem::take(&mut *partial()) {
        let _ = std::fs::remove_file(p);
    }
}

/// Waits until `cancel` is set (checks every 100 ms).
async fn wait_cancel(cancel: &AtomicBool) {
    while !cancel.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Margin above the size from the scan by which a file may grow during the download (e.g. a log). A
/// server that sends more than it declared will not fill the disk. A size that was not declared
/// (`None` where it is used) gives no limit: the user was told about it before the download.
fn read_limit(expected: u64) -> u64 {
    expected
        .saturating_add(expected / 4)
        .saturating_add(64 << 20)
}

/// Result of copying (also a partial one, on error or cancellation).
#[derive(Debug, Clone, Default)]
pub struct FetchOutcome {
    pub files: usize,
    pub bytes: u64,
    /// Names changed by `local_name` or to avoid a collision.
    pub renamed: usize,
    /// Files skipped because they could not be opened on the server (e.g. no permissions).
    pub unreadable: usize,
    /// Files and directories skipped because their names cannot be made into local ones
    /// (`local_name`), or because they are in such a directory.
    pub unnamed: usize,
    pub cancelled: bool,
}

/// A copying error together with what was copied before it.
#[derive(Debug)]
pub struct FetchError {
    /// Message for the user (may contain paths and names).
    pub message: String,
    /// Stage and kind of the error without names, paths and server texts, for the diagnostic log.
    pub log: String,
    pub done: FetchOutcome,
}

/// Internal copying error: the message and the description for the log (see `FetchError`).
struct Fail {
    message: String,
    log: String,
}

fn fail(log: impl Into<String>, message: String) -> Fail {
    Fail {
        message,
        log: log.into(),
    }
}

/// Copies the scanned tree `tree` to the free path `target` (a file or a new directory). `cancel`
/// stops the copying after 100 ms at the latest, also while waiting for the server (files already
/// copied stay, the unfinished one disappears). `progress` gets the number of bytes and files at
/// most every 100 ms. `windows` selects the naming rules.
pub async fn fetch_to<S: FetchSource>(
    sftp: &S,
    tree: &Tree,
    target: &Path,
    cancel: &AtomicBool,
    progress: &(dyn Fn(u64, usize) + Send + Sync),
    windows: bool,
) -> std::result::Result<FetchOutcome, FetchError> {
    let mut run = Copy {
        sftp,
        cancel,
        progress,
        windows,
        done: FetchOutcome::default(),
        last: Instant::now(),
        budget: (tree.unsized_files == 0).then(|| read_limit(tree.size)),
    };
    let res = run.all(tree, target).await;
    run.done.cancelled = run.cancelled();
    match res {
        Ok(()) => Ok(run.done),
        Err(f) => Err(FetchError {
            message: f.message,
            log: f.log,
            done: run.done,
        }),
    }
}

struct Copy<'a, S: FetchSource> {
    sftp: &'a S,
    cancel: &'a AtomicBool,
    progress: &'a (dyn Fn(u64, usize) + Send + Sync),
    windows: bool,
    done: FetchOutcome,
    last: Instant,
    /// Most bytes of the whole download: the margin of `read_limit` once for the whole tree, not
    /// for every file, so a server whose files all grow a little cannot fill the disk either.
    /// `None` when the size of some file is not known.
    budget: Option<u64>,
}

impl<S: FetchSource> Copy<'_, S> {
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    fn report(&mut self, force: bool) {
        if force || self.last.elapsed() >= PROGRESS_EVERY {
            self.last = Instant::now();
            (self.progress)(self.done.bytes, self.done.files);
        }
    }

    async fn all(&mut self, tree: &Tree, target: &Path) -> std::result::Result<(), Fail> {
        // A download cancelled before it started (e.g. the session closed) creates nothing.
        if self.cancelled() {
            return Ok(());
        }
        if path_taken(target) {
            return Err(fail(
                "target taken",
                lang::tr!("{} already exists.", "{} już istnieje.", target.display()),
            ));
        }
        if tree.kind == TreeKind::File {
            let size = (tree.unsized_files == 0).then_some(tree.size);
            self.file(&tree.root, target, size).await?;
            self.report(true);
            return Ok(());
        }
        std::fs::create_dir(target).map_err(|e| {
            fail(
                format!("creating the directory: {}", e.kind()),
                lang::tr!(
                    "Cannot create the directory {}: {e}",
                    "Nie można utworzyć katalogu {}: {e}",
                    target.display()
                ),
            )
        })?;
        // Local path of every directory of the tree (after cleaning the names and avoiding
        // collisions).
        let mut dirs: HashMap<Vec<String>, PathBuf> = HashMap::new();
        dirs.insert(Vec::new(), target.to_path_buf());
        for item in &tree.items {
            if self.cancelled() {
                return Ok(());
            }
            let (parent_rel, raw) = item.rel.split_at(item.rel.len() - 1);
            // Parent directory skipped (a name that cannot be reproduced): we skip the contents
            // too.
            let Some(parent) = dirs.get(parent_rel).cloned() else {
                self.done.unnamed += 1;
                continue;
            };
            let Some(name) = local_name(&raw[0], self.windows) else {
                self.done.unnamed += 1;
                continue;
            };
            let dir = item.kind == TreeKind::Dir;
            let wanted = parent.join(&name);
            let Some(path) = unique_path(&wanted, dir) else {
                return Err(fail(
                    "no free name",
                    lang::tr!(
                        "No free name for {}.",
                        "Brak wolnej nazwy dla {}.",
                        wanted.display()
                    ),
                ));
            };
            if name != raw[0] || path != wanted {
                self.done.renamed += 1;
            }
            if dir {
                std::fs::create_dir(&path).map_err(|e| {
                    fail(
                        format!("creating the directory: {}", e.kind()),
                        lang::tr!(
                            "Cannot create the directory {}: {e}",
                            "Nie można utworzyć katalogu {}: {e}",
                            path.display()
                        ),
                    )
                })?;
                dirs.insert(item.rel.clone(), path);
            } else {
                self.file(&tree.remote_path(item), &path, item.size).await?;
            }
        }
        self.report(true);
        Ok(())
    }

    /// Copies one file to `path` through a temporary file next to it; `expected` is the size from
    /// the scan, if known. A file that cannot be opened on the server is skipped and counted; any other error
    /// stops the copying.
    async fn file(
        &mut self,
        remote: &str,
        path: &Path,
        expected: Option<u64>,
    ) -> std::result::Result<(), Fail> {
        // Opening and reading wait for the server up to 60 s; cancellation does not wait for them
        // to end.
        let opened = tokio::select! {
            r = self.sftp.open_file(remote, expected) => r,
            () = wait_cancel(self.cancel) => return Ok(()),
        };
        let mut src = match opened {
            Ok(f) => f,
            // After a cancellation (e.g. a closed session) the open error is not a separate
            // problem.
            Err(_) if self.cancelled() => return Ok(()),
            Err(OpenError::File) => {
                self.done.unreadable += 1;
                return Ok(());
            }
            Err(OpenError::Source(e)) => return Err(fail("opening a file on the server", e)),
        };
        let temp_path = path.with_file_name(temp_name());
        let out = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .await
            .map_err(|e| {
                let dir = path.parent().map(|p| p.display().to_string());
                fail(
                    format!("creating the temporary file: {}", e.kind()),
                    lang::tr!(
                        "Cannot create a file in {}: {e}",
                        "Nie można utworzyć pliku w {}: {e}",
                        dir.unwrap_or_default()
                    ),
                )
            })?;
        // The guard removes the temporary file in every case: after an error, cancellation, panic
        // and an abandoned task, and after naming with a hard link the redundant second name.
        let temp = TempFile::new(temp_path);
        let res = match self
            .copy(&mut src, out, path, expected.map(read_limit))
            .await
        {
            Ok(true) => place(&temp.0, path).await.map(|()| true),
            Ok(false) => Ok(false),
            Err(e) => Err(e),
        };
        drop(temp);
        if matches!(res, Ok(true)) {
            self.done.files += 1;
            self.report(false);
        }
        res.map(|_| ())
    }

    /// Copies data to the temporary file `out` (at most `limit` bytes); `false` when cancelled.
    async fn copy(
        &mut self,
        src: &mut S::File,
        mut out: tokio::fs::File,
        path: &Path,
        limit: Option<u64>,
    ) -> std::result::Result<bool, Fail> {
        let write_err = |e: std::io::Error| {
            fail(
                format!("writing to disk: {}", e.kind()),
                lang::tr!(
                    "Writing to disk failed: {e}",
                    "Zapis na dysk nie powiódł się: {e}"
                ),
            )
        };
        let cancel = self.cancel;
        let mut buf = vec![0u8; CHUNK];
        let mut copied = 0u64;
        loop {
            if self.cancelled() {
                return Ok(false);
            }
            let read = tokio::select! {
                r = src.read_chunk(&mut buf) => r,
                () = wait_cancel(cancel) => return Ok(false),
            };
            let n = match read {
                Ok(n) => n,
                // A read error after a cancellation (e.g. a closed connection) is only its
                // consequence.
                Err(_) if self.cancelled() => return Ok(false),
                Err(e) => return Err(fail("reading from the server", e)),
            };
            if n == 0 {
                break;
            }
            copied += n as u64;
            if limit.is_some_and(|limit| copied > limit) {
                return Err(fail(
                    "file larger than in the scan",
                    lang::tr!(
                        "{} is much larger on the server than the scan reported; the download was stopped so that the disk does not fill up.",
                        "{} jest na serwerze znacznie większy, niż podał przegląd; pobieranie przerwano, żeby nie zapełnić dysku.",
                        path.display()
                    ),
                ));
            }
            let total = self.done.bytes.saturating_add(n as u64);
            if self.budget.is_some_and(|budget| total > budget) {
                return Err(fail(
                    "download larger than in the scan",
                    lang::pick(
                        "The files on the server are much larger than the scan reported; the download was stopped so that the disk does not fill up.",
                        "Pliki na serwerze są znacznie większe, niż podał przegląd; pobieranie przerwano, żeby nie zapełnić dysku.",
                    )
                    .to_string(),
                ));
            }
            out.write_all(&buf[..n]).await.map_err(write_err)?;
            self.done.bytes += n as u64;
            self.report(false);
        }
        out.flush().await.map_err(write_err)?;
        Ok(true)
    }
}

/// Gives the temporary file the name `path` without replacing a file that may have appeared there
/// during the download. A hard link does not replace the target, atomically (a bare `rename` after
/// a check would leave a race window); on file systems without links (FAT, exFAT, some network
/// shares) a check and `rename` remain.
async fn place(temp: &Path, path: &Path) -> std::result::Result<(), Fail> {
    let taken = || {
        fail(
            "target appeared during the download",
            lang::tr!(
                "{} appeared during the download; it was not overwritten.",
                "{} powstał w trakcie pobierania; nie został nadpisany.",
                path.display()
            ),
        )
    };
    match tokio::fs::hard_link(temp, path).await {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(taken()),
        Err(_) => {}
    }
    if path_taken(path) {
        return Err(taken());
    }
    let mut renamed = tokio::fs::rename(temp, path).await;
    if cfg!(windows) {
        // An antivirus may still hold the new file open, and then the rename is refused.
        for wait in [50, 100, 150] {
            // ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION
            if !matches!(&renamed, Err(e) if matches!(e.raw_os_error(), Some(5 | 32 | 33))) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(wait)).await;
            if path_taken(path) {
                return Err(taken());
            }
            renamed = tokio::fs::rename(temp, path).await;
        }
    }
    renamed.map_err(|e| {
        fail(
            format!("renaming: {}", e.kind()),
            lang::tr!(
                "Cannot save {}: {e}",
                "Nie można zapisać {}: {e}",
                path.display()
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_names() {
        assert_eq!(
            local_name("report.pdf", false).as_deref(),
            Some("report.pdf")
        );
        assert_eq!(local_name("a:b*c", false).as_deref(), Some("a:b*c"));
        assert_eq!(local_name("a:b*c", true).as_deref(), Some("a_b_c"));
        assert_eq!(local_name("new\nline", false).as_deref(), Some("new_line"));
        assert_eq!(
            local_name("invoice\u{202E}fdp.exe", true).as_deref(),
            Some("invoice_fdp.exe")
        );
        assert_eq!(
            local_name("a\u{2066}b\u{2069}\u{200F}\u{061C}", false).as_deref(),
            Some("a_b___")
        );
        assert_eq!(local_name("dot. ", true).as_deref(), Some("dot"));
        assert_eq!(local_name("dot. ", false).as_deref(), Some("dot. "));
        assert_eq!(local_name("con", true).as_deref(), Some("_con"));
        assert_eq!(local_name("NUL.txt", true).as_deref(), Some("_NUL.txt"));
        assert_eq!(local_name("console", true).as_deref(), Some("console"));
        assert_eq!(local_name("con", false).as_deref(), Some("con"));
        for reserved in ["COM\u{b9}.log", "lpt\u{b3}", "CONIN$", "conout$.txt"] {
            assert_eq!(
                local_name(reserved, true),
                Some(format!("_{reserved}")),
                "{reserved:?}"
            );
        }
        for bad in ["", ".", "..", "a/b"] {
            assert_eq!(local_name(bad, false), None, "{bad:?}");
        }
        assert_eq!(local_name("...", true), None);
        let long = "ż".repeat(200);
        assert!(local_name(&long, false).unwrap().len() <= 255);
    }

    #[test]
    fn unique_paths() {
        let dir = std::env::temp_dir().join(format!("keja-up-{}", temp_name()));
        std::fs::create_dir(&dir).unwrap();
        let f = dir.join("file.tar.gz");
        assert_eq!(unique_path(&f, false).unwrap(), f);
        std::fs::write(&f, b"").unwrap();
        assert_eq!(unique_path(&f, false).unwrap(), dir.join("file.tar (1).gz"));
        std::fs::write(dir.join("file.tar (1).gz"), b"").unwrap();
        assert_eq!(unique_path(&f, false).unwrap(), dir.join("file.tar (2).gz"));
        let d = dir.join("logs.d");
        std::fs::create_dir(&d).unwrap();
        assert_eq!(unique_path(&d, true).unwrap(), dir.join("logs.d (1)"));
        assert_eq!(
            unique_path(&dir.join(".hidden"), false).unwrap(),
            dir.join(".hidden")
        );
        // A name close to the limit: the " (n)" suffix shortens the name and does not go over 255
        // bytes.
        let long = dir.join(format!("{}.csv", "ż".repeat(125)));
        std::fs::write(&long, b"").unwrap();
        let next = unique_path(&long, false).unwrap();
        let name = next.file_name().unwrap().to_str().unwrap();
        assert!(
            name.len() <= MAX_LOCAL_NAME && name.ends_with(" (1).csv"),
            "{name}"
        );
        std::fs::write(&next, b"").unwrap();
        // A very long "extension" is part of the name.
        let odd = dir.join(format!("a.{}", "x".repeat(250)));
        std::fs::write(&odd, b"").unwrap();
        let name = unique_path(&odd, false).unwrap();
        let name = name.file_name().unwrap().to_str().unwrap();
        assert!(
            name.len() <= MAX_LOCAL_NAME && name.ends_with(" (1)"),
            "{name}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn temp_files_are_removed() {
        let dir = std::env::temp_dir().join(format!("keja-tmp-{}", temp_name()));
        std::fs::create_dir(&dir).unwrap();
        // Dropping the guard removes the file.
        let a = dir.join(temp_name());
        std::fs::write(&a, b"x").unwrap();
        drop(TempFile::new(a.clone()));
        assert!(!a.exists());
        // Program exit removes the files of the downloads in progress.
        let b = dir.join(temp_name());
        std::fs::write(&b, b"x").unwrap();
        let guard = TempFile::new(b.clone());
        remove_partial_downloads();
        assert!(!b.exists());
        drop(guard);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn read_limits() {
        assert_eq!(read_limit(0), 64 << 20);
        assert_eq!(read_limit(400), 500 + (64 << 20));
        assert_eq!(read_limit(u64::MAX), u64::MAX);
    }

    #[test]
    fn the_root_directory_has_a_path() {
        let tree = Tree {
            root: "/".into(),
            name: String::new(),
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
        let path = |rel: &[&str]| {
            tree.remote_path(&TreeItem {
                rel: rel.iter().map(|p| p.to_string()).collect(),
                kind: TreeKind::Dir,
                size: None,
            })
        };
        assert_eq!(path(&[]), "/");
        assert_eq!(path(&["srv", "a"]), "/srv/a");
    }

    #[test]
    fn last_parts() {
        assert_eq!(last_part("/var/log"), "log");
        assert_eq!(last_part("/var/log/"), "log");
        assert_eq!(last_part("/"), "");
    }
}
