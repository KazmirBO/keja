//! Files over FTP: directory listings, a new folder, a new name, removal, the scan before a
//! download, reading a file (`ssh::FetchSource`, so `ssh::fetch_to` copies it) and uploads.
//!
//! The rules are those of the SFTP panel: nothing is overwritten without being asked, links are
//! never followed when removing (a link is removed itself), removal counts the items first and
//! removes only when the count still matches, and uploads go to a hidden temporary file that gets
//! its name at the end. Directories are listed with `MLSD` when the server has it, otherwise with
//! `LIST` in the `ls` or DOS format. A listing is read with a limit, so a server that never ends
//! it cannot take all the memory.

use std::collections::HashSet;

use suppaftp::FtpError;
use suppaftp::Status;
use suppaftp::list::ListParser;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    Client, Entry, EntryKind, Error, Listing, MAX_ENTRIES, OP_TIMEOUT, Result, Stream, Transfer,
    Tree, TreeItem, TreeKind, code, op_err, timed,
};

/// The most bytes of one listing.
const MAX_LIST_BYTES: u64 = 32 << 20;
/// The most lines of one listing that are looked at.
const MAX_LIST_LINES: usize = 100_000;
/// The most links in one directory checked for being a directory (each is a `CWD`).
const MAX_LINK_CHECKS: usize = 200;
/// The most bytes in the relative paths of all items of a scan.
const MAX_SCAN_PATH_BYTES: usize = 64 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Dir,
    File,
    Link,
}

struct Item {
    name: String,
    kind: Kind,
    size: u64,
}

/// A read directory: its full path as the server reports it, the items, and the number of lines
/// that are not a usable entry (names that cannot be a name in a directory).
struct DirRead {
    path: String,
    items: Vec<Item>,
    bad: usize,
    /// The listing was longer than the limits.
    truncated: bool,
}

fn bad_path() -> Error {
    Error::Server(
        lang::pick(
            "invalid path on the server",
            "niepoprawna ścieżka na serwerze",
        )
        .into(),
    )
}

/// A path that can go into a command: absolute, not too long, without control characters.
fn plain_path(path: &str) -> Result<&str> {
    if !path.starts_with('/') || path.len() > ssh::MAX_DIR_LEN || path.chars().any(char::is_control)
    {
        return Err(bad_path());
    }
    Ok(path)
}

/// Checks a path of something to change: like `plain_path`, without the components `.` and `..`
/// and not the root directory. Returns the path without trailing `/`.
fn checked_path(path: &str) -> Result<&str> {
    let trimmed = plain_path(path)?.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(Error::Server(
            lang::pick(
                "the root directory cannot be changed",
                "katalogu głównego nie można zmieniać",
            )
            .into(),
        ));
    }
    if trimmed
        .split('/')
        .skip(1)
        .any(|p| p.is_empty() || p == "." || p == "..")
    {
        return Err(bad_path());
    }
    Ok(trimmed)
}

/// Parent directory and name of a checked path.
fn split(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some(("", name)) => ("/", name),
        Some((dir, name)) => (dir, name),
        None => ("/", path),
    }
}

fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// The last component of the path (empty for `/`).
fn last_part(path: &str) -> &str {
    path.trim_end_matches('/').rsplit('/').next().unwrap_or("")
}

/// A name from a listing that can be shown and used in a path.
fn usable_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= ssh::MAX_NAME_LEN
        && !name.chars().any(|c| c == '/' || c.is_control())
}

/// Parses one line of a listing; `None` for lines that are not entries (e.g. `total 12`).
fn parse_line(line: &str, mlsd: bool) -> Option<std::result::Result<Item, ()>> {
    let file = if mlsd {
        // The current and the parent directory (`type=cdir`, `type=pdir`) are not entries.
        let facts = line.split_once("; ").map(|(f, _)| f).unwrap_or("");
        let lower = facts.to_ascii_lowercase();
        if lower
            .split(';')
            .any(|f| f == "type=cdir" || f == "type=pdir")
        {
            return None;
        }
        ListParser::parse_mlsd(line).ok()?
    } else {
        ListParser::parse_posix(line)
            .or_else(|_| ListParser::parse_dos(line))
            .ok()?
    };
    let name = file.name().to_string();
    if !usable_name(&name) {
        return Some(Err(()));
    }
    let kind = if file.is_symlink() {
        Kind::Link
    } else if file.is_directory() {
        Kind::Dir
    } else {
        Kind::File
    };
    Some(Ok(Item {
        name,
        kind,
        size: file.size() as u64,
    }))
}

/// Runs a listing command and reads at most `MAX_LIST_BYTES` of it. `true` means it was longer.
async fn read_lines(s: &mut Stream, target: &str, command: &str) -> Result<(Vec<String>, bool)> {
    let (_, mut data) = timed(
        target,
        s.custom_data_command(command, &[Status::AboutToSend, Status::AlreadyOpen]),
    )
    .await?
    .map_err(|e| op_err(target, lang::pick("listing", "listowanie"), &e))?;
    let mut buf = Vec::new();
    let read = tokio::time::timeout(
        OP_TIMEOUT,
        (&mut data).take(MAX_LIST_BYTES + 1).read_to_end(&mut buf),
    )
    .await;
    match read {
        Err(_) => return Err(Error::Timeout(target.to_string())),
        Ok(Err(e)) => {
            return Err(Error::Lost(target.to_string(), e.to_string()));
        }
        Ok(Ok(_)) => {}
    }
    let truncated = buf.len() as u64 > MAX_LIST_BYTES;
    if truncated {
        // The rest of the listing is not wanted: the library closes the data connection and the
        // next command reads the reply of this one.
        drop(data);
    } else {
        timed(target, data.finish())
            .await?
            .map_err(|e| op_err(target, lang::pick("listing", "listowanie"), &e))?;
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = Vec::new();
    let mut more = truncated;
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if lines.len() >= MAX_LIST_LINES {
            more = true;
            break;
        }
        lines.push(line.to_string());
    }
    // A cut listing may end with half a line.
    if truncated {
        lines.pop();
    }
    Ok((lines, more))
}

/// Goes to `dir`; an error means it is not a directory that can be entered.
async fn enter(s: &mut Stream, target: &str, dir: &str) -> Result<bool> {
    match timed(target, s.cwd(dir)).await? {
        Ok(()) => Ok(true),
        Err(FtpError::UnexpectedResponse(_)) => Ok(false),
        Err(e) => Err(op_err(target, "CWD", &e)),
    }
}

/// The working directory as the server reports it.
async fn pwd(s: &mut Stream, target: &str) -> Result<Option<String>> {
    match timed(target, s.pwd()).await? {
        Ok(p) if p.starts_with('/') && !p.chars().any(char::is_control) => {
            let p = p.replace("\"\"", "\"");
            Ok(Some(match p.trim_end_matches('/') {
                "" => "/".to_string(),
                t => t.to_string(),
            }))
        }
        Ok(_) | Err(FtpError::UnexpectedResponse(_)) => Ok(None),
        Err(e) => Err(op_err(target, "PWD", &e)),
    }
}

/// Reads the directory `dir`: enters it (which also resolves a link) and lists the working
/// directory without a path argument, because some servers treat characters of a path in `LIST`
/// as a pattern or as `ls` options.
async fn read_dir(s: &mut Stream, target: &str, mlsd: bool, dir: &str) -> Result<DirRead> {
    if !enter(s, target, dir).await? {
        return Err(Error::NotADirectory(dir.to_string()));
    }
    let path = pwd(s, target).await?.unwrap_or_else(|| dir.to_string());
    let (lines, truncated) = read_lines(s, target, if mlsd { "MLSD" } else { "LIST" }).await?;
    let mut items = Vec::new();
    let mut bad = 0;
    for line in &lines {
        match parse_line(line, mlsd) {
            Some(Ok(item)) => items.push(item),
            Some(Err(())) => bad += 1,
            None => {}
        }
    }
    Ok(DirRead {
        path,
        items,
        bad,
        truncated,
    })
}

/// Finds `name` in `dir`. An entry missing from a cut listing cannot be ruled out, so that is an
/// error.
async fn find(
    s: &mut Stream,
    target: &str,
    mlsd: bool,
    dir: &str,
    name: &str,
) -> Result<Option<Item>> {
    let read = read_dir(s, target, mlsd, dir).await?;
    let truncated = read.truncated;
    match read.items.into_iter().find(|i| i.name == name) {
        Some(i) => Ok(Some(i)),
        None if truncated => Err(Error::Server(
            lang::pick(
                "the directory is too large to check the name",
                "katalog jest za duży, żeby sprawdzić nazwę",
            )
            .into(),
        )),
        None => Ok(None),
    }
}

/// What a removal concerns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalKind {
    File,
    Dir,
    /// A symbolic link (removed itself, never its target).
    Link,
}

/// Result of `plan_removal`: what `remove` would remove.
#[derive(Debug, Clone)]
pub struct RemovalPlan {
    pub path: String,
    pub name: String,
    pub kind: RemovalKind,
    /// Items other than directories (files and links), the root included.
    pub files: usize,
    /// Directories, the root included.
    pub dirs: usize,
    /// Paths in removal order, the contents before their directory (`true` marks a directory).
    items: Vec<(String, bool)>,
}

async fn plan(s: &mut Stream, target: &str, mlsd: bool, path: &str) -> Result<RemovalPlan> {
    let path = checked_path(path)?;
    let (parent, name) = split(path);
    let Some(item) = find(s, target, mlsd, parent, name).await? else {
        return Err(Error::Server(lang::tr!(
            "{name}: no such file or directory",
            "{name}: nie ma takiego pliku ani katalogu"
        )));
    };
    let kind = match item.kind {
        Kind::Dir => RemovalKind::Dir,
        Kind::File => RemovalKind::File,
        Kind::Link => RemovalKind::Link,
    };
    let mut plan = RemovalPlan {
        path: path.to_string(),
        name: name.to_string(),
        kind,
        files: 0,
        dirs: 0,
        items: Vec::new(),
    };
    if kind != RemovalKind::Dir {
        plan.files = 1;
        plan.items.push((path.to_string(), false));
        return Ok(plan);
    }
    let too_many = || {
        Error::Server(lang::tr!(
            "the directory has more than {} items",
            "katalog ma więcej niż {} elementów",
            ssh::MAX_FETCH_ITEMS
        ))
    };
    // Depth-first; a directory is added after its contents (`Leave`).
    enum Step {
        Enter(String, usize),
        Leave(String),
    }
    let mut stack = vec![Step::Enter(path.to_string(), 0)];
    while let Some(step) = stack.pop() {
        match step {
            Step::Leave(dir) => {
                plan.dirs += 1;
                plan.items.push((dir, true));
            }
            Step::Enter(dir, depth) => {
                let read = read_dir(s, target, mlsd, &dir).await.map_err(|e| match e {
                    Error::NotADirectory(_) => Error::Server(lang::tr!(
                        "reading the directory: {}",
                        "odczyt katalogu: {}",
                        e
                    )),
                    e => e,
                })?;
                if read.truncated {
                    return Err(too_many());
                }
                if read.bad > 0 {
                    return Err(Error::Server(
                        lang::pick(
                            "the directory has names that cannot be removed one by one",
                            "katalog ma nazwy, których nie da się usunąć pojedynczo",
                        )
                        .into(),
                    ));
                }
                stack.push(Step::Leave(dir.clone()));
                for item in read.items {
                    let child = join(&dir, &item.name);
                    if item.kind == Kind::Dir {
                        if depth + 1 > ssh::MAX_FETCH_DEPTH {
                            return Err(Error::Server(lang::tr!(
                                "the directory is nested deeper than {} levels",
                                "katalog jest zagnieżdżony głębiej niż {} poziomy",
                                ssh::MAX_FETCH_DEPTH
                            )));
                        }
                        stack.push(Step::Enter(child, depth + 1));
                    } else {
                        plan.files += 1;
                        plan.items.push((child, false));
                    }
                }
                if plan.items.len() + stack.len() > ssh::MAX_FETCH_ITEMS {
                    return Err(too_many());
                }
            }
        }
    }
    Ok(plan)
}

impl Client {
    /// The directory for a path from the interface: `~` and `~/...` start in the home directory.
    fn dir_path(&self, dir: &str) -> Result<String> {
        let dir = if dir == "~" {
            self.home().to_string()
        } else if let Some(rest) = dir.strip_prefix("~/") {
            join(self.home(), rest.trim_start_matches('/'))
        } else {
            dir.to_string()
        };
        if dir.trim().is_empty() {
            return Err(Error::NotADirectory(dir));
        }
        plain_path(&dir)?;
        Ok(dir)
    }

    /// Contents of a directory (at most `MAX_ENTRIES` entries; the rest and the names that cannot
    /// be shown are counted in `more`).
    pub async fn list(&self, path: &str) -> Result<Listing> {
        let dir = self.dir_path(path)?;
        let mut c = self.control().await?;
        let (target, mlsd) = (c.target.to_string(), c.mlsd);
        let res = list_in(c.stream(), &target, mlsd, &dir).await;
        c.check(res)
    }

    /// Creates the directory `name` in `dir` and returns its path. A taken name is
    /// `Error::NameTaken`.
    pub async fn make_dir(&self, dir: &str, name: &str) -> Result<String> {
        if !ssh::valid_file_name(name) {
            return Err(Error::InvalidFileName);
        }
        let dir = self.dir_path(dir)?;
        let mut c = self.control().await?;
        let (target, mlsd) = (c.target.to_string(), c.mlsd);
        let s = c.stream();
        let res = async {
            if find(s, &target, mlsd, &dir, name).await?.is_some() {
                return Err(Error::NameTaken(name.to_string()));
            }
            let path = join(&dir, name);
            timed(&target, s.mkdir(&path))
                .await?
                .map_err(|e| op_err(&target, lang::pick("new folder", "nowy katalog"), &e))?;
            Ok(path)
        }
        .await;
        c.check(res)
    }

    /// Gives `path` the name `new_name` in the same directory and returns the new path. A taken
    /// name is `Error::NameTaken` (checked first, because servers differ in whether `RNTO`
    /// replaces the target).
    pub async fn rename_entry(&self, path: &str, new_name: &str) -> Result<String> {
        let path = checked_path(path)?;
        if !ssh::valid_file_name(new_name) {
            return Err(Error::InvalidFileName);
        }
        let (dir, old) = split(path);
        if old == new_name {
            return Ok(path.to_string());
        }
        let dest = join(dir, new_name);
        let mut c = self.control().await?;
        let (target, mlsd) = (c.target.to_string(), c.mlsd);
        let s = c.stream();
        let res = async {
            if find(s, &target, mlsd, dir, new_name).await?.is_some() {
                return Err(Error::NameTaken(new_name.to_string()));
            }
            timed(&target, s.rename(path, dest.as_str()))
                .await?
                .map_err(|e| op_err(&target, lang::pick("rename", "zmiana nazwy"), &e))?;
            Ok(dest)
        }
        .await;
        c.check(res)
    }

    /// Counts what removing `path` would remove (a directory with all its contents; a link only
    /// itself).
    pub async fn plan_removal(&self, path: &str) -> Result<RemovalPlan> {
        let mut c = self.control().await?;
        let (target, mlsd) = (c.target.to_string(), c.mlsd);
        let res = plan(c.stream(), &target, mlsd, path).await;
        c.check(res)
    }

    /// Removes `path` when it still has `files` files and `dirs` directories (the numbers from
    /// `plan_removal` that the user saw); returns what was removed.
    pub async fn remove(&self, path: &str, files: usize, dirs: usize) -> Result<RemovalPlan> {
        let mut c = self.control().await?;
        let (target, mlsd) = (c.target.to_string(), c.mlsd);
        let s = c.stream();
        let res = async {
            let plan = plan(s, &target, mlsd, path).await?;
            if plan.files != files || plan.dirs != dirs {
                return Err(Error::Server(
                    lang::pick(
                        "the contents changed after the question, nothing was removed; try again",
                        "zawartość zmieniła się po pytaniu, nic nie usunięto; spróbuj ponownie",
                    )
                    .into(),
                ));
            }
            let total = plan.items.len();
            for (done, (item, dir)) in plan.items.iter().enumerate() {
                let r = if *dir {
                    timed(&target, s.rmdir(item)).await?
                } else {
                    timed(&target, s.rm(item)).await?
                };
                if let Err(e) = r {
                    let err = op_err(&target, "", &e);
                    if matches!(err, Error::Lost(..)) {
                        return Err(err);
                    }
                    return Err(Error::Server(lang::tr!(
                        "removal stopped after {done} of {total} items: {}",
                        "usuwanie przerwane po {done} z {total} elementów: {}",
                        crate::describe(&e)
                    )));
                }
            }
            Ok(plan)
        }
        .await;
        c.check(res)
    }

    /// Scans the file or directory `path` before a download (the same limits and rules as
    /// `ssh::Sftp::scan`: a link pointed at directly is followed, links inside are skipped).
    pub async fn scan(&self, path: &str) -> Result<Tree> {
        let path = plain_path(path)?;
        let mut c = self.control().await?;
        let (target, mlsd) = (c.target.to_string(), c.mlsd);
        let res = scan_in(c.stream(), &target, mlsd, path).await;
        c.check(res)
    }

    /// Starts sending the file `name` to the directory `dir`. The data goes to a hidden temporary
    /// file, which gets the name only in `Upload::finish`. An existing file is
    /// `Error::FileExists` unless `overwrite`.
    pub async fn begin_upload(&self, dir: &str, name: &str, overwrite: bool) -> Result<Upload> {
        if !ssh::valid_file_name(name) {
            return Err(Error::InvalidFileName);
        }
        let dir = self.dir_path(dir)?;
        let mut conn = self.take_conn().await?;
        let target = self.target().to_string();
        let mlsd = self.mlsd();
        let prepared = async {
            let read = read_dir(&mut conn, &target, mlsd, &dir).await?;
            let existing = read.items.iter().find(|i| i.name == name);
            match existing {
                Some(i) if i.kind == Kind::Dir || !overwrite => {
                    return Err(Error::FileExists(name.to_string()));
                }
                None if read.truncated => {
                    return Err(Error::Server(
                        lang::pick(
                            "the directory is too large to check the name",
                            "katalog jest za duży, żeby sprawdzić nazwę",
                        )
                        .into(),
                    ));
                }
                _ => {}
            }
            let temp = join(&read.path, &ssh::temp_name());
            let stream = timed(&target, conn.put_with_stream(&temp))
                .await?
                .map_err(|e| op_err(&target, lang::pick("upload", "wysyłka"), &e))?;
            Ok((read.path, temp, stream))
        }
        .await;
        let (dir, temp, stream) = match prepared {
            Ok(p) => p,
            Err(e) => {
                if !e.breaks_connection() {
                    self.put_conn(conn);
                }
                return Err(e);
            }
        };
        Ok(Upload {
            client: self.clone(),
            conn: Some(conn),
            stream: Some(stream),
            target: join(&dir, name),
            name: name.to_string(),
            dir,
            temp,
            overwrite,
            written: 0,
        })
    }
}

async fn list_in(s: &mut Stream, target: &str, mlsd: bool, dir: &str) -> Result<Listing> {
    let read = read_dir(s, target, mlsd, dir).await?;
    let mut entries = Vec::new();
    let mut more = read.bad;
    let mut names = HashSet::new();
    let mut checks = 0;
    for item in read.items {
        if !names.insert(item.name.clone()) {
            more += 1;
            continue;
        }
        if entries.len() >= MAX_ENTRIES {
            more += 1;
            continue;
        }
        let kind = match item.kind {
            Kind::Dir => EntryKind::Dir,
            Kind::File => EntryKind::File,
            Kind::Link if checks < MAX_LINK_CHECKS => {
                checks += 1;
                if enter(s, target, &join(&read.path, &item.name)).await? {
                    EntryKind::LinkDir
                } else {
                    EntryKind::Link
                }
            }
            Kind::Link => EntryKind::Link,
        };
        entries.push(Entry {
            name: item.name,
            kind,
            size: (kind == EntryKind::File).then_some(item.size),
        });
    }
    Ok(Listing {
        path: read.path,
        entries,
        more,
    })
}

async fn scan_in(s: &mut Stream, target: &str, mlsd: bool, path: &str) -> Result<Tree> {
    let name = match last_part(path) {
        "" => lang::pick("root-directory", "katalog-glowny").to_string(),
        n => n.to_string(),
    };
    let mut tree = Tree {
        root: path.to_string(),
        name,
        kind: TreeKind::Dir,
        items: Vec::new(),
        size: 0,
        files: 0,
        dirs: 0,
        skipped_links: 0,
        skipped_other: 0,
        unreadable: 0,
    };
    if enter(s, target, path).await? {
        // A link to a directory is resolved by entering it.
        if let Some(p) = pwd(s, target).await? {
            tree.root = p;
        }
    } else {
        let checked = checked_path(path)?;
        let (parent, file) = split(checked);
        let item = find(s, target, mlsd, parent, file).await?.ok_or_else(|| {
            Error::Server(lang::tr!(
                "{checked}: no such file or directory",
                "{checked}: nie ma takiego pliku ani katalogu"
            ))
        })?;
        tree.root = checked.to_string();
        tree.kind = TreeKind::File;
        tree.files = 1;
        tree.size = match item.kind {
            Kind::File => item.size,
            // The size of a link is that of the link; the server tells the size of the target.
            _ => match timed(target, s.size(checked)).await? {
                Ok(n) => n as u64,
                Err(_) => 0,
            },
        };
        return Ok(tree);
    }
    let too_many = || {
        Error::Server(lang::tr!(
            "the directory has more than {} items",
            "katalog ma więcej niż {} elementów",
            ssh::MAX_FETCH_ITEMS
        ))
    };
    let mut path_bytes = 0usize;
    let mut stack: Vec<Vec<String>> = vec![Vec::new()];
    while let Some(rel) = stack.pop() {
        let dir = tree.remote_path(&TreeItem {
            rel: rel.clone(),
            kind: TreeKind::Dir,
            size: 0,
        });
        let read = match read_dir(s, target, mlsd, &dir).await {
            Ok(r) => r,
            Err(e) if rel.is_empty() || e.breaks_connection() => return Err(e),
            Err(_) => {
                tree.unreadable += 1;
                continue;
            }
        };
        if read.truncated {
            return Err(too_many());
        }
        tree.skipped_other += read.bad;
        let mut children = Vec::new();
        for item in read.items {
            let mut child = rel.clone();
            child.push(item.name);
            if item.kind != Kind::Link {
                path_bytes += child.iter().map(String::len).sum::<usize>();
                if path_bytes > MAX_SCAN_PATH_BYTES {
                    return Err(Error::Server(
                        lang::pick(
                            "paths in the directory are too long to download",
                            "ścieżki w katalogu są za długie do pobrania",
                        )
                        .into(),
                    ));
                }
            }
            match item.kind {
                Kind::Dir => {
                    if child.len() > ssh::MAX_FETCH_DEPTH {
                        return Err(Error::Server(lang::tr!(
                            "the directory is nested deeper than {} levels",
                            "katalog jest zagnieżdżony głębiej niż {} poziomy",
                            ssh::MAX_FETCH_DEPTH
                        )));
                    }
                    tree.dirs += 1;
                    tree.items.push(TreeItem {
                        rel: child.clone(),
                        kind: TreeKind::Dir,
                        size: 0,
                    });
                    children.push(child);
                }
                Kind::File => {
                    tree.files += 1;
                    tree.size = tree.size.saturating_add(item.size);
                    tree.items.push(TreeItem {
                        rel: child,
                        kind: TreeKind::File,
                        size: item.size,
                    });
                }
                Kind::Link => tree.skipped_links += 1,
            }
            if tree.items.len() > ssh::MAX_FETCH_ITEMS {
                return Err(too_many());
            }
        }
        stack.extend(children.into_iter().rev());
    }
    Ok(tree)
}

/// A file being sent. Dropped without `finish` or `abort`, it closes its connection, and the
/// temporary file may stay on the server.
pub struct Upload {
    client: Client,
    conn: Option<Stream>,
    stream: Option<Transfer>,
    dir: String,
    temp: String,
    target: String,
    name: String,
    overwrite: bool,
    written: u64,
}

impl Upload {
    /// Bytes sent so far.
    pub fn written(&self) -> u64 {
        self.written
    }

    /// Full path of the target file.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Sends the next chunk.
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        let target = self.client.target().to_string();
        let Some(stream) = self.stream.as_mut() else {
            return Err(Error::Closed);
        };
        match tokio::time::timeout(OP_TIMEOUT, stream.write_all(data)).await {
            Err(_) => Err(Error::Timeout(target)),
            Ok(Err(e)) => Err(Error::Lost(target, e.to_string())),
            Ok(Ok(())) => {
                self.written += data.len() as u64;
                Ok(())
            }
        }
    }

    /// Ends the transfer and gives the file its name. With `overwrite` an existing file is removed
    /// first (FTP has no rename that replaces a file on every server); otherwise a file that
    /// appeared in the meantime stays and the upload is `Error::FileExists`.
    pub async fn finish(mut self) -> Result<()> {
        let target = self.client.target().to_string();
        let mlsd = self.client.mlsd();
        let (Some(mut stream), Some(mut conn)) = (self.stream.take(), self.conn.take()) else {
            return Err(Error::Closed);
        };
        let res = async {
            match tokio::time::timeout(OP_TIMEOUT, stream.flush()).await {
                Err(_) => return Err(Error::Timeout(target.clone())),
                Ok(Err(e)) => return Err(Error::Lost(target.clone(), e.to_string())),
                Ok(Ok(())) => {}
            }
            timed(&target, stream.finish())
                .await?
                .map_err(|e| op_err(&target, lang::pick("upload", "wysyłka"), &e))?;
            let existing = find(&mut conn, &target, mlsd, &self.dir, &self.name).await?;
            if let Some(item) = existing {
                if !self.overwrite || item.kind == Kind::Dir {
                    return Err(Error::FileExists(self.name.clone()));
                }
                timed(&target, conn.rm(&self.target))
                    .await?
                    .map_err(|e| op_err(&target, lang::pick("overwrite", "nadpisanie"), &e))?;
            }
            timed(
                &target,
                conn.rename(self.temp.as_str(), self.target.as_str()),
            )
            .await?
            .map_err(|e| op_err(&target, lang::pick("rename", "zmiana nazwy"), &e))?;
            Ok(())
        }
        .await;
        match &res {
            Ok(()) => self.client.put_conn(conn),
            Err(e) if !e.breaks_connection() => {
                let _ = timed(&target, conn.rm(&self.temp)).await;
                self.client.put_conn(conn);
            }
            Err(_) => {}
        }
        res
    }

    /// Stops the upload and removes the temporary file (if the connection is still alive).
    pub async fn abort(mut self) {
        let target = self.client.target().to_string();
        // Closing the data connection ends the transfer; the next command reads its reply.
        drop(self.stream.take());
        if let Some(mut conn) = self.conn.take() {
            let _ = timed(&target, conn.rm(&self.temp)).await;
        }
    }
}

/// A file being downloaded, with its own connection.
pub struct FtpFile {
    client: Client,
    conn: Option<Stream>,
    stream: Option<Transfer>,
}

impl ssh::FetchSource for Client {
    type File = FtpFile;

    async fn open_file(&self, path: &str) -> std::result::Result<FtpFile, String> {
        plain_path(path).map_err(|e| e.to_string())?;
        let mut conn = self.take_conn().await.map_err(|e| e.to_string())?;
        let target = self.target().to_string();
        match timed(&target, conn.retr_as_stream(path)).await {
            Ok(Ok(stream)) => Ok(FtpFile {
                client: self.clone(),
                conn: Some(conn),
                stream: Some(stream),
            }),
            Ok(Err(e)) => {
                let err = op_err(&target, lang::pick("download", "pobieranie"), &e);
                if !err.breaks_connection() {
                    self.put_conn(conn);
                }
                Err(err.to_string())
            }
            Err(e) => Err(e.to_string()),
        }
    }
}

impl ssh::FetchRead for FtpFile {
    async fn read_chunk(&mut self, buf: &mut [u8]) -> std::result::Result<usize, String> {
        let target = self.client.target().to_string();
        let Some(stream) = self.stream.as_mut() else {
            return Ok(0);
        };
        let n = match tokio::time::timeout(OP_TIMEOUT, stream.read(buf)).await {
            Err(_) => return Err(Error::Timeout(target).to_string()),
            Ok(Err(e)) => return Err(Error::Lost(target, e.to_string()).to_string()),
            Ok(Ok(n)) => n,
        };
        if n > 0 {
            return Ok(n);
        }
        // End of data: only the reply of the server says whether the whole file arrived.
        let stream = self.stream.take().expect("checked above");
        match timed(&target, stream.finish()).await {
            Ok(Ok(())) => {
                if let Some(conn) = self.conn.take() {
                    self.client.put_conn(conn);
                }
                Ok(0)
            }
            Ok(Err(e)) => {
                if code(&e).is_some()
                    && let Some(conn) = self.conn.take()
                {
                    self.client.put_conn(conn);
                }
                Err(op_err(&target, lang::pick("download", "pobieranie"), &e).to_string())
            }
            Err(e) => Err(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_checked() {
        assert!(checked_path("/a/b").is_ok());
        assert_eq!(checked_path("/a/b/").unwrap(), "/a/b");
        assert!(checked_path("/").is_err());
        assert!(checked_path("a/b").is_err());
        assert!(checked_path("/a/../b").is_err());
        assert!(checked_path("/a/./b").is_err());
        assert!(checked_path("/a//b").is_err());
        // A line break would end the command and start another one.
        assert!(checked_path("/a\r\nDELE /b").is_err());
        assert!(plain_path("/x\n").is_err());
        assert!(plain_path("/").is_ok());
    }

    #[test]
    fn paths_split() {
        assert_eq!(split("/a"), ("/", "a"));
        assert_eq!(split("/a/b c"), ("/a", "b c"));
        assert_eq!(join("/", "a"), "/a");
        assert_eq!(join("/a", "b"), "/a/b");
    }

    #[test]
    fn listing_lines_are_parsed() {
        let mlsd = |l| parse_line(l, true);
        assert!(mlsd("type=cdir;modify=20201019151930; /home/u").is_none());
        assert!(mlsd("type=pdir;modify=20201019151930; /home").is_none());
        let d = mlsd("type=dir;modify=20201019151930;UNIX.mode=0755; my dir")
            .unwrap()
            .unwrap();
        assert_eq!((d.name.as_str(), d.kind), ("my dir", Kind::Dir));
        let f = mlsd("type=file;size=42;modify=20201019151930; a;b.txt")
            .unwrap()
            .unwrap();
        assert_eq!(
            (f.name.as_str(), f.kind, f.size),
            ("a;b.txt", Kind::File, 42)
        );
        let ls = |l| parse_line(l, false);
        assert!(ls("total 12").is_none());
        let f = ls("-rw-r--r--    1 1000     1000           12 Dec 17 10:00 notes.txt")
            .unwrap()
            .unwrap();
        assert_eq!(
            (f.name.as_str(), f.kind, f.size),
            ("notes.txt", Kind::File, 12)
        );
        let l = ls("lrwxrwxrwx    1 0        0               4 Dec 17 10:00 www -> /srv")
            .unwrap()
            .unwrap();
        assert_eq!((l.name.as_str(), l.kind), ("www", Kind::Link));
        let d = ls("12-17-26  10:00AM       <DIR>          Reports")
            .unwrap()
            .unwrap();
        assert_eq!((d.name.as_str(), d.kind), ("Reports", Kind::Dir));
    }
}
