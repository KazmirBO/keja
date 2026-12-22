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
    Tree, TreeItem, TreeKind, code, describe, is_broken, op_err, timed,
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
    /// A pipe, a socket or a device: its name is taken, but there is nothing to copy.
    Other,
}

#[derive(Debug, Clone)]
struct Item {
    name: String,
    kind: Kind,
    size: u64,
    /// Unix permissions, when the listing has them.
    mode: Option<u32>,
}

/// Permissions from the first column of an `ls` line (`-rwxr-x---`).
fn ls_mode(line: &str) -> Option<u32> {
    let bits = line.as_bytes().get(1..10)?;
    let mut mode = 0;
    for (i, (&c, set)) in bits.iter().zip(*b"rwxrwxrwx").enumerate() {
        if c == set || (i % 3 == 2 && matches!(c, b's' | b't')) {
            mode |= 0o400 >> i;
        } else if !matches!(c, b'-' | b'S' | b'T') {
            return None;
        }
    }
    Some(mode)
}

/// Forms of `LIST` lines that the parser of the library does not know, turned into the ones it
/// does: a mark after the permissions (`+` for an ACL, `.` for SELinux, `@` on macOS) and years with
/// four digits (an option of IIS).
fn plain_line(line: &str) -> String {
    let b = line.as_bytes();
    if b.len() > 11
        && matches!(b[10], b'+' | b'.' | b'@')
        && b[11] == b' '
        && ls_mode(line).is_some()
    {
        return format!("{} {}", &line[..10], &line[11..]);
    }
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    if b.len() > 11
        && digits(0..2)
        && b[2] == b'-'
        && digits(3..5)
        && b[5] == b'-'
        && digits(6..10)
        && b[10] == b' '
    {
        return format!("{}{}", &line[..6], &line[8..]);
    }
    line.to_string()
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

/// Parses one line of an `MLSD` listing: only the facts `type` and `size` are read, so a fact the
/// program does not need (e.g. a `UNIX.mode` with five digits) cannot make an entry unreadable.
/// `None` for the current and the parent directory, `Some(Err)` for a line that is not understood.
fn parse_mlsd(line: &str) -> Option<std::result::Result<Item, ()>> {
    let (facts, name) = match line.strip_prefix(' ') {
        Some(name) => ("", name),
        None => match line.split_once("; ") {
            Some(parts) => parts,
            None => return Some(Err(())),
        },
    };
    let mut kind = None;
    let mut size = 0;
    let mut mode = None;
    for fact in facts.split(';') {
        let Some((key, value)) = fact.split_once('=') else {
            continue;
        };
        let value = value.to_ascii_lowercase();
        match key.to_ascii_lowercase().as_str() {
            "type" => {
                kind = Some(match value.as_str() {
                    "cdir" | "pdir" => return None,
                    "dir" => Kind::Dir,
                    "file" => Kind::File,
                    "link" => Kind::Link,
                    // Pure-FTPd and ProFTPD: `type=OS.unix=slink:<target>`.
                    v if v.starts_with("os.unix=slink") || v.starts_with("os.unix=symlink") => {
                        Kind::Link
                    }
                    _ => Kind::Other,
                });
            }
            "size" => size = value.parse().unwrap_or(0),
            "unix.mode" => mode = u32::from_str_radix(&value, 8).ok().map(|m| m & 0o777),
            _ => {}
        }
    }
    match kind {
        Some(kind) if usable_name(name) => Some(Ok(Item {
            name: name.to_string(),
            kind,
            size,
            mode,
        })),
        _ => Some(Err(())),
    }
}

/// Parses one line of a listing; `None` for lines that are not entries (`total 12`, the current
/// and the parent directory) and `Some(Err)` for a line that is not understood or has a name that
/// cannot be used, so that a check of a name never takes an unread entry for a free name.
fn parse_line(line: &str, mlsd: bool) -> Option<std::result::Result<Item, ()>> {
    if mlsd {
        return parse_mlsd(line);
    }
    if line.starts_with("total ") {
        return None;
    }
    let line = plain_line(line);
    // The library does not know the types of special files; read as a file, such an entry at least
    // gives its name.
    let special = matches!(line.as_bytes().first(), Some(b's' | b'p' | b'b' | b'c'))
        && ls_mode(&line).is_some();
    let line = if special {
        format!("-{}", &line[1..])
    } else {
        line
    };
    let Ok(file) = ListParser::parse_posix(&line).or_else(|_| ListParser::parse_dos(&line)) else {
        return Some(Err(()));
    };
    let name = file.name().to_string();
    if name == "." || name == ".." {
        return None;
    }
    if !usable_name(&name) {
        return Some(Err(()));
    }
    let kind = if special {
        Kind::Other
    } else if file.is_symlink() {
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
        mode: ls_mode(&line),
    }))
}

/// Runs a listing command and reads at most `MAX_LIST_BYTES` of it. `true` means it was longer.
///
/// A listing over TLS cut short without `close_notify` cannot be told from a complete one here;
/// checks of a single name therefore also ask the server about it (`probe`).
async fn read_lines(s: &mut Stream, cl: &Client, command: &str) -> Result<(Vec<String>, bool)> {
    let target = cl.target();
    let opened = timed(
        target,
        s.custom_data_command(command, &[Status::AboutToSend, Status::AlreadyOpen]),
    )
    .await?;
    let mut data = match opened {
        Ok((_, data)) => data,
        // Some servers answer a listing of an empty directory with "450 No files found" (or
        // 550); the directory itself was entered before. Any other 550 is a refusal to read it.
        Err(e) if code(&e) == Some(450) => return Ok((Vec::new(), false)),
        Err(e)
            if code(&e) == Some(550)
                && command.starts_with("LIST")
                && describe(&e).to_ascii_lowercase().contains("no files") =>
        {
            return Ok((Vec::new(), false));
        }
        Err(e) => return Err(op_err(target, lang::pick("listing", "listowanie"), &e)),
    };
    let mut buf = Vec::new();
    let read = tokio::time::timeout(
        OP_TIMEOUT,
        (&mut data).take(MAX_LIST_BYTES + 1).read_to_end(&mut buf),
    )
    .await;
    match read {
        Err(_) => return Err(Error::Timeout(target.to_string())),
        // A TLS data connection closed without `close_notify` (some servers do that): the reply
        // on the control connection says whether the listing is complete.
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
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
        // "421" (the server closes the connection) is not an answer about the directory.
        Err(e) if is_broken(&e) => Err(op_err(target, "CWD", &e)),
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
        Err(e) if is_broken(&e) => Err(op_err(target, "PWD", &e)),
        Ok(_) | Err(FtpError::UnexpectedResponse(_)) => Ok(None),
        Err(e) => Err(op_err(target, "PWD", &e)),
    }
}

/// `LIST` of the working directory with hidden names. vsftpd leaves out the names that start with a
/// dot unless asked with `-a`, and other servers may refuse the option or take it for a name. Its
/// answer therefore counts only when it has the entry `.`, which every server that understood the
/// option prints; otherwise the session goes back to a plain `LIST`.
async fn list_all(s: &mut Stream, cl: &Client) -> Result<(Vec<String>, bool)> {
    if !cl.plain_list() {
        match read_lines(s, cl, "LIST -a").await {
            Ok((lines, truncated)) if lines.iter().any(|l| l.ends_with(" .")) => {
                return Ok((lines, truncated));
            }
            Err(e) if e.breaks_connection() => return Err(e),
            _ => cl.set_plain_list(),
        }
    }
    read_lines(s, cl, "LIST").await
}

/// Reads the directory `dir`: enters it (which also resolves a link) and lists the working
/// directory without a path argument, because some servers treat characters of a path in `LIST`
/// as a pattern or as `ls` options.
async fn read_dir(s: &mut Stream, cl: &Client, dir: &str) -> Result<DirRead> {
    let target = cl.target();
    if !enter(s, target, dir).await? {
        return Err(Error::NotADirectory(dir.to_string()));
    }
    let path = pwd(s, target).await?.unwrap_or_else(|| dir.to_string());
    let mlsd = cl.mlsd();
    let (lines, truncated) = if mlsd {
        read_lines(s, cl, "MLSD").await?
    } else {
        list_all(s, cl).await?
    };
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

/// Finds `name` in `dir`.
async fn find(s: &mut Stream, cl: &Client, dir: &str, name: &str) -> Result<Option<Item>> {
    let read = read_dir(s, cl, dir).await?;
    find_in(s, cl, &read, name).await
}

/// Finds `name` in a directory that was just read. A name missing from the listing is not free
/// yet: a server may hide it (vsftpd hides names with a leading dot) and a listing may be cut, so
/// the server is asked about the name itself.
async fn find_in(s: &mut Stream, cl: &Client, read: &DirRead, name: &str) -> Result<Option<Item>> {
    if let Some(i) = read.items.iter().find(|i| i.name == name) {
        return Ok(Some(i.clone()));
    }
    match probe(s, cl, &join(&read.path, name), name).await? {
        Probe::Taken(i) => Ok(Some(i)),
        Probe::Free => Ok(None),
        Probe::Unknown => {
            unchecked(read.truncated, read.bad)?;
            Ok(None)
        }
    }
}

/// What the server says about one name.
enum Probe {
    Taken(Item),
    Free,
    /// Neither a file nor a directory was found, but the server has no command that would rule out
    /// something else (a pipe, a link to nowhere).
    Unknown,
}

/// Asks the server about one path: `MLST` when it has it, otherwise `SIZE` (a file) and `CWD` (a
/// directory). Changes the working directory.
async fn probe(s: &mut Stream, cl: &Client, path: &str, name: &str) -> Result<Probe> {
    let target = cl.target();
    let item = |kind, size| Item {
        name: name.to_string(),
        kind,
        size,
        mode: None,
    };
    if cl.mlsd() {
        match timed(target, s.mlst(Some(path))).await? {
            // Only the facts matter: the name comes back as a path on some servers.
            Ok(line) => {
                let facts = line.split_once("; ").map_or("", |(f, _)| f);
                let known = parse_mlsd(&format!("{facts}; x")).and_then(std::result::Result::ok);
                return Ok(Probe::Taken(match known {
                    Some(i) => Item {
                        name: name.to_string(),
                        ..i
                    },
                    None => item(Kind::Other, 0),
                }));
            }
            Err(e) if code(&e) == Some(550) => return Ok(Probe::Free),
            // The reply came, but in a form the library does not understand: the name exists.
            Err(FtpError::BadResponse) => return Ok(Probe::Taken(item(Kind::Other, 0))),
            Err(e) if is_broken(&e) => return Err(op_err(target, "MLST", &e)),
            Err(_) => {}
        }
    }
    match timed(target, s.size(path)).await? {
        Ok(n) => return Ok(Probe::Taken(item(Kind::File, n as u64))),
        Err(FtpError::BadResponse) => return Ok(Probe::Taken(item(Kind::File, 0))),
        Err(e) if is_broken(&e) => return Err(op_err(target, "SIZE", &e)),
        Err(_) => {}
    }
    if enter(s, target, path).await? {
        return Ok(Probe::Taken(item(Kind::Dir, 0)));
    }
    Ok(Probe::Unknown)
}

/// A name missing from a listing is free only when the listing was complete and every line of it
/// was understood.
fn unchecked(truncated: bool, bad: usize) -> Result<()> {
    if truncated {
        return Err(Error::Server(
            lang::pick(
                "the directory is too large to check the name",
                "katalog jest za duży, żeby sprawdzić nazwę",
            )
            .into(),
        ));
    }
    if bad > 0 {
        return Err(Error::Server(
            lang::pick(
                "the directory has entries the program cannot read, so the name cannot be checked",
                "katalog ma wpisy, których program nie umie odczytać, więc nie da się sprawdzić nazwy",
            )
            .into(),
        ));
    }
    Ok(())
}

/// An upload over a directory of the same name (never a question about replacing it).
fn dir_named(name: &str) -> Error {
    Error::Server(lang::tr!(
        "the target directory contains a directory named {name}",
        "w katalogu docelowym jest katalog o nazwie {name}"
    ))
}

/// A subdirectory reached in a walk must be the directory itself: a server that reports a link to
/// a directory as a directory would otherwise lead the walk into the target of the link.
fn same_dir(expected: &str, reported: &str) -> bool {
    let expected = match expected.trim_end_matches('/') {
        "" => "/",
        e => e,
    };
    expected == reported || expected.to_lowercase() == reported.to_lowercase()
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

async fn plan(s: &mut Stream, cl: &Client, path: &str) -> Result<RemovalPlan> {
    let path = checked_path(path)?;
    let (parent, name) = split(path);
    let Some(item) = find(s, cl, parent, name).await? else {
        return Err(Error::Server(lang::tr!(
            "{name}: no such file or directory",
            "{name}: nie ma takiego pliku ani katalogu"
        )));
    };
    let kind = match item.kind {
        Kind::Dir => RemovalKind::Dir,
        Kind::File => RemovalKind::File,
        Kind::Link => RemovalKind::Link,
        Kind::Other => {
            return Err(Error::Server(lang::tr!(
                "{name} is not a file, a directory or a link",
                "{name} nie jest plikiem, katalogiem ani dowiązaniem"
            )));
        }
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
    let mut path_bytes = 0usize;
    let mut stack = vec![Step::Enter(path.to_string(), 0)];
    while let Some(step) = stack.pop() {
        if cl.is_closed() {
            return Err(Error::Closed);
        }
        match step {
            Step::Leave(dir) => {
                plan.dirs += 1;
                plan.items.push((dir, true));
            }
            Step::Enter(dir, depth) => {
                let read = read_dir(s, cl, &dir).await.map_err(|e| match e {
                    Error::NotADirectory(_) => Error::Server(lang::tr!(
                        "reading the directory: {}",
                        "odczyt katalogu: {}",
                        e
                    )),
                    e => e,
                })?;
                if depth > 0 && !same_dir(&dir, &read.path) {
                    return Err(Error::Server(lang::tr!(
                        "{dir} leads to another directory (a link?), nothing was removed",
                        "{dir} prowadzi do innego katalogu (dowiązanie?), nic nie usunięto"
                    )));
                }
                if read.truncated {
                    return Err(too_many());
                }
                if read.bad > 0 || read.items.iter().any(|i| i.kind == Kind::Other) {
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
                    // Inside the loop: one listing may have a hundred thousand names, each with the
                    // whole path of its directory.
                    path_bytes += child.len();
                    if path_bytes > MAX_SCAN_PATH_BYTES
                        || plan.items.len() + stack.len() >= ssh::MAX_FETCH_ITEMS
                    {
                        return Err(too_many());
                    }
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
        let res = list_in(c.stream(), self, &dir).await;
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
        let target = c.target.to_string();
        let s = c.stream();
        let res = async {
            if find(s, self, &dir, name).await?.is_some() {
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
        let target = c.target.to_string();
        let s = c.stream();
        let res = async {
            // On a server that does not tell letter case apart, asking about the new name of
            // `a -> A` would find the file itself, so there only the listing decides.
            let taken = if old.to_lowercase() == new_name.to_lowercase() {
                let read = read_dir(s, self, dir).await?;
                unchecked(read.truncated, read.bad)?;
                read.items.iter().any(|i| i.name == new_name)
            } else {
                find(s, self, dir, new_name).await?.is_some()
            };
            if taken {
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
        let res = plan(c.stream(), self, path).await;
        c.check(res)
    }

    /// Removes `path` when it still has `files` files and `dirs` directories (the numbers from
    /// `plan_removal` that the user saw); returns what was removed.
    pub async fn remove(&self, path: &str, files: usize, dirs: usize) -> Result<RemovalPlan> {
        let mut c = self.control().await?;
        let target = c.target.to_string();
        let s = c.stream();
        let res = async {
            let plan = plan(s, self, path).await?;
            if plan.files != files || plan.dirs != dirs {
                return Err(Error::Server(
                    lang::pick(
                        "the contents changed after the question, nothing was removed; try again",
                        "zawartość zmieniła się po pytaniu, nic nie usunięto; spróbuj ponownie",
                    )
                    .into(),
                ));
            }
            // The walk left the connection in a directory that is about to go; some servers refuse
            // to remove a directory in use.
            let _ = timed(&target, s.cwd("/")).await?;
            let total = plan.items.len();
            for (done, (item, dir)) in plan.items.iter().enumerate() {
                // Closing the session (also by locking the hosts file) stops the removal.
                if self.is_closed() {
                    return Err(Error::Closed);
                }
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
        let res = scan_in(c.stream(), self, path).await;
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
        let prepared = async {
            // A listing of a large directory for every file of a batch costs far more than the
            // files, so once `MLST` has proved itself in this session it is asked alone.
            let (dir, existing) = if self.mlst_proven() {
                if !enter(&mut conn, &target, &dir).await? {
                    return Err(Error::NotADirectory(dir.clone()));
                }
                let dir = pwd(&mut conn, &target).await?.unwrap_or(dir);
                let existing = find_fast(&mut conn, self, &dir, name).await?;
                (dir, existing)
            } else {
                let read = read_dir(&mut conn, self, &dir).await?;
                let existing = find_in(&mut conn, self, &read, name).await?;
                (read.path, existing)
            };
            match &existing {
                Some(i) if i.kind == Kind::Dir => return Err(dir_named(name)),
                Some(_) if !overwrite => return Err(Error::FileExists(name.to_string())),
                _ => {}
            }
            // The new file takes over the permissions of the one it replaces (a 0600 file must not
            // become readable by others). A link has none of its own.
            let free = existing.is_none();
            let mode = existing
                .filter(|i| i.kind == Kind::File)
                .and_then(|i| i.mode);
            let refused = |e: FtpError| op_err(&target, lang::pick("upload", "wysyłka"), &e);
            // Straight under its name goes only a file whose name was just found free.
            let direct = join(&dir, name);
            if free && self.no_rename() {
                let stream = timed(&target, conn.put_with_stream(&direct))
                    .await?
                    .map_err(refused)?;
                return Ok((dir, direct, stream, mode));
            }
            let temp = join(&dir, &ssh::temp_name());
            match timed(&target, conn.put_with_stream(&temp)).await? {
                Ok(stream) => Ok((dir, temp, stream, mode)),
                // Some servers refuse names that start with a dot.
                Err(e) if free && !is_broken(&e) => {
                    let stream = timed(&target, conn.put_with_stream(&direct))
                        .await?
                        .map_err(refused)?;
                    self.set_no_rename();
                    Ok((dir, direct, stream, mode))
                }
                Err(e) => Err(refused(e)),
            }
        }
        .await;
        let (dir, temp, stream, mode) = match prepared {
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
            mode,
            written: 0,
        })
    }
}

/// Finds `name` in the directory `dir` without a listing when `MLST` has proved itself.
async fn find_fast(s: &mut Stream, cl: &Client, dir: &str, name: &str) -> Result<Option<Item>> {
    if cl.mlst_proven() {
        match probe(s, cl, &join(dir, name), name).await? {
            Probe::Taken(i) => return Ok(Some(i)),
            Probe::Free => return Ok(None),
            Probe::Unknown => {}
        }
    }
    find(s, cl, dir, name).await
}

async fn list_in(s: &mut Stream, cl: &Client, dir: &str) -> Result<Listing> {
    let target = cl.target();
    let read = read_dir(s, cl, dir).await?;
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
            Kind::Other => {
                more += 1;
                continue;
            }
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

async fn scan_in(s: &mut Stream, cl: &Client, path: &str) -> Result<Tree> {
    let target = cl.target();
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
        let item = find(s, cl, parent, file).await?.ok_or_else(|| {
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
        if cl.is_closed() {
            return Err(Error::Closed);
        }
        let dir = tree.remote_path(&TreeItem {
            rel: rel.clone(),
            kind: TreeKind::Dir,
            size: 0,
        });
        let read = match read_dir(s, cl, &dir).await {
            Ok(r) => r,
            Err(e) if rel.is_empty() || e.breaks_connection() => return Err(e),
            Err(_) => {
                tree.unreadable += 1;
                continue;
            }
        };
        if !rel.is_empty() && !same_dir(&dir, &read.path) {
            // A link the server reported as a directory: skipped like other links inside.
            if let Some(i) = tree.items.iter().position(|i| i.rel == rel) {
                tree.items.remove(i);
                tree.dirs -= 1;
            }
            tree.skipped_links += 1;
            continue;
        }
        if read.truncated {
            return Err(too_many());
        }
        tree.skipped_other += read.bad;
        let mut children = Vec::new();
        for item in read.items {
            let mut child = rel.clone();
            child.push(item.name);
            if matches!(item.kind, Kind::File | Kind::Dir) {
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
                Kind::Other => tree.skipped_other += 1,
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
    /// Where the data goes; the same as `target` when the server does not allow a rename.
    temp: String,
    target: String,
    name: String,
    overwrite: bool,
    /// Permissions of the replaced file.
    mode: Option<u32>,
    written: u64,
}

/// A failed step of giving the names back and forth: says under which names both versions are.
fn both_left(err: Error, target: &str, backup: &str, temp: &str) -> Error {
    let text = lang::tr!(
        "{err}; the previous file may now be {backup} and the sent one {temp}",
        "{err}; poprzedni plik może mieć teraz nazwę {backup}, a wysłany {temp}"
    );
    if err.breaks_connection() {
        Error::Lost(target.to_string(), text)
    } else {
        Error::Server(text)
    }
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

    /// Ends the transfer and gives the file its name. With `overwrite` the rename goes straight to
    /// the taken name (most servers replace the file in one step), and only after a refusal is the
    /// old file moved aside; otherwise a file that
    /// appeared in the meantime stays and the upload is `Error::FileExists`.
    pub async fn finish(mut self) -> Result<()> {
        let target = self.client.target().to_string();
        let (Some(mut stream), Some(mut conn)) = (self.stream.take(), self.conn.take()) else {
            return Err(Error::Closed);
        };
        // The temporary file stays when it is the only copy of the data that is left.
        let mut keep_temp = false;
        let mut res = async {
            match tokio::time::timeout(OP_TIMEOUT, stream.flush()).await {
                Err(_) => return Err(Error::Timeout(target.clone())),
                Ok(Err(e)) => return Err(Error::Lost(target.clone(), e.to_string())),
                Ok(Ok(())) => {}
            }
            timed(&target, stream.finish())
                .await?
                .map_err(|e| op_err(&target, lang::pick("upload", "wysyłka"), &e))?;
            if let Some(mode) = self.mode {
                // An extra: a server without `SITE CHMOD` refuses it and the upload goes on.
                match timed(
                    &target,
                    conn.site(format!("CHMOD {mode:03o} {}", self.temp)),
                )
                .await?
                {
                    Err(e) if is_broken(&e) => return Err(op_err(&target, "SITE CHMOD", &e)),
                    _ => {}
                }
            }
            if self.temp == self.target {
                return Ok(());
            }
            // The temporary file is surely there and has a hidden name: a server whose `MLST` finds
            // it can also be believed about a name it does not find.
            if self.client.mlsd()
                && !self.client.mlst_proven()
                && timed(&target, conn.mlst(Some(self.temp.as_str())))
                    .await?
                    .is_ok()
            {
                self.client.set_mlst_proven();
            }
            let existing = find_fast(&mut conn, &self.client, &self.dir, &self.name).await?;
            let Some(item) = existing else {
                timed(
                    &target,
                    conn.rename(self.temp.as_str(), self.target.as_str()),
                )
                .await?
                .map_err(|e| {
                    if is_broken(&e) {
                        return op_err(&target, lang::pick("rename", "zmiana nazwy"), &e);
                    }
                    self.client.set_no_rename();
                    Error::NoRename(describe(&e), self.temp.clone(), false)
                })?;
                return Ok(());
            };
            if item.kind == Kind::Dir {
                return Err(dir_named(&self.name));
            }
            if !self.overwrite {
                return Err(Error::FileExists(self.name.clone()));
            }
            match timed(
                &target,
                conn.rename(self.temp.as_str(), self.target.as_str()),
            )
            .await?
            {
                Ok(()) => return Ok(()),
                Err(e) if is_broken(&e) => {
                    return Err(op_err(&target, lang::pick("rename", "zmiana nazwy"), &e));
                }
                // This server does not replace a file by a rename (e.g. IIS).
                Err(_) => {}
            }
            // The old file is moved aside first and removed only after the new one has its name,
            // so a refused rename leaves the old file in place instead of losing both.
            let backup = join(&self.dir, &ssh::temp_name());
            let lost = |e: Error| both_left(e, &target, &backup, &self.temp);
            match timed(&target, conn.rename(self.target.as_str(), backup.as_str())).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    let err = op_err(&target, lang::pick("overwrite", "nadpisanie"), &e);
                    return Err(if err.breaks_connection() {
                        lost(err)
                    } else {
                        err
                    });
                }
                Err(e) => return Err(lost(e)),
            }
            match timed(
                &target,
                conn.rename(self.temp.as_str(), self.target.as_str()),
            )
            .await
            .map_err(&lost)?
            {
                Ok(()) => {
                    let _ = timed(&target, conn.rm(&backup)).await;
                    Ok(())
                }
                Err(e) => {
                    let err = op_err(&target, lang::pick("rename", "zmiana nazwy"), &e);
                    if err.breaks_connection() {
                        return Err(lost(err));
                    }
                    match timed(&target, conn.rename(backup.as_str(), self.target.as_str())).await {
                        Ok(Ok(())) => Err(err),
                        _ => {
                            // Neither name is free to give back: both files stay where they are.
                            keep_temp = true;
                            Err(lost(err))
                        }
                    }
                }
            }
        }
        .await;
        match &mut res {
            Ok(()) => self.client.put_conn(conn),
            Err(e) if !e.breaks_connection() => {
                if !keep_temp {
                    let removed = matches!(timed(&target, conn.rm(&self.temp)).await, Ok(Ok(())));
                    if let Error::NoRename(_, _, left) = e {
                        *left = !removed;
                    }
                }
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
    path: String,
    /// Bytes received so far.
    read: u64,
}

impl ssh::FetchSource for Client {
    type File = FtpFile;

    async fn open_file(&self, path: &str) -> std::result::Result<FtpFile, ssh::OpenError> {
        use ssh::OpenError;
        plain_path(path).map_err(|_| OpenError::File)?;
        // A connection that cannot be opened (e.g. the server allows only one per address) would
        // fail the same way for every other file.
        let mut conn = self
            .take_conn()
            .await
            .map_err(|e| OpenError::Source(e.to_string()))?;
        let target = self.target().to_string();
        match timed(&target, conn.retr_as_stream(path)).await {
            Ok(Ok(stream)) => Ok(FtpFile {
                client: self.clone(),
                conn: Some(conn),
                stream: Some(stream),
                path: path.to_string(),
                read: 0,
            }),
            Ok(Err(e)) => {
                let err = op_err(&target, lang::pick("download", "pobieranie"), &e);
                if err.breaks_connection() {
                    return Err(OpenError::Source(err.to_string()));
                }
                self.put_conn(conn);
                Err(OpenError::File)
            }
            Err(e) => Err(OpenError::Source(e.to_string())),
        }
    }
}

impl ssh::FetchRead for FtpFile {
    async fn read_chunk(&mut self, buf: &mut [u8]) -> std::result::Result<usize, String> {
        let target = self.client.target().to_string();
        let Some(stream) = self.stream.as_mut() else {
            return Ok(0);
        };
        // A TLS data connection closed without `close_notify` (some servers do that): the data may
        // have been cut by someone on the way, so the size is checked below.
        let mut unclean = false;
        let n = match tokio::time::timeout(OP_TIMEOUT, stream.read(buf)).await {
            Err(_) => return Err(Error::Timeout(target).to_string()),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                unclean = true;
                0
            }
            Ok(Err(e)) => return Err(Error::Lost(target, e.to_string()).to_string()),
            Ok(Ok(n)) => n,
        };
        if n > 0 {
            self.read += n as u64;
            return Ok(n);
        }
        // End of data: only the reply of the server says whether the whole file arrived.
        let stream = self.stream.take().expect("checked above");
        match timed(&target, stream.finish()).await {
            Ok(Ok(())) => {
                if let Some(mut conn) = self.conn.take() {
                    if unclean {
                        // The control connection is authenticated, so its answer can be trusted.
                        let size = timed(&target, conn.size(&self.path))
                            .await
                            .map_err(|e| e.to_string())?;
                        if size.is_ok_and(|n| n as u64 > self.read) {
                            return Err(lang::tr!(
                                "the connection was cut before the end of the file",
                                "połączenie zostało przerwane przed końcem pliku"
                            ));
                        }
                    }
                    self.client.put_conn(conn);
                }
                Ok(0)
            }
            Ok(Err(e)) => {
                if code(&e).is_some()
                    && !is_broken(&e)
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
        for dots in [".", ".."] {
            let line = format!("drwxr-xr-x    2 0        0            4096 Dec 22 10:00 {dots}");
            assert!(parse_line(&line, false).is_none());
        }
        let f = ls("-rwxr-x---+   1 0        0               5 Dec 22 10:00 acl.sh")
            .unwrap()
            .unwrap();
        assert_eq!((f.name.as_str(), f.mode), ("acl.sh", Some(0o750)));
        let p = ls("prw-r--r--    1 0        0               0 Dec 22 10:00 pipe")
            .unwrap()
            .unwrap();
        assert_eq!((p.name.as_str(), p.kind), ("pipe", Kind::Other));
        let y = ls("12-17-2026  10:00AM       <DIR>          Reports")
            .unwrap()
            .unwrap();
        assert_eq!((y.name.as_str(), y.kind), ("Reports", Kind::Dir));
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

    #[test]
    fn unread_listing_lines_are_counted() {
        let mlsd = |l| parse_line(l, true);
        let l = mlsd("type=OS.unix=slink:/srv/www;UNIX.mode=0777; www")
            .unwrap()
            .unwrap();
        assert_eq!((l.name.as_str(), l.kind), ("www", Kind::Link));
        let f = mlsd("Type=File;Size=7;UNIX.mode=10644; odd mode")
            .unwrap()
            .unwrap();
        assert_eq!(
            (f.name.as_str(), f.kind, f.size),
            ("odd mode", Kind::File, 7)
        );
        let tty = mlsd("type=OS.unix=chr-13/29; tty").unwrap().unwrap();
        assert_eq!((tty.name.as_str(), tty.kind), ("tty", Kind::Other));
        assert!(matches!(mlsd("size=3; no type"), Some(Err(()))));
        assert!(matches!(mlsd("no facts at all"), Some(Err(()))));
        assert!(matches!(
            parse_line("a line in an unknown format", false),
            Some(Err(()))
        ));
    }

    #[test]
    fn walked_directories_are_compared() {
        assert!(same_dir("/a/b", "/a/b"));
        assert!(same_dir("/a/b/", "/a/b"));
        assert!(same_dir("/A/b", "/a/b"));
        assert!(!same_dir("/a/link", "/srv/www"));
    }
}
