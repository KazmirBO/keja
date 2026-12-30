//! Synchronization of the encrypted file through a folder (e.g. Syncthing, Nextcloud, a network
//! drive).
//!
//! The file is opaque to this crate: we compare the SHA-256 hashes of three versions: the local
//! one, the remote one and the base one (the hash from the moment of the last successful
//! synchronization). A change on one side is an ordinary upload or download, a change on both sides
//! is a conflict resolved by the user, and the replaced version then stays next to the file as
//! `*.conflict-<time>`.
//!
//! The hashes alone do not tell whether a new remote file was made from ours: with Syncthing or
//! Nextcloud the folder is a local copy, so two computers can both upload to "their" folder, and
//! the tool later keeps one of the two files. The caller, who can read the content, checks that
//! before a download (`model::lineage`).

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{}", lang::tr!("I/O error: {}", "błąd wejścia/wyjścia: {}", .0))]
    Io(#[from] io::Error),
    #[error("{}", lang::tr!("the local hosts file is missing", "brak lokalnego pliku z hostami"))]
    LocalMissing,
    #[error("{}", lang::tr!("there is no remote file to download", "brak zdalnego pliku do pobrania"))]
    RemoteMissing,
    #[error("{}", lang::tr!("the sync folder does not exist: {}", "folder synchronizacji nie istnieje: {}", .0.display()))]
    NoFolder(PathBuf),
    #[error("{}", lang::tr!("the operation requires resolving the conflict first", "operacja wymaga rozstrzygnięcia konfliktu"))]
    Conflict,
    #[error("{}", lang::tr!("the file in the sync folder is not a regular file: {}", "plik w folderze synchronizacji nie jest zwykłym plikiem: {}", .0.display()))]
    NotRegular(PathBuf),
    #[error("{}", lang::tr!("the file is too large for a hosts file (over 64 MiB): {}", "plik jest za duży na plik z hostami (ponad 64 MiB): {}", .0.display()))]
    TooLarge(PathBuf),
    #[error("{}", lang::tr!("the file in the sync folder changed in the meantime, try again", "plik w folderze synchronizacji zmienił się w trakcie, spróbuj ponownie"))]
    Changed,
}

pub type Result<T> = std::result::Result<T, Error>;

/// State relative to the sync folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// There is no file in the folder yet.
    RemoteMissing,
    InSync,
    /// Changed only locally: can be uploaded.
    LocalChanged,
    /// Changed only remotely: can be downloaded.
    RemoteChanged,
    /// Changed on both sides since the last synchronization.
    Conflict,
}

/// Resolution of a conflict: which version wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keep {
    Local,
    Remote,
}

/// Name of the file in the sync folder.
const REMOTE_NAME: &str = "hosts.mrm";

/// Largest file the synchronization reads into memory. A real hosts file has from a few to a few
/// hundred KiB; a larger file in the shared folder (foreign or damaged) is rejected before it is
/// read, instead of taking all the memory every few dozen seconds.
pub const MAX_FILE: u64 = 64 * 1024 * 1024;

pub fn remote_path(folder: &Path) -> PathBuf {
    folder.join(REMOTE_NAME)
}

/// SHA-256 hash of the file (hex) or `None` when there is no file.
pub fn file_hash(path: &Path) -> Result<Option<String>> {
    Ok(read_capped(path)?.map(|bytes| hash_bytes(&bytes)))
}

/// SHA-256 hash (hex) of bytes already read from a file.
pub fn hash_bytes(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Reads the whole file if it is a regular file not larger than `MAX_FILE`; `None` when there is no
/// file. The read also enforces the limit (`take`), because the file may have grown between the
/// size check and the read.
pub fn read_capped(path: &Path) -> Result<Option<Vec<u8>>> {
    let Some(checked) = regular_metadata(path)? else {
        return Ok(None);
    };
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    // The path may have been replaced (e.g. by a link to another file of the user) between the
    // check and the opening: what was opened must be the very file that was checked.
    if !same_file(&checked, &file.metadata()?) {
        return Err(Error::NotRegular(path.to_owned()));
    }
    let mut data = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_FILE {
        return Err(Error::TooLarge(path.to_owned()));
    }
    Ok(Some(data))
}

/// Reads the file from the sync folder (`None` when it is not there yet). The result is the only
/// version of the remote file that the further decision relies on: the check and the download use
/// the same bytes, not further reads of a file that someone may be changing right now.
pub fn read_remote(folder: &Path) -> Result<Option<Vec<u8>>> {
    if !folder.is_dir() {
        return Err(Error::NoFolder(folder.to_owned()));
    }
    read_capped(&remote_path(folder))
}

/// Metadata of `path` when it exists and is a regular file not larger than `MAX_FILE`. A link, a
/// FIFO, a device and a directory are the `NotRegular` error, checked before opening (opening a
/// FIFO blocks, and a link would allow pulling any file of the user into a shared folder).
fn regular_metadata(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_file() && m.len() > MAX_FILE => {
            Err(Error::TooLarge(path.to_owned()))
        }
        Ok(m) if m.file_type().is_file() => Ok(Some(m)),
        Ok(_) => Err(Error::NotRegular(path.to_owned())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Whether the metadata of the opened file belongs to the file checked by `regular_metadata`.
#[cfg(unix)]
fn same_file(checked: &fs::Metadata, opened: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    opened.file_type().is_file() && checked.dev() == opened.dev() && checked.ino() == opened.ino()
}

/// Whether the metadata of the opened file belongs to the file checked by `regular_metadata`.
/// Stable Rust gives no file index on Windows, so only the type is compared there.
#[cfg(not(unix))]
fn same_file(_checked: &fs::Metadata, opened: &fs::Metadata) -> bool {
    opened.file_type().is_file()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Determines the state from the hashes of the local, remote and base file.
pub fn classify(local: Option<&str>, remote: Option<&str>, base: Option<&str>) -> Status {
    match (local, remote) {
        (_, None) => Status::RemoteMissing,
        (Some(l), Some(r)) if l == r => Status::InSync,
        (None, Some(_)) => Status::RemoteChanged,
        (Some(l), Some(r)) => match base {
            Some(b) if l == b => Status::RemoteChanged,
            Some(b) if r == b => Status::LocalChanged,
            // No base (the first synchronization) or both sides differ from the base.
            _ => Status::Conflict,
        },
    }
}

pub fn status(local: &Path, folder: &Path, base: Option<&str>) -> Result<Status> {
    if !folder.is_dir() {
        return Err(Error::NoFolder(folder.to_owned()));
    }
    let l = file_hash(local)?;
    let r = file_hash(&remote_path(folder))?;
    Ok(classify(l.as_deref(), r.as_deref(), base))
}

fn timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Free name of a conflict copy next to `path`. Two copies in the same second get a counter so that
/// the second does not overwrite the first.
fn conflict_copy(path: &Path) -> PathBuf {
    let stamp = timestamp();
    (0u32..)
        .map(|n| {
            let mut name = path.as_os_str().to_owned();
            if n == 0 {
                name.push(format!(".conflict-{stamp}"));
            } else {
                name.push(format!(".conflict-{stamp}-{n}"));
            }
            PathBuf::from(name)
        })
        .find(|p| !p.exists())
        .expect("infinite iterator")
}

/// Unique name of a temporary file next to `to`: `.<name>.<pid>-<nanoseconds>-<counter>.tmp`.
fn tmp_path(to: &Path) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut name = std::ffi::OsString::from(".");
    name.push(to.file_name().unwrap_or_default());
    name.push(format!(
        ".{}-{nanos}-{}.tmp",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    to.with_file_name(name)
}

/// Copies `from` to `to` atomically: a temporary file with a unique name next to the target
/// (`create_new`, so without following a link and without sharing the file with another machine on
/// a network drive; mode 0600 on Unix), `fsync`, `rename` and `fsync` of the directory. On error
/// the temporary file is removed.
fn copy_atomic(from: &Path, to: &Path) -> Result<()> {
    let data = read_capped(from)?.ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
    write_atomic(to, &data)
}

/// `fs::rename` that waits a moment on Windows for a program that holds one of the files open (the
/// client that synchronizes the folder, an antivirus): there the rename is refused until the file
/// is closed. The `vault` crate has the same function.
fn rename(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(windows)]
    for wait in [50, 100, 150] {
        match fs::rename(from, to) {
            // ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION
            Err(e) if matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
                std::thread::sleep(std::time::Duration::from_millis(wait));
            }
            done => return done,
        }
    }
    fs::rename(from, to)
}

/// Writes `data` to `to` atomically, like `copy_atomic`.
fn write_atomic(to: &Path, data: &[u8]) -> Result<()> {
    let mut tmp = tmp_path(to);
    let mut tries = 0;
    let mut f = loop {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        match opts.open(&tmp) {
            Ok(f) => break f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && tries < 8 => {
                tries += 1;
                tmp = tmp_path(to);
            }
            Err(e) => return Err(e.into()),
        }
    };
    let done = f
        .write_all(data)
        .and_then(|()| f.sync_all())
        .and_then(|()| {
            drop(f);
            rename(&tmp, to)
        });
    if let Err(e) = done {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    #[cfg(unix)]
    {
        let dir = match to.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        let _ = fs::File::open(dir).and_then(|d| d.sync_all());
    }
    Ok(())
}

/// Uploads the local file to the folder. If the remote file holds changes that are not in the base
/// (`base`, the hash from the last synchronization), its copy goes to `*.conflict-*`. An ordinary
/// upload after a local change (the remote file equals the base) creates no copy. Returns the new
/// base hash.
pub fn push(local: &Path, folder: &Path, base: Option<&str>) -> Result<String> {
    if !folder.is_dir() {
        return Err(Error::NoFolder(folder.to_owned()));
    }
    let local_hash = file_hash(local)?.ok_or(Error::LocalMissing)?;
    let remote = remote_path(folder);
    if let Some(rh) = file_hash(&remote)?
        && rh != local_hash
        && Some(rh.as_str()) != base
    {
        copy_atomic(&remote, &conflict_copy(&remote))?;
    }
    copy_atomic(local, &remote)?;
    Ok(local_hash)
}

/// Number of base copies kept. When two computers uploaded to their own copies of the folder, the
/// last synchronized version is not in the history of the other one, but an earlier one is.
pub const BASE_COPIES: usize = 10;

/// Copy no. `n` (0 is the newest) of the versions from the last synchronizations (the base) next to
/// the local file, for a three-way merge after a conflict. It is the encrypted file itself, so it
/// needs no protection of its own.
pub fn base_copy(local: &Path, n: usize) -> PathBuf {
    let mut name = local.as_os_str().to_owned();
    name.push(".sync-base");
    if n > 0 {
        name.push(format!(".{n}"));
    }
    PathBuf::from(name)
}

/// Keeps `data` (the version both sides have after a synchronization, or the one from the folder that
/// the user's choice or a merge replaces) as the newest base copy; the oldest one drops out. A version
/// that is already the newest one changes nothing.
pub fn save_base(local: &Path, data: &[u8]) -> Result<()> {
    if let Ok(Some(newest)) = read_capped(&base_copy(local, 0)) {
        if newest == data {
            return Ok(());
        }
        for n in (0..BASE_COPIES - 1).rev() {
            match rename(&base_copy(local, n), &base_copy(local, n + 1)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
    }
    write_atomic(&base_copy(local, 0), data)
}

/// The base copies, the newest first. A copy that cannot be read is skipped.
pub fn read_bases(local: &Path) -> Vec<Vec<u8>> {
    (0..BASE_COPIES)
        .filter_map(|n| read_capped(&base_copy(local, n)).ok().flatten())
        .collect()
}

/// Removes the base copies (another sync folder, sync turned off, or a new password or key list,
/// which the old copies do not have); a missing copy is not an error.
pub fn forget_base(local: &Path) -> Result<()> {
    for n in 0..BASE_COPIES {
        match fs::remove_file(base_copy(local, n)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
    }
    Ok(())
}

/// Keeps `data` (a version that a merge replaces) next to `path` as `*.conflict-<time>`.
pub fn keep_conflict_copy(path: &Path, data: &[u8]) -> Result<PathBuf> {
    let copy = conflict_copy(path);
    write_atomic(&copy, data)?;
    Ok(copy)
}

/// Copy of the local version from before a download. There is one and it is overwritten by the next
/// download; it is not a conflict copy.
pub fn pre_pull_copy(local: &Path) -> PathBuf {
    let mut name = local.as_os_str().to_owned();
    name.push(".before-pull");
    PathBuf::from(name)
}

/// Downloads the remote file into the place of the local one. The local version, if it holds
/// changes outside the base, stays as `*.conflict-*`. Regardless of that the current local version
/// goes (atomically) to `pre_pull_copy`, because the remote file may turn out to be useless.
/// Returns the new base hash.
pub fn pull(local: &Path, folder: &Path, base: Option<&str>) -> Result<String> {
    let remote = remote_path(folder);
    let remote_hash = file_hash(&remote)?.ok_or(Error::RemoteMissing)?;
    if let Some(lh) = file_hash(local)?
        && lh != remote_hash
        && Some(lh.as_str()) != base
    {
        copy_atomic(local, &conflict_copy(local))?;
    }
    if local.exists() {
        copy_atomic(local, &pre_pull_copy(local))?;
    }
    copy_atomic(&remote, local)?;
    Ok(remote_hash)
}

/// Downloads the remote version given as bytes (`remote`, read once by `read_remote` and checked by
/// the caller) into the place of the local file whose current content is `local`. Copies of the
/// local version as in `pull`, but from the same bytes; with `base` `None` the local version always
/// gets its conflict copy, also one uploaded before (a conflict that the user resolves). Returns the
/// new base hash.
pub fn pull_bytes(
    local: &Path,
    local_data: Option<&[u8]>,
    remote: &[u8],
    base: Option<&str>,
) -> Result<String> {
    let remote_hash = hash_bytes(remote);
    if let Some(data) = local_data {
        let lh = hash_bytes(data);
        if lh != remote_hash && Some(lh.as_str()) != base {
            write_atomic(&conflict_copy(local), data)?;
        }
        write_atomic(&pre_pull_copy(local), data)?;
    }
    write_atomic(local, remote)?;
    Ok(remote_hash)
}

/// Uploads the local version given as bytes to the folder, like `push`. `expected_remote` is the
/// hash of the remote file on which the decision to upload was based (`None`: there was no file).
/// When the file in the folder is already different, nothing is written (`Error::Changed`), because
/// a conflict copy could skip a version that nobody has seen. As in `pull_bytes`, with `base` `None`
/// the replaced file always gets its conflict copy. Returns the new base hash.
pub fn push_bytes(
    local_data: &[u8],
    folder: &Path,
    base: Option<&str>,
    expected_remote: Option<&str>,
) -> Result<String> {
    if !folder.is_dir() {
        return Err(Error::NoFolder(folder.to_owned()));
    }
    let local_hash = hash_bytes(local_data);
    let remote = remote_path(folder);
    let current = read_capped(&remote)?;
    let current_hash = current.as_deref().map(hash_bytes);
    // In the meantime someone (e.g. the automatic upload) uploaded exactly this version.
    if current_hash.as_deref() == Some(local_hash.as_str()) {
        return Ok(local_hash);
    }
    if current_hash.as_deref() != expected_remote {
        return Err(Error::Changed);
    }
    if let (Some(data), Some(rh)) = (&current, &current_hash)
        && Some(rh.as_str()) != base
    {
        write_atomic(&conflict_copy(&remote), data)?;
    }
    write_atomic(&remote, local_data)?;
    Ok(local_hash)
}

/// Performs the synchronization according to the state. In a conflict it requires `keep`, in the
/// other cases `keep` is ignored. Returns the state from before the action and the new base hash
/// (`None` when nothing was done).
pub fn sync(
    local: &Path,
    folder: &Path,
    base: Option<&str>,
    keep: Option<Keep>,
) -> Result<(Status, Option<String>)> {
    let st = status(local, folder, base)?;
    let new_base = match (st, keep) {
        (Status::InSync, _) => file_hash(local)?,
        (Status::RemoteMissing | Status::LocalChanged, _) => Some(push(local, folder, base)?),
        (Status::RemoteChanged, _) => Some(pull(local, folder, base)?),
        (Status::Conflict, Some(Keep::Local)) => Some(push(local, folder, base)?),
        (Status::Conflict, Some(Keep::Remote)) => Some(pull(local, folder, base)?),
        (Status::Conflict, None) => return Err(Error::Conflict),
    };
    Ok((st, new_base))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dirs {
        root: PathBuf,
        local: PathBuf,
        folder: PathBuf,
    }

    impl Dirs {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!("mrm-sync-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let folder = root.join("remote");
            fs::create_dir_all(&folder).unwrap();
            Self {
                local: root.join("hosts.mrm"),
                folder,
                root,
            }
        }
        fn remote(&self) -> PathBuf {
            remote_path(&self.folder)
        }
        fn conflicts(&self, dir: &Path) -> usize {
            fs::read_dir(dir)
                .unwrap()
                .filter(|e| {
                    e.as_ref()
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .contains(".conflict-")
                })
                .count()
        }
    }

    impl Drop for Dirs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn classify_covers_all_cases() {
        use Status::*;
        assert_eq!(classify(Some("a"), None, None), RemoteMissing);
        assert_eq!(classify(Some("a"), Some("a"), Some("x")), InSync);
        assert_eq!(classify(Some("b"), Some("a"), Some("a")), LocalChanged);
        assert_eq!(classify(Some("a"), Some("b"), Some("a")), RemoteChanged);
        assert_eq!(classify(Some("b"), Some("c"), Some("a")), Conflict);
        assert_eq!(classify(Some("b"), Some("c"), None), Conflict);
        assert_eq!(classify(None, Some("c"), None), RemoteChanged);
    }

    #[test]
    fn first_sync_pushes_then_stays_in_sync() {
        let d = Dirs::new("first");
        fs::write(&d.local, b"v1").unwrap();
        let (st, base) = sync(&d.local, &d.folder, None, None).unwrap();
        assert_eq!(st, Status::RemoteMissing);
        assert_eq!(fs::read(d.remote()).unwrap(), b"v1");
        let (st, _) = sync(&d.local, &d.folder, base.as_deref(), None).unwrap();
        assert_eq!(st, Status::InSync);
    }

    #[test]
    fn local_edit_is_pushed_and_remote_edit_is_pulled() {
        let d = Dirs::new("edits");
        fs::write(&d.local, b"v1").unwrap();
        let (_, base) = sync(&d.local, &d.folder, None, None).unwrap();

        fs::write(&d.local, b"v2-local").unwrap();
        let (st, base) = sync(&d.local, &d.folder, base.as_deref(), None).unwrap();
        assert_eq!(st, Status::LocalChanged);
        assert_eq!(fs::read(d.remote()).unwrap(), b"v2-local");

        fs::write(d.remote(), b"v3-remote").unwrap();
        let (st, base) = sync(&d.local, &d.folder, base.as_deref(), None).unwrap();
        assert_eq!(st, Status::RemoteChanged);
        assert_eq!(fs::read(&d.local).unwrap(), b"v3-remote");
        assert_eq!(base, file_hash(&d.local).unwrap());
        // An ordinary upload and an ordinary download leave no conflict copy on either side.
        assert_eq!(d.conflicts(&d.root), 0);
        assert_eq!(d.conflicts(&d.folder), 0);
    }

    #[test]
    fn pull_keeps_one_overwritten_copy_of_the_local_version() {
        let d = Dirs::new("prepull");
        fs::write(&d.local, b"v1").unwrap();
        let (_, base) = sync(&d.local, &d.folder, None, None).unwrap();
        fs::write(d.remote(), b"v2-remote").unwrap();
        let (_, base) = sync(&d.local, &d.folder, base.as_deref(), None).unwrap();
        assert_eq!(fs::read(pre_pull_copy(&d.local)).unwrap(), b"v1");
        fs::write(d.remote(), b"v3-remote").unwrap();
        sync(&d.local, &d.folder, base.as_deref(), None).unwrap();
        // There is one copy and it is of the version overwritten last; it is not a conflict copy.
        assert_eq!(fs::read(pre_pull_copy(&d.local)).unwrap(), b"v2-remote");
        assert_eq!(d.conflicts(&d.root), 0);
    }

    #[test]
    fn conflict_copies_in_the_same_second_do_not_overwrite_each_other() {
        let d = Dirs::new("samesecond");
        fs::write(&d.local, b"L").unwrap();
        fs::write(d.remote(), b"R1").unwrap();
        push(&d.local, &d.folder, None).unwrap();
        fs::write(d.remote(), b"R2").unwrap();
        push(&d.local, &d.folder, None).unwrap();
        assert_eq!(d.conflicts(&d.folder), 2);
    }

    #[test]
    fn conflict_needs_a_choice_and_keeps_the_loser() {
        let d = Dirs::new("conflict");
        fs::write(&d.local, b"v1").unwrap();
        let (_, base) = sync(&d.local, &d.folder, None, None).unwrap();
        fs::write(&d.local, b"local-edit").unwrap();
        fs::write(d.remote(), b"remote-edit").unwrap();

        assert!(matches!(
            sync(&d.local, &d.folder, base.as_deref(), None),
            Err(Error::Conflict)
        ));
        // The refusal changed nothing.
        assert_eq!(fs::read(&d.local).unwrap(), b"local-edit");
        assert_eq!(fs::read(d.remote()).unwrap(), b"remote-edit");

        sync(&d.local, &d.folder, base.as_deref(), Some(Keep::Remote)).unwrap();
        assert_eq!(fs::read(&d.local).unwrap(), b"remote-edit");
        assert_eq!(
            d.conflicts(&d.root),
            1,
            "the local version stays as a conflict copy"
        );
        let saved = fs::read_dir(&d.root)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.to_string_lossy().contains(".conflict-"))
            .unwrap();
        assert_eq!(fs::read(saved).unwrap(), b"local-edit");
    }

    #[test]
    fn keeping_local_preserves_remote_copy() {
        let d = Dirs::new("keeplocal");
        fs::write(&d.local, b"v1").unwrap();
        let (_, base) = sync(&d.local, &d.folder, None, None).unwrap();
        fs::write(&d.local, b"L").unwrap();
        fs::write(d.remote(), b"R").unwrap();
        sync(&d.local, &d.folder, base.as_deref(), Some(Keep::Local)).unwrap();
        assert_eq!(fs::read(d.remote()).unwrap(), b"L");
        assert_eq!(d.conflicts(&d.folder), 1);
    }

    #[test]
    fn errors_for_missing_pieces() {
        let d = Dirs::new("errors");
        assert!(matches!(
            push(&d.local, &d.folder, None),
            Err(Error::LocalMissing)
        ));
        assert!(matches!(
            pull(&d.local, &d.folder, None),
            Err(Error::RemoteMissing)
        ));
        assert!(matches!(
            status(&d.local, &d.root.join("missing"), None),
            Err(Error::NoFolder(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn push_does_not_follow_symlink_and_keeps_file_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = Dirs::new("symlink");
        let victim = d.root.join("victim.txt");
        fs::write(&victim, b"untouched").unwrap();
        // The former fixed name of the temporary file must not redirect the write.
        std::os::unix::fs::symlink(&victim, d.folder.join("hosts.mrm.tmp")).unwrap();
        fs::write(&d.local, b"v1").unwrap();
        push(&d.local, &d.folder, None).unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        assert_eq!(fs::read(d.remote()).unwrap(), b"v1");
        assert!(!fs::symlink_metadata(d.remote()).unwrap().is_symlink());
        let mode = fs::metadata(d.remote()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // No temporary files are left besides the link.
        let tmps = fs::read_dir(&d.folder)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".tmp")
            })
            .count();
        assert_eq!(tmps, 1);
    }

    #[test]
    fn failed_copy_leaves_no_temp_file() {
        let d = Dirs::new("tmpclean");
        fs::write(&d.local, b"v1").unwrap();
        // A target that is a directory: the temporary file is created and `rename` fails.
        fs::create_dir_all(d.remote()).unwrap();
        assert!(copy_atomic(&d.local, &d.remote()).is_err());
        let tmps = fs::read_dir(&d.folder)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".tmp")
            })
            .count();
        assert_eq!(tmps, 0);
    }

    #[test]
    fn pull_into_missing_local_file_works() {
        let d = Dirs::new("pullnew");
        fs::write(d.remote(), b"remote").unwrap();
        let (st, base) = sync(&d.local, &d.folder, None, None).unwrap();
        assert_eq!(st, Status::RemoteChanged);
        assert_eq!(fs::read(&d.local).unwrap(), b"remote");
        assert!(base.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_as_remote_file_is_rejected() {
        let d = Dirs::new("symlink-remote");
        let secret = d.root.join("secret");
        fs::write(&secret, b"hidden").unwrap();
        std::os::unix::fs::symlink(&secret, d.remote()).unwrap();
        fs::write(&d.local, b"local").unwrap();
        assert!(matches!(file_hash(&d.remote()), Err(Error::NotRegular(_))));
        assert!(matches!(
            status(&d.local, &d.folder, None),
            Err(Error::NotRegular(_))
        ));
        assert!(push(&d.local, &d.folder, Some("other")).is_err());
        assert!(sync(&d.local, &d.folder, Some("other"), Some(Keep::Local)).is_err());
        assert!(pull(&d.local, &d.folder, None).is_err());
        assert_eq!(d.conflicts(&d.folder), 0);
    }

    #[test]
    fn oversized_remote_file_is_rejected_before_reading() {
        let d = Dirs::new("toolarge");
        fs::write(&d.local, b"local").unwrap();
        // Sparse file: a size above the limit without taking space on the disk.
        let f = fs::File::create(d.remote()).unwrap();
        f.set_len(MAX_FILE + 1).unwrap();
        drop(f);
        assert!(matches!(file_hash(&d.remote()), Err(Error::TooLarge(_))));
        assert!(matches!(read_remote(&d.folder), Err(Error::TooLarge(_))));
        assert!(matches!(
            status(&d.local, &d.folder, None),
            Err(Error::TooLarge(_))
        ));
        assert!(sync(&d.local, &d.folder, None, Some(Keep::Remote)).is_err());
        assert_eq!(fs::read(&d.local).unwrap(), b"local");
        // The message gives the same limit as the constant.
        assert_eq!(MAX_FILE, 64 * 1024 * 1024);
    }

    #[test]
    fn pull_bytes_writes_exactly_the_checked_bytes() {
        let d = Dirs::new("pullbytes");
        fs::write(&d.local, b"v1").unwrap();
        let base = hash_bytes(b"v1");
        // The file in the folder changes after the read: the version that was read is downloaded.
        fs::write(d.remote(), b"v2-remote").unwrap();
        let read = read_remote(&d.folder).unwrap().unwrap();
        fs::write(d.remote(), b"truncated").unwrap();
        let new_base = pull_bytes(&d.local, Some(b"v1"), &read, Some(&base)).unwrap();
        assert_eq!(fs::read(&d.local).unwrap(), b"v2-remote");
        assert_eq!(new_base, hash_bytes(b"v2-remote"));
        assert_eq!(fs::read(pre_pull_copy(&d.local)).unwrap(), b"v1");
        assert_eq!(d.conflicts(&d.root), 0);
        // Local changes outside the base stay as a conflict copy.
        pull_bytes(&d.local, Some(b"local-change"), b"v3", Some(&base)).unwrap();
        assert_eq!(d.conflicts(&d.root), 1);
    }

    #[test]
    fn push_bytes_refuses_when_remote_changed_after_decision() {
        let d = Dirs::new("pushbytes");
        fs::write(d.remote(), b"r1").unwrap();
        let r1 = hash_bytes(b"r1");
        // The remote file unchanged relative to the decision: an upload without a conflict copy (r1
        // is the base).
        let h = push_bytes(b"l1", &d.folder, Some(&r1), Some(&r1)).unwrap();
        assert_eq!(h, hash_bytes(b"l1"));
        assert_eq!(fs::read(d.remote()).unwrap(), b"l1");
        assert_eq!(d.conflicts(&d.folder), 0);
        // Someone saved a new version after the decision: nothing is overwritten.
        fs::write(d.remote(), b"r2").unwrap();
        assert!(matches!(
            push_bytes(b"l2", &d.folder, Some(&h), Some(&h)),
            Err(Error::Changed)
        ));
        assert_eq!(fs::read(d.remote()).unwrap(), b"r2");
        // The same version is already in the folder: success without a write.
        assert_eq!(
            push_bytes(b"r2", &d.folder, None, None).unwrap(),
            hash_bytes(b"r2")
        );
        // A resolved conflict: the remote version outside the base stays as a copy.
        let r2 = hash_bytes(b"r2");
        push_bytes(b"l3", &d.folder, Some(&h), Some(&r2)).unwrap();
        assert_eq!(fs::read(d.remote()).unwrap(), b"l3");
        assert_eq!(d.conflicts(&d.folder), 1);
        // No file in the folder and no file in the decision.
        fs::remove_file(d.remote()).unwrap();
        push_bytes(b"l4", &d.folder, None, None).unwrap();
        assert_eq!(fs::read(d.remote()).unwrap(), b"l4");
    }

    #[cfg(unix)]
    #[test]
    fn fifo_as_remote_file_does_not_block() {
        let d = Dirs::new("fifo");
        let ok = std::process::Command::new("mkfifo")
            .arg(d.remote())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            return;
        }
        let path = d.remote();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(file_hash(&path));
        });
        let res = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("file_hash hung on a FIFO");
        assert!(matches!(res, Err(Error::NotRegular(_))));
    }

    #[test]
    fn base_copies_keep_the_last_versions_newest_first() {
        let d = Dirs::new("base");
        assert!(read_bases(&d.local).is_empty());
        for n in 0..BASE_COPIES + 3 {
            save_base(&d.local, format!("v{n}").as_bytes()).unwrap();
        }
        // The same version again does not push an older one out.
        save_base(&d.local, format!("v{}", BASE_COPIES + 2).as_bytes()).unwrap();
        let kept: Vec<String> = read_bases(&d.local)
            .into_iter()
            .map(|v| String::from_utf8(v).unwrap())
            .collect();
        let want: Vec<String> = (3..BASE_COPIES + 3)
            .rev()
            .map(|n| format!("v{n}"))
            .collect();
        assert_eq!(kept, want);
        forget_base(&d.local).unwrap();
        assert!(read_bases(&d.local).is_empty());
        forget_base(&d.local).unwrap();
    }

    #[test]
    fn conflict_copies_from_bytes_do_not_overwrite_each_other() {
        let d = Dirs::new("keep-copy");
        let a = keep_conflict_copy(&d.local, b"a").unwrap();
        let b = keep_conflict_copy(&d.local, b"b").unwrap();
        assert_ne!(a, b);
        assert_eq!(fs::read(a).unwrap(), b"a");
        assert_eq!(fs::read(b).unwrap(), b"b");
    }
}
