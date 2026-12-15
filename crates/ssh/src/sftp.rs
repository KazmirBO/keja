//! Sending files over SFTP in a separate channel of an existing connection (without another login,
//! through bastions too).
//!
//! A file first goes to a hidden temporary file in the target directory and gets its proper name
//! only after all the data is received. So an interrupted upload does not leave a cut-off file
//! under the proper name, and a file that must not be overwritten is not touched even for a moment.

use std::sync::Arc;
use std::time::Duration;

use russh::ChannelMsg;
use russh_sftp::client::error::Error as SftpErr;
use russh_sftp::client::fs::File;
use russh_sftp::client::{RawSftpSession, SftpSession};
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use tokio::io::AsyncWriteExt;

use crate::{Error, Result, Session};

/// Longest file name in bytes (the typical limit of file systems).
pub const MAX_NAME_LEN: usize = 255;
/// Longest path of the target directory in bytes.
pub const MAX_DIR_LEN: usize = 4096;
/// Time for the server to answer the request for the `sftp` subsystem.
const SUBSYSTEM_TIMEOUT: Duration = Duration::from_secs(15);
/// Time for an answer to a single SFTP request. Longer than the 10 s default of the library,
/// because on a slow link the answer to a write waits behind the data sent before it.
const REQUEST_TIMEOUT_SECS: u64 = 60;
/// Maximum number of READDIR requests when one directory is read. A server that answers with empty
/// lists and never reports the end of the directory will not hold the listing up forever.
const MAX_DIR_REQUESTS: usize = 10_000;
/// Longest name of a directory entry from the server in bytes. File systems have a limit of 255
/// bytes, and a name outside UTF-8 may grow to three times that after it is turned into text; a
/// longer name is not real and is skipped.
const MAX_ENTRY_NAME: usize = 1024;
/// Message for when the server did not allow opening the channel for reading directories.
fn no_dir_channel() -> &'static str {
    lang::pick(
        "the server did not allow opening the second SFTP channel needed for reading directories",
        "serwer nie pozwolił otworzyć drugiego kanału SFTP potrzebnego do czytania katalogów",
    )
}

/// Whether `name` is fit to be a file name in the target directory: non-empty, without `/`, `\`,
/// control characters and the special names `.` and `..`, at most `MAX_NAME_LEN` bytes. The
/// backslash is a path separator on Windows servers (Win32-OpenSSH): the name `..\x` would leave
/// the target directory there.
pub fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c == '/' || c == '\\' || c.is_control())
}

/// Turns a directory path given by the user into a path for the server: `~` and `~/...` mean the
/// home directory (an SFTP server resolves relative paths from it). `None` for a path that is
/// empty (also only spaces), too long or has control characters. Spaces at the ends are part of
/// the name on the server, so they are not cut.
pub fn remote_dir(dir: &str) -> Option<String> {
    if dir.trim().is_empty() || dir.len() > MAX_DIR_LEN || dir.chars().any(char::is_control) {
        return None;
    }
    let dir = if dir == "~" {
        "."
    } else if let Some(rest) = dir.strip_prefix("~/") {
        match rest.trim_start_matches('/') {
            "" => ".",
            rest => rest,
        }
    } else if dir.starts_with('~') {
        // `~user` (the directory of another user) has no equivalent in SFTP.
        return None;
    } else {
        dir
    };
    Some(dir.to_string())
}

/// Joins a directory and a file name with the `/` character.
pub(crate) fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// Readable description of an SFTP error (status codes in the current language, with the message of
/// the server when it gave one).
pub(crate) fn describe(e: &SftpErr) -> String {
    match e {
        SftpErr::Status(s) => {
            let what = match s.status_code {
                StatusCode::NoSuchFile => lang::pick(
                    "no such file or directory",
                    "nie ma takiego pliku ani katalogu",
                ),
                StatusCode::PermissionDenied => lang::pick("permission denied", "brak uprawnień"),
                StatusCode::NoConnection | StatusCode::ConnectionLost => {
                    lang::pick("connection lost", "połączenie przerwane")
                }
                StatusCode::OpUnsupported => lang::pick(
                    "the server does not support this operation",
                    "serwer nie obsługuje tej operacji",
                ),
                _ => lang::pick("the operation failed", "operacja nie powiodła się"),
            };
            let msg = s.error_message.trim();
            if msg.is_empty() || msg.eq_ignore_ascii_case(&s.status_code.to_string()) {
                what.to_string()
            } else {
                format!("{what} ({msg})")
            }
        }
        SftpErr::Timeout => lang::pick(
            "the server did not respond in time",
            "serwer nie odpowiedział w czasie",
        )
        .to_string(),
        SftpErr::UnexpectedBehavior(m) => m.clone(),
        other => other.to_string(),
    }
}

fn sftp_err(what: &str, e: SftpErr) -> Error {
    Error::Sftp(format!("{what}: {}", describe(&e)))
}

pub(crate) fn is_no_such_file(e: &SftpErr) -> bool {
    matches!(e, SftpErr::Status(s) if s.status_code == StatusCode::NoSuchFile)
}

/// Unique name of a hidden temporary file. It does not depend on the name of the file being sent,
/// so it does not exceed the name length limit; opening with `EXCLUDE` rules a collision out.
pub(crate) fn temp_name() -> String {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    if let Ok(t) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        h.write_u128(t.as_nanos());
    }
    format!(".keja-{:016x}.part", h.finish())
}

/// SFTP session in a channel of the connection. The channel closes together with the connection.
pub struct Sftp {
    pub(crate) inner: Arc<SftpSession>,
    /// Second SFTP channel only for reading directories (`read_dir_limited`).
    /// `SftpSession::read_dir` collects the whole directory in memory until the server reports the
    /// end, so a hostile server could use it to take all the memory of the program, and the high
    /// level of the library gives no access to single READDIR requests. `None` when the server did
    /// not allow opening a second channel (e.g. `MaxSessions`): uploads still work then, and
    /// reading directories returns an error.
    dirs: Option<RawSftpSession>,
}

/// Directory entry read by `read_dir_limited`.
pub(crate) struct DirItem {
    pub name: String,
    pub attrs: FileAttributes,
}

/// Result of `read_dir_limited`.
pub(crate) struct DirRead {
    /// Entries (at most `keep`), without `.` and `..`.
    pub items: Vec<DirItem>,
    /// Entries above `keep`, only counted.
    pub extra: usize,
    /// Skipped names that cannot be a name in a directory: empty, with `/`, longer than
    /// `MAX_ENTRY_NAME`.
    pub bad: usize,
    /// Reading was stopped after `cap` entries or `MAX_DIR_REQUESTS` requests, so the directory may
    /// have more entries than were counted.
    pub truncated: bool,
}

impl Session {
    /// Opens a channel with the `sftp` subsystem at the target (the last hop); `None` when the
    /// server refused it.
    async fn sftp_channel(&self) -> Result<Option<russh::Channel<russh::client::Msg>>> {
        let target = self.handles.last().expect("at least one hop");
        // A server that never confirms the channel must not hold the first upload or the file
        // panel without a limit.
        let mut channel = tokio::time::timeout(SUBSYSTEM_TIMEOUT, target.channel_open_session())
            .await
            .map_err(|_| {
                Error::Timeout(
                    lang::pick("opening the SFTP channel", "otwieranie kanału SFTP").into(),
                )
            })??;
        channel.request_subsystem(true, "sftp").await?;
        // The answer to the subsystem request comes through the channel; other messages may come
        // before it.
        let reply = tokio::time::timeout(SUBSYSTEM_TIMEOUT, async {
            loop {
                match channel.wait().await {
                    Some(ChannelMsg::Success) => return true,
                    Some(ChannelMsg::Failure) | Some(ChannelMsg::Close) | None => return false,
                    Some(_) => continue,
                }
            }
        })
        .await;
        if !matches!(reply, Ok(true)) {
            let _ = channel.close().await;
            return Ok(None);
        }
        Ok(Some(channel))
    }

    /// Opens a channel with the `sftp` subsystem at the target (the last hop) and a second channel
    /// for reading directories. A server without SFTP gives `Error::SftpUnavailable`.
    pub async fn open_sftp(&self) -> Result<Sftp> {
        let channel = self.sftp_channel().await?.ok_or(Error::SftpUnavailable)?;
        let sftp = SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| sftp_err(lang::pick("starting SFTP", "start SFTP"), e))?;
        sftp.set_timeout(REQUEST_TIMEOUT_SECS);
        // The directory channel is an extra: its absence does not take file uploads away.
        let dirs = match self.sftp_channel().await {
            Ok(Some(channel)) => {
                let raw = RawSftpSession::new(channel.into_stream());
                raw.set_timeout(REQUEST_TIMEOUT_SECS);
                raw.init().await.ok().map(|_| raw)
            }
            _ => None,
        };
        Ok(Sftp {
            inner: Arc::new(sftp),
            dirs,
        })
    }
}

impl Sftp {
    /// Reads the directory `path` request by request: keeps `keep` entries, only counts the further
    /// ones and ends after `cap` entries (`truncated`). So the memory is bounded also when the
    /// server never reports the end of the directory.
    pub(crate) async fn read_dir_limited(
        &self,
        path: &str,
        keep: usize,
        cap: usize,
    ) -> std::result::Result<DirRead, SftpErr> {
        let raw = self
            .dirs
            .as_ref()
            .ok_or_else(|| SftpErr::UnexpectedBehavior(no_dir_channel().into()))?;
        let handle = raw.opendir(path).await?.handle;
        let mut out = DirRead {
            items: Vec::new(),
            extra: 0,
            bad: 0,
            truncated: true,
        };
        let mut seen = 0usize;
        let mut res = Ok(());
        'read: for _ in 0..MAX_DIR_REQUESTS {
            match raw.readdir(handle.clone()).await {
                Ok(name) => {
                    for f in name.files {
                        let n = f.filename;
                        if n == "." || n == ".." {
                            continue;
                        }
                        if seen >= cap {
                            break 'read;
                        }
                        seen += 1;
                        if n.is_empty() || n.contains('/') || n.len() > MAX_ENTRY_NAME {
                            out.bad += 1;
                        } else if out.items.len() < keep {
                            out.items.push(DirItem {
                                name: n,
                                attrs: f.attrs,
                            });
                        } else {
                            out.extra += 1;
                        }
                    }
                }
                Err(SftpErr::Status(s)) if s.status_code == StatusCode::Eof => {
                    out.truncated = false;
                    break;
                }
                Err(e) => {
                    res = Err(e);
                    break;
                }
            }
        }
        let _ = raw.close(handle).await;
        res.map(|()| out)
    }

    /// Full path of the home directory (the starting point of the SFTP server).
    pub async fn home(&self) -> Result<String> {
        self.inner
            .canonicalize(".")
            .await
            .map_err(|e| sftp_err(lang::pick("home directory", "katalog domowy"), e))
    }

    /// Starts sending the file `name` to the directory `dir` (a path as in `remote_dir`). When a
    /// file with this name already exists and `overwrite` is false, it returns `Error::FileExists`
    /// and creates nothing. It never replaces a directory with this name.
    pub async fn begin_upload(&self, dir: &str, name: &str, overwrite: bool) -> Result<Upload> {
        if !valid_file_name(name) {
            return Err(Error::InvalidFileName);
        }
        let requested = remote_dir(dir).ok_or(Error::NotADirectory(dir.trim().to_string()))?;
        let dir = match self.inner.canonicalize(requested.as_str()).await {
            Ok(d) => d,
            Err(e) if is_no_such_file(&e) => return Err(Error::NotADirectory(requested)),
            Err(e) => {
                return Err(sftp_err(
                    lang::pick("target directory", "katalog docelowy"),
                    e,
                ));
            }
        };
        match self.inner.metadata(dir.as_str()).await {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(Error::NotADirectory(dir)),
            Err(e) if is_no_such_file(&e) => return Err(Error::NotADirectory(dir)),
            Err(e) => {
                return Err(sftp_err(
                    lang::pick("target directory", "katalog docelowy"),
                    e,
                ));
            }
        }
        let target = join(&dir, name);
        // `lstat`: a symbolic link under this name is an existing file that would be replaced (the
        // new file takes the place of the link, it does not write through it).
        let existing = match self.inner.symlink_metadata(target.as_str()).await {
            Ok(m) => Some(m),
            Err(e) if is_no_such_file(&e) => None,
            Err(e) => {
                return Err(sftp_err(
                    lang::pick("checking the target file", "sprawdzenie pliku docelowego"),
                    e,
                ));
            }
        };
        if let Some(m) = &existing {
            if m.is_dir() {
                return Err(Error::Sftp(lang::tr!(
                    "the target directory contains a directory named {name}",
                    "w katalogu docelowym jest katalog o nazwie {name}"
                )));
            }
            if !overwrite {
                return Err(Error::FileExists(name.to_string()));
            }
        }
        // An overwritten file keeps its permissions (e.g. the execute bit of a script).
        let keep_mode = existing
            .filter(|m| !m.is_symlink())
            .and_then(|m| m.permissions)
            .map(|p| p & 0o7777);
        let flags = OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE;
        // A temporary file that replaces an existing file is created right away with that file's
        // permissions for the group and others (plus read and write for the owner), not with the
        // defaults of the server: the content of the new version of e.g. a 0600 file is not
        // readable by other users of the server during the upload, and when the server rejects the
        // later setting of permissions, the file does not end up more widely accessible than
        // before. A new file gets the default permissions of the server, just like the target file.
        let attrs = FileAttributes {
            permissions: keep_mode.map(|m| (m & 0o777) | 0o600),
            ..FileAttributes::empty()
        };
        let mut last = None;
        for _ in 0..3 {
            let temp = join(&dir, &temp_name());
            match self
                .inner
                .open_with_flags_and_attributes(temp.as_str(), flags, attrs.clone())
                .await
            {
                Ok(file) => {
                    return Ok(Upload {
                        sftp: self.inner.clone(),
                        file: Some(file),
                        temp,
                        target,
                        name: name.to_string(),
                        overwrite,
                        keep_mode,
                        written: 0,
                    });
                }
                Err(SftpErr::Status(s)) if s.status_code == StatusCode::Failure => {
                    // `EXCLUDE` gives a general error on a (very unlikely) name collision: we try
                    // with another name.
                    last = Some(SftpErr::Status(s));
                }
                Err(e) => {
                    return Err(sftp_err(
                        lang::pick("creating the file", "utworzenie pliku"),
                        e,
                    ));
                }
            }
        }
        Err(sftp_err(
            lang::pick("creating the file", "utworzenie pliku"),
            last.expect("at least one attempt"),
        ))
    }
}

/// Started upload of one file. Without `finish` the target file is not created; `abort` removes the
/// temporary file (dropping without `abort` leaves it on the server, e.g. after the connection is
/// lost).
pub struct Upload {
    sftp: Arc<SftpSession>,
    file: Option<File>,
    temp: String,
    target: String,
    name: String,
    overwrite: bool,
    keep_mode: Option<u32>,
    written: u64,
}

impl Upload {
    /// Number of bytes handed over for sending.
    pub fn written(&self) -> u64 {
        self.written
    }

    /// Full path of the target file.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Appends the next chunk of data. The writes are pipelined: an error of an earlier chunk may
    /// show up only at the next one or at `finish`.
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        let file = self.file.as_mut().ok_or_else(|| {
            Error::Sftp(lang::pick("the file is already closed", "plik jest już zamknięty").into())
        })?;
        file.write_all(data)
            .await
            .map_err(|e| Error::Sftp(lang::tr!("write: {e}", "zapis: {e}")))?;
        self.written += data.len() as u64;
        Ok(())
    }

    /// Waits for all writes to be confirmed, closes the file and gives it its proper name. After an
    /// error the temporary file is removed.
    pub async fn finish(mut self) -> Result<()> {
        let res = self.complete().await;
        if res.is_err() {
            let _ = self.sftp.remove_file(self.temp.as_str()).await;
        }
        res
    }

    async fn complete(&mut self) -> Result<()> {
        if let Some(mut file) = self.file.take() {
            file.shutdown()
                .await
                .map_err(|e| Error::Sftp(lang::tr!("write: {e}", "zapis: {e}")))?;
        }
        if let Some(mode) = self.keep_mode {
            let attrs = FileAttributes {
                permissions: Some(mode),
                ..FileAttributes::empty()
            };
            // The permissions are an extra: their absence does not interrupt the upload. The
            // temporary file already has the group and others permissions of the replaced file
            // (`begin_upload`), so when the server refuses it does not become more widely
            // accessible.
            let _ = self.sftp.set_metadata(self.temp.as_str(), attrs).await;
        }
        let (temp, target) = (self.temp.as_str(), self.target.as_str());
        if self.overwrite {
            // Atomic replacement when the server has the OpenSSH extension; otherwise a removal and
            // a rename.
            match self.sftp.posix_rename(temp, target).await {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(e) => return Err(sftp_err(lang::pick("renaming", "zmiana nazwy"), e)),
            }
            match self.sftp.remove_file(target).await {
                Ok(()) => {}
                Err(e) if is_no_such_file(&e) => {}
                Err(e) => {
                    return Err(sftp_err(
                        lang::pick("replacing the file", "zastąpienie pliku"),
                        e,
                    ));
                }
            }
        }
        // An ordinary rename in SFTP does not replace an existing file, so a file that appeared
        // during the upload stays untouched.
        match self.sftp.rename(temp, target).await {
            Ok(()) => Ok(()),
            Err(e) => {
                if !self.overwrite && self.sftp.symlink_metadata(target).await.is_ok() {
                    Err(Error::FileExists(self.name.clone()))
                } else {
                    Err(sftp_err(lang::pick("renaming", "zmiana nazwy"), e))
                }
            }
        }
    }

    /// Aborts the upload and removes the temporary file (errors are ignored: the connection may
    /// already be gone).
    pub async fn abort(mut self) {
        if let Some(mut file) = self.file.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), file.shutdown()).await;
        }
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            self.sftp.remove_file(self.temp.as_str()),
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names() {
        for ok in [
            "a.txt",
            "-file",
            "zażółć gęślą jaźń",
            " space ",
            "a:b",
            &"x".repeat(255),
        ] {
            assert!(valid_file_name(ok), "{ok:?}");
        }
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "/",
            "a\\b",
            "..\\..\\x.bat",
            "a\nb",
            "a\0b",
            "a\u{7f}",
            &"x".repeat(256),
        ] {
            assert!(!valid_file_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn remote_dirs() {
        assert_eq!(remote_dir("~").as_deref(), Some("."));
        assert_eq!(remote_dir("~/").as_deref(), Some("."));
        // A name with spaces at the ends is a different directory.
        assert_eq!(remote_dir("/srv/a ").as_deref(), Some("/srv/a "));
        assert_eq!(remote_dir("~/srv/a").as_deref(), Some("srv/a"));
        assert_eq!(remote_dir("~//srv").as_deref(), Some("srv"));
        assert_eq!(remote_dir("/tmp").as_deref(), Some("/tmp"));
        assert_eq!(remote_dir("data").as_deref(), Some("data"));
        assert_eq!(remote_dir("~root"), None);
        assert_eq!(remote_dir(""), None);
        assert_eq!(remote_dir("  "), None);
        assert_eq!(remote_dir("/a\nb"), None);
        assert_eq!(remote_dir(&"a".repeat(MAX_DIR_LEN + 1)), None);
    }

    #[test]
    fn joining_and_temp_names() {
        assert_eq!(join("/", "a"), "/a");
        assert_eq!(join("/srv", "a"), "/srv/a");
        let (a, b) = (temp_name(), temp_name());
        assert_ne!(a, b);
        assert!(a.starts_with(".keja-") && a.ends_with(".part") && valid_file_name(&a));
    }
}
