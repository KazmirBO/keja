//! Sending files over SFTP in a separate channel of an existing connection (without another login,
//! through bastions too).
//!
//! A file first goes to a hidden temporary file in the target directory and gets its proper name
//! only after all the data is received. So an interrupted upload does not leave a cut-off file
//! under the proper name, and a file that must not be overwritten is not touched even for a moment.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use russh::ChannelMsg;
use russh_sftp::client::error::Error as SftpErr;
use russh_sftp::client::fs::File;
use russh_sftp::client::{Config, RawSftpSession, SftpSession};
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::fetch::is_bidi_control;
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
/// Writes sent ahead without waiting for their answers. With the 16 of the library (512 KiB) an
/// upload cannot go faster than 512 KiB per round trip, i.e. 10 MiB/s at 50 ms; 64 fill the 2 MiB
/// window of the channel.
const WRITES_AHEAD: usize = 64;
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

/// Longest text of a server quoted in a message, in characters.
const MAX_SERVER_TEXT: usize = 300;

/// Text of a server in one row to quote in a message, without control characters and the ones that
/// change the direction of text: with them the server could rewrite the sentence around its text.
pub fn server_text(raw: &str) -> String {
    let rows: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    rows.join(" ")
        .chars()
        .filter(|c| !c.is_control() && !is_bidi_control(*c))
        .take(MAX_SERVER_TEXT)
        .collect()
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
            let msg = server_text(&s.error_message);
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
        // The words of the library for a request whose channel is gone.
        SftpErr::UnexpectedBehavior(m) if m == "sender dropped" || m == "session closed" => {
            lang::pick("connection lost", "połączenie przerwane").to_string()
        }
        SftpErr::UnexpectedBehavior(m) => m.clone(),
        other => other.to_string(),
    }
}

/// Like `describe`, for an error of reading or writing an open file. An answer of the server comes
/// here only as its text.
pub(crate) fn describe_io(e: &io::Error) -> String {
    match e.get_ref().and_then(|e| e.downcast_ref::<SftpErr>()) {
        Some(e) => describe(e),
        None => server_text(&e.to_string()),
    }
}

fn sftp_err(what: &str, e: SftpErr) -> Error {
    Error::Sftp(format!("{what}: {}", describe(&e)))
}

/// An upload over a directory of the same name (never a question about replacing it).
fn dir_named(name: &str) -> Error {
    Error::Sftp(lang::tr!(
        "the target directory contains a directory named {name}",
        "w katalogu docelowym jest katalog o nazwie {name}"
    ))
}

/// An error of writing to a file already opened. OpenSSH answers a full disk and a used up quota
/// only with "Failure", so the text names them.
fn write_err(e: std::io::Error) -> Error {
    let msg = describe_io(&e);
    let bare = msg.is_empty() || msg.eq_ignore_ascii_case("failure");
    Error::Sftp(if bare {
        lang::pick(
            "the server could not save the data (its disk or the quota of the account may be full)",
            "serwer nie mógł zapisać danych (być może brakuje miejsca na jego dysku albo wyczerpał się limit konta)",
        )
        .into()
    } else {
        lang::tr!("write: {msg}", "zapis: {msg}")
    })
}

pub(crate) fn is_no_such_file(e: &SftpErr) -> bool {
    matches!(e, SftpErr::Status(s) if s.status_code == StatusCode::NoSuchFile)
}

/// Whether the error is an answer of the server about this one request, and not a lost connection or
/// no answer at all.
pub(crate) fn server_answered(e: &SftpErr) -> bool {
    matches!(e, SftpErr::Status(s)
        if !matches!(s.status_code, StatusCode::NoConnection | StatusCode::ConnectionLost))
}

/// Unique name of a hidden temporary file. It does not depend on the name of the file being sent,
/// so it does not exceed the name length limit; opening with `EXCLUDE` rules a collision out.
pub fn temp_name() -> String {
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
    /// Set when the server closes one of the channels.
    closed: Arc<AtomicBool>,
    /// The directory of the last upload, so that a batch of small files does not ask about it
    /// before every one of them.
    target: Mutex<Option<TargetDir>>,
}

/// A checked target directory of uploads.
struct TargetDir {
    /// As given by the user (`remote_dir`).
    requested: String,
    /// Full path from the server.
    path: String,
    used: Instant,
}

/// How long after the last upload the check of its directory stays valid.
const TARGET_DIR_VALID: Duration = Duration::from_secs(5);

/// Stream of an SFTP channel that notes its end. The library reads all the time and does not tell
/// anyone that the channel is gone; every later request would only fail.
struct Noted<S> {
    inner: S,
    closed: Arc<AtomicBool>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Noted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let got = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(r) = &got
            && (r.is_err() || (buf.filled().len() == before && buf.remaining() > 0))
        {
            self.closed.store(true, Ordering::Relaxed);
        }
        got
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Noted<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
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
        let config = Config {
            max_concurrent_writes: WRITES_AHEAD,
            request_timeout_secs: REQUEST_TIMEOUT_SECS,
            ..Config::default()
        };
        let closed = Arc::new(AtomicBool::new(false));
        let noted = |channel: russh::Channel<russh::client::Msg>| Noted {
            inner: channel.into_stream(),
            closed: closed.clone(),
        };
        let sftp = SftpSession::new_with_config(noted(channel), config)
            .await
            .map_err(|e| sftp_err(lang::pick("starting SFTP", "start SFTP"), e))?;
        // The directory channel is an extra: its absence does not take file uploads away.
        let dirs = match self.sftp_channel().await {
            Ok(Some(channel)) => {
                let raw = RawSftpSession::new(noted(channel));
                raw.set_timeout(REQUEST_TIMEOUT_SECS);
                raw.init().await.ok().map(|_| raw)
            }
            _ => None,
        };
        Ok(Sftp {
            inner: Arc::new(sftp),
            dirs,
            closed,
            target: Mutex::new(None),
        })
    }
}

impl Sftp {
    /// Whether the server closed a channel (e.g. `ChannelTimeout`, a killed `sftp-server`) while the
    /// connection itself may still work: the next operation needs `Session::open_sftp` again.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    /// The checked directory of an upload a moment ago, when it was the same one.
    fn known_target(&self, requested: &str) -> Option<String> {
        let mut last = self.target.lock().expect("target");
        let dir = last
            .as_mut()
            .filter(|d| d.requested == requested && d.used.elapsed() < TARGET_DIR_VALID)?;
        dir.used = Instant::now();
        Some(dir.path.clone())
    }

    /// Full path of the target directory of an upload (`requested` as in `remote_dir`).
    async fn target_dir(&self, requested: String) -> Result<String> {
        if let Some(path) = self.known_target(&requested) {
            return Ok(path);
        }
        let failed = |e| sftp_err(lang::pick("target directory", "katalog docelowy"), e);
        let path = match self.inner.canonicalize(requested.as_str()).await {
            Ok(d) => d,
            Err(e) if is_no_such_file(&e) => return Err(Error::NotADirectory(requested)),
            Err(e) => return Err(failed(e)),
        };
        match self.inner.metadata(path.as_str()).await {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(Error::NotADirectory(path)),
            Err(e) if is_no_such_file(&e) => return Err(Error::NotADirectory(path)),
            Err(e) => return Err(failed(e)),
        }
        *self.target.lock().expect("target") = Some(TargetDir {
            requested,
            path: path.clone(),
            used: Instant::now(),
        });
        Ok(path)
    }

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
        let dir = self.target_dir(requested).await?;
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
                return Err(dir_named(name));
            }
            if !overwrite {
                return Err(Error::FileExists(name.to_string()));
            }
        }
        // An overwritten file keeps its permissions (e.g. the execute bit of a script), its owner
        // and its group (a file replaced by root must stay readable for the service it belongs to).
        let existing = existing.filter(|m| !m.is_symlink());
        let keep_owner = existing.as_ref().and_then(|m| m.uid.zip(m.gid));
        let keep_mode = existing.and_then(|m| m.permissions).map(|p| p & 0o7777);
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
                        keep_owner,
                        written: 0,
                    });
                }
                Err(SftpErr::Status(s)) if s.status_code == StatusCode::Failure => {
                    // `EXCLUDE` gives a general error on a (very unlikely) name collision: we try
                    // with another name.
                    last = Some(SftpErr::Status(s));
                }
                Err(e) => {
                    // The directory may be gone since its last check.
                    *self.target.lock().expect("target") = None;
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
    /// User and group of the replaced file.
    keep_owner: Option<(u32, u32)>,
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
        file.write_all(data).await.map_err(write_err)?;
        self.written += data.len() as u64;
        Ok(())
    }

    /// Waits for all writes to be confirmed, closes the file and gives it its proper name. After an
    /// error the temporary file is removed.
    pub async fn finish(mut self) -> Result<()> {
        // The temporary file stays when it is the only copy of the data that is left.
        let mut keep_temp = false;
        let res = self.complete(&mut keep_temp).await;
        if res.is_err() && !keep_temp {
            let _ = self.sftp.remove_file(self.temp.as_str()).await;
        }
        res
    }

    /// Gives the temporary file the owner and the group of the replaced one. An extra like the
    /// permissions: only root can change the owner, and an ordinary user only the group to one of
    /// their own, so after a refusal at least the group is tried. Returns the bits of the
    /// permissions that may be given back: setuid and setgid only together with the user or the
    /// group they belonged to, otherwise a program would run with the rights of somebody else.
    async fn restore_owner(&self) -> u32 {
        const SETUID: u32 = 0o4000;
        const SETGID: u32 = 0o2000;
        let all = 0o7777;
        let Some((uid, gid)) = self.keep_owner else {
            return all & !(SETUID | SETGID);
        };
        let temp = self.temp.as_str();
        let Ok(now) = self.sftp.symlink_metadata(temp).await else {
            return all & !(SETUID | SETGID);
        };
        if now.uid == Some(uid) && now.gid == Some(gid) {
            return all;
        }
        // SFTP sends both numbers together, so one alone would reset the other.
        let owner = |uid, gid| FileAttributes {
            uid: Some(uid),
            gid: Some(gid),
            ..FileAttributes::empty()
        };
        if self.sftp.set_metadata(temp, owner(uid, gid)).await.is_ok() {
            return all;
        }
        let mut group = now.gid == Some(gid);
        if let Some(own) = now.uid {
            group |= self.sftp.set_metadata(temp, owner(own, gid)).await.is_ok();
        }
        let mut lost = 0;
        if now.uid != Some(uid) {
            lost |= SETUID;
        }
        if !group {
            lost |= SETGID;
        }
        all & !lost
    }

    async fn complete(&mut self, keep_temp: &mut bool) -> Result<()> {
        if let Some(mut file) = self.file.take() {
            file.shutdown().await.map_err(write_err)?;
        }
        // Before the permissions, because a change of the owner clears the setuid bits.
        let allowed = self.restore_owner().await;
        if let Some(mode) = self.keep_mode {
            let attrs = FileAttributes {
                permissions: Some(mode & allowed),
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
            // Atomic replacement when the server has the OpenSSH extension; otherwise the old file is
            // moved aside and removed only after the new one has its name, so a refused rename does
            // not lose both.
            match self.sftp.posix_rename(temp, target).await {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(e) => return Err(sftp_err(lang::pick("renaming", "zmiana nazwy"), e)),
            }
            return self.replace(keep_temp).await;
        }
        // An ordinary rename in SFTP does not replace an existing file, so a file that appeared
        // during the upload stays untouched.
        match self.sftp.rename(temp, target).await {
            Ok(()) => Ok(()),
            Err(e) => {
                if self.sftp.symlink_metadata(target).await.is_ok() {
                    Err(Error::FileExists(self.name.clone()))
                } else {
                    Err(sftp_err(lang::pick("renaming", "zmiana nazwy"), e))
                }
            }
        }
    }

    /// Replaces the target without the rename extension: old file aside, new file in place, old file
    /// removed.
    async fn replace(&self, keep_temp: &mut bool) -> Result<()> {
        let (temp, target) = (self.temp.as_str(), self.target.as_str());
        let dir = target.rsplit_once('/').map_or("", |(d, _)| d);
        let backup = join(if dir.is_empty() { "/" } else { dir }, &temp_name());
        let what = lang::pick("replacing the file", "zastąpienie pliku");
        // A rename moves a directory as well, and one may have taken the name during the upload.
        if self
            .sftp
            .symlink_metadata(target)
            .await
            .is_ok_and(|m| m.is_dir())
        {
            return Err(dir_named(&self.name));
        }
        // After a lost connection nobody knows how far the server got, so both names are given.
        let both = |e: Error| {
            let e = match e {
                Error::Sftp(text) => text,
                e => e.to_string(),
            };
            Error::Sftp(lang::tr!(
                "{e}; the previous file may now be {backup} and the sent one {temp}",
                "{e}; poprzedni plik może mieć teraz nazwę {backup}, a wysłany {temp}"
            ))
        };
        let moved = match self.sftp.rename(target, backup.as_str()).await {
            Ok(()) => true,
            Err(e) if is_no_such_file(&e) => false,
            Err(e @ SftpErr::Status(_)) => return Err(sftp_err(what, e)),
            Err(e) => {
                *keep_temp = true;
                return Err(both(sftp_err(what, e)));
            }
        };
        let Err(e) = self.sftp.rename(temp, target).await else {
            if moved {
                let _ = self.sftp.remove_file(backup.as_str()).await;
            }
            return Ok(());
        };
        let refused = matches!(e, SftpErr::Status(_));
        let err = sftp_err(lang::pick("renaming", "zmiana nazwy"), e);
        if !moved && refused {
            return Err(err);
        }
        if refused && self.sftp.rename(backup.as_str(), target).await.is_ok() {
            return Err(err);
        }
        *keep_temp = true;
        Err(both(err))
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
    fn text_of_a_server_cannot_rewrite_the_message() {
        let e = SftpErr::Status(russh_sftp::protocol::Status {
            id: 1,
            status_code: StatusCode::Failure,
            error_message: format!("quota\r\n\u{202e}\u{1b}[2J exceeded{}", "!".repeat(5000)),
            language_tag: String::new(),
        });
        let text = describe(&e);
        assert!(
            text.starts_with("the operation failed (quota [2J exceeded!"),
            "{text}"
        );
        assert!(text.len() < 400, "{}", text.len());
        let text = write_err(std::io::Error::other("a\u{202e}b\nc")).to_string();
        assert!(text.ends_with("write: ab c"), "{text}");
    }

    #[test]
    fn a_write_that_failed_without_a_reason_names_the_likely_one() {
        for bare in ["Failure", "failure", ""] {
            let text = write_err(std::io::Error::other(bare)).to_string();
            assert!(text.contains("may be full"), "{text}");
        }
        let text = write_err(std::io::Error::other("Disk quota exceeded")).to_string();
        assert!(text.ends_with("write: Disk quota exceeded"), "{text}");
    }

    #[test]
    fn a_lost_channel_is_said_in_words() {
        for raw in ["sender dropped", "session closed"] {
            let e = SftpErr::UnexpectedBehavior(raw.into());
            assert_eq!(describe(&e), "connection lost");
            let text = write_err(e.into()).to_string();
            assert!(text.ends_with("write: connection lost"), "{text}");
        }
        let text = write_err(SftpErr::Timeout.into()).to_string();
        assert!(text.ends_with("did not respond in time"), "{text}");
    }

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
