//! Reading the state of the server for the files panel: the current directory of the shell (a
//! separate exec channel with a fixed command) and the content of a directory over SFTP.

use std::collections::HashSet;
use std::time::Duration;

use russh::ChannelMsg;
use russh_sftp::protocol::FileType;

use crate::sftp::{Sftp, describe, is_no_such_file, join};
use crate::{Error, Result, Session};

/// Maximum number of directory entries returned to the interface; the rest is only counted.
pub const MAX_ENTRIES: usize = 5000;
/// Maximum number of directory entries read from the server (returned and counted); the read ends
/// after that.
const MAX_LIST_SCAN: usize = 100_000;
/// Maximum number of symbolic links in one directory for which we check whether they point to a
/// directory (each is a separate request to the server).
const MAX_LINK_CHECKS: usize = 200;
/// Limit of the time and of the output size of the command that reads the directory of the shell.
const CWD_TIMEOUT: Duration = Duration::from_secs(10);
const CWD_OUTPUT: usize = 8192;

/// POSIX sh script that looks for the directory of the shell of this session. Every tab has its own
/// connection, so under the `sshd` process of this connection the only process with a terminal is
/// the shell of the tab (the exec channel has no terminal). It returns the directory of the process
/// in the foreground of the terminal (e.g. a subshell), and when that is unreadable (another user
/// after `sudo`), the directory of the shell itself. The parent of the script is either `sshd` or
/// the shell of the user that runs the command (e.g. fish), hence two levels. It works only on
/// Linux (`/proc`). The script is in one line, without apostrophes, backslashes and exclamation
/// marks, because it first passes through the shell of the user (bash, zsh, fish, tcsh).
const CWD_SCRIPT: &str = "st() { s=$(cat /proc/$1/stat 2>/dev/null) || return 1; echo ${s##*)}; }; \
pp=$(set -- $(st $PPID); echo $2); \
for parent in $PPID $pp; do for d in /proc/[0-9]*; do p=${d#/proc/}; set -- $(st $p); \
[ $# -ge 6 ] || continue; [ \"$2\" = \"$parent\" ] || continue; [ \"$5\" != 0 ] || continue; \
for c in $6 $p; do w=$(readlink /proc/$c/cwd 2>/dev/null) && [ -n \"$w\" ] && { printf %s \"$w\"; exit 0; }; done; \
done; done; exit 1";

/// Kind of a directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Dir,
    File,
    /// Symbolic link to a directory (it can be expanded).
    LinkDir,
    /// Link to a file, dangling or not checked.
    Link,
    Other,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub kind: EntryKind,
    pub size: Option<u64>,
}

/// Content of a directory: the full path, the entries (at most `MAX_ENTRIES`) and the number of
/// skipped ones.
#[derive(Debug, Clone)]
pub struct Listing {
    pub path: String,
    pub entries: Vec<Entry>,
    pub more: usize,
}

impl Session {
    /// Runs `command` in a separate channel of the target and returns its output (at most `limit`
    /// bytes) and the exit code. After `timeout` the channel is closed and the result is
    /// `Error::Timeout`.
    pub async fn exec_capture(
        &self,
        command: &str,
        limit: usize,
        timeout: Duration,
    ) -> Result<(Vec<u8>, Option<u32>)> {
        let target = self.handles.last().expect("at least one hop");
        let timed_out = || {
            Error::Timeout(lang::pick("the command on the server", "polecenie na serwerze").into())
        };
        // The limit covers opening the channel too: a server that never confirms it must not hold
        // the caller (e.g. the file panel waiting for the directory of the shell).
        let deadline = tokio::time::Instant::now() + timeout;
        let mut channel = tokio::time::timeout_at(deadline, target.channel_open_session())
            .await
            .map_err(|_| timed_out())??;
        let run = async {
            channel.exec(true, command).await?;
            let mut out = Vec::new();
            let mut code = None;
            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { data } => {
                        let room = limit.saturating_sub(out.len());
                        out.extend_from_slice(&data[..data.len().min(room)]);
                    }
                    ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
                    ChannelMsg::Failure => {
                        return Err(Error::Protocol(
                            lang::pick(
                                "the server rejected the command",
                                "serwer odrzucił polecenie",
                            )
                            .into(),
                        ));
                    }
                    ChannelMsg::Close => break,
                    _ => {}
                }
            }
            Ok((out, code))
        };
        let res = tokio::time::timeout_at(deadline, run)
            .await
            .unwrap_or_else(|_| Err(timed_out()));
        // The channel does not close by itself: left open it counts towards `MaxSessions`.
        if res.is_err() {
            let _ = channel.close().await;
        }
        res
    }

    /// Current directory of the shell of this session (Linux servers only). `None` when it cannot
    /// be determined; an error only on a problem with the connection.
    pub async fn shell_cwd(&self) -> Result<Option<String>> {
        let command = format!("sh -c '{CWD_SCRIPT}'");
        let (out, code) = self.exec_capture(&command, CWD_OUTPUT, CWD_TIMEOUT).await?;
        if code != Some(0) {
            return Ok(None);
        }
        Ok(String::from_utf8(out)
            .ok()
            .filter(|p| p.starts_with('/') && !p.chars().any(char::is_control)))
    }
}

fn kind_of(t: FileType) -> EntryKind {
    match t {
        FileType::Dir => EntryKind::Dir,
        FileType::File => EntryKind::File,
        FileType::Symlink => EntryKind::Link,
        FileType::Other => EntryKind::Other,
    }
}

impl Sftp {
    /// Content of the directory `path` (a path as in `remote_dir`, resolved by the server). Links
    /// to directories are recognised (up to `MAX_LINK_CHECKS` per directory). Names that cannot be
    /// shown as a separate entry (empty, with `/`, repeated, e.g. two names outside UTF-8 turned
    /// into the same text) are skipped and counted in `more`. Reading ends after `MAX_LIST_SCAN`
    /// entries, so for a very large directory `more` is a lower bound.
    pub async fn list(&self, path: &str) -> Result<Listing> {
        let requested =
            crate::sftp::remote_dir(path).ok_or(Error::NotADirectory(path.trim().to_string()))?;
        let path = match self.inner.canonicalize(requested.as_str()).await {
            Ok(p) => p,
            Err(e) if is_no_such_file(&e) => return Err(Error::NotADirectory(requested)),
            Err(e) => {
                return Err(Error::Sftp(lang::tr!(
                    "directory: {}",
                    "katalog: {}",
                    describe(&e)
                )));
            }
        };
        // OpenSSH also resolves a path to a directory that does not exist, so its absence shows up
        // only here.
        let read = match self
            .read_dir_limited(path.as_str(), MAX_ENTRIES, MAX_LIST_SCAN)
            .await
        {
            Ok(d) => d,
            Err(e) if is_no_such_file(&e) => return Err(Error::NotADirectory(path)),
            Err(e) => {
                return Err(Error::Sftp(lang::tr!(
                    "reading the directory: {}",
                    "odczyt katalogu: {}",
                    describe(&e)
                )));
            }
        };
        let mut entries = Vec::new();
        let mut more = read.extra + read.bad;
        let mut names = HashSet::new();
        let mut checks = 0;
        for item in read.items {
            if !names.insert(item.name.clone()) {
                more += 1;
                continue;
            }
            let mut kind = kind_of(item.attrs.file_type());
            if kind == EntryKind::Link && checks < MAX_LINK_CHECKS {
                checks += 1;
                if let Ok(target) = self.inner.metadata(join(&path, &item.name)).await
                    && target.is_dir()
                {
                    kind = EntryKind::LinkDir;
                }
            }
            let size = (kind == EntryKind::File)
                .then_some(item.attrs.size)
                .flatten();
            entries.push(Entry {
                name: item.name,
                kind,
                size,
            });
        }
        Ok(Listing {
            path,
            entries,
            more,
        })
    }
}
