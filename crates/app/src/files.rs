//! Files of a session over SFTP (an SSH session) or FTP (a files tab of an FTP host) behind one
//! interface, so the panel, uploads and downloads do not care which protocol a tab uses.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use uuid::Uuid;

use crate::state::AppState;
use crate::upload::EXISTS;

/// The files of one session.
#[derive(Clone)]
pub(crate) enum Files {
    Sftp(Arc<ssh::Sftp>),
    Ftp(ftp::Client),
}

/// An error for the interface (`message`) and for the diagnostic log (`log`, without file names,
/// paths and server texts).
pub(crate) struct FileErr {
    pub message: String,
    pub log: &'static str,
}

/// The sentence starts with a capital letter.
fn capitalize(text: String) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => text,
    }
}

impl From<ssh::Error> for FileErr {
    fn from(e: ssh::Error) -> Self {
        FileErr {
            message: crate::upload::message(&e),
            log: crate::upload::log_text(&e),
        }
    }
}

impl From<ftp::Error> for FileErr {
    fn from(e: ftp::Error) -> Self {
        let log = match &e {
            ftp::Error::FileExists(_) => "file already exists",
            ftp::Error::NameTaken(_) => "name already taken",
            ftp::Error::InvalidFileName => "invalid file name",
            ftp::Error::NotADirectory(_) => "target directory does not exist",
            ftp::Error::Timeout(_) => "timed out",
            ftp::Error::Lost(..) => "connection lost",
            ftp::Error::DataConnection(..) => "the data connection did not open",
            ftp::Error::Cancelled => "cancelled",
            ftp::Error::AuthFailed(..) | ftp::Error::PasswordRejected(..) => "login failed",
            ftp::Error::Closed => "session ended",
            ftp::Error::CertChanged => "the server certificate changed",
            _ => "FTP error",
        };
        let message = match e {
            ftp::Error::FileExists(name) => format!("{EXISTS}{name}"),
            e => capitalize(e.to_string()),
        };
        FileErr { message, log }
    }
}

/// What a removal would remove, for the question to the user.
pub(crate) struct Removal {
    pub name: String,
    /// `file`, `dir`, `link` or `other`.
    pub kind: &'static str,
    pub files: usize,
    pub dirs: usize,
}

impl From<ssh::RemovalPlan> for Removal {
    fn from(p: ssh::RemovalPlan) -> Self {
        Removal {
            kind: match p.kind {
                ssh::RemovalKind::File => "file",
                ssh::RemovalKind::Dir => "dir",
                ssh::RemovalKind::Link => "link",
                ssh::RemovalKind::Other => "other",
            },
            name: p.name,
            files: p.files,
            dirs: p.dirs,
        }
    }
}

impl From<ftp::RemovalPlan> for Removal {
    fn from(p: ftp::RemovalPlan) -> Self {
        Removal {
            kind: match p.kind {
                ftp::RemovalKind::File => "file",
                ftp::RemovalKind::Dir => "dir",
                ftp::RemovalKind::Link => "link",
            },
            name: p.name,
            files: p.files,
            dirs: p.dirs,
        }
    }
}

/// The files of the session `id` and the host name. For SSH the SFTP channel opens on first use
/// and stays in `Live`.
pub(crate) async fn files(state: &AppState, id: Uuid) -> Result<(Files, String), String> {
    let ftp = state.ftp.lock().expect("ftp").get(&id).cloned();
    if let Some(f) = ftp {
        return Ok((Files::Ftp(f.client.clone()), f.name.clone()));
    }
    let live = crate::upload::live(state, id)?;
    let sftp = crate::upload::sftp(state, id).await?;
    Ok((Files::Sftp(sftp), live.name.clone()))
}

/// Checks that the session `id` (SSH or FTP) still exists.
pub(crate) fn files_alive(state: &AppState, id: Uuid) -> Result<(), String> {
    if state.ftp.lock().expect("ftp").contains_key(&id) {
        return Ok(());
    }
    crate::upload::live(state, id).map(|_| ())
}

impl Files {
    /// Prefix of the log entries.
    pub fn proto(&self) -> &'static str {
        match self {
            Files::Sftp(_) => "SFTP",
            Files::Ftp(_) => "FTP",
        }
    }

    pub async fn list(&self, path: &str) -> Result<ssh::Listing, FileErr> {
        Ok(match self {
            Files::Sftp(s) => s.list(path).await?,
            Files::Ftp(f) => f.list(path).await?,
        })
    }

    pub async fn home(&self) -> Result<String, FileErr> {
        Ok(match self {
            Files::Sftp(s) => s.home().await?,
            Files::Ftp(f) => f.home().to_string(),
        })
    }

    pub async fn make_dir(&self, dir: &str, name: &str) -> Result<String, FileErr> {
        Ok(match self {
            Files::Sftp(s) => s.make_dir(dir, name).await?,
            Files::Ftp(f) => f.make_dir(dir, name).await?,
        })
    }

    pub async fn rename_entry(&self, path: &str, name: &str) -> Result<String, FileErr> {
        Ok(match self {
            Files::Sftp(s) => s.rename_entry(path, name).await?,
            Files::Ftp(f) => f.rename_entry(path, name).await?,
        })
    }

    /// `cancel` ends the walk only over FTP, where it holds the connection of the panel; SFTP answers
    /// other requests meanwhile.
    pub async fn plan_removal(&self, path: &str, cancel: &AtomicBool) -> Result<Removal, FileErr> {
        Ok(match self {
            Files::Sftp(s) => s.plan_removal(path).await?.into(),
            Files::Ftp(f) => f.plan_removal(path, cancel).await?.into(),
        })
    }

    pub async fn remove(&self, path: &str, files: usize, dirs: usize) -> Result<Removal, FileErr> {
        Ok(match self {
            Files::Sftp(s) => s.remove(path, files, dirs).await?.into(),
            Files::Ftp(f) => f.remove(path, files, dirs).await?.into(),
        })
    }

    /// `cancel` as in `plan_removal`.
    pub async fn scan(&self, path: &str, cancel: &AtomicBool) -> Result<ssh::Tree, FileErr> {
        Ok(match self {
            Files::Sftp(s) => s.scan(path).await?,
            Files::Ftp(f) => f.scan(path, cancel).await?,
        })
    }

    pub async fn begin_upload(
        &self,
        dir: &str,
        name: &str,
        overwrite: bool,
    ) -> Result<Upload, FileErr> {
        Ok(match self {
            Files::Sftp(s) => Upload::Sftp(s.begin_upload(dir, name, overwrite).await?),
            Files::Ftp(f) => Upload::Ftp(f.begin_upload(dir, name, overwrite).await?),
        })
    }

    /// `ssh::fetch_to` from this session.
    pub async fn fetch_to(
        &self,
        tree: &ssh::Tree,
        target: &Path,
        cancel: &AtomicBool,
        progress: &(dyn Fn(u64, usize) + Send + Sync),
    ) -> Result<ssh::FetchOutcome, ssh::FetchError> {
        match self {
            Files::Sftp(s) => {
                ssh::fetch_to(s.as_ref(), tree, target, cancel, progress, cfg!(windows)).await
            }
            Files::Ftp(f) => ssh::fetch_to(f, tree, target, cancel, progress, cfg!(windows)).await,
        }
    }
}

/// A file being sent over SFTP or FTP.
pub(crate) enum Upload {
    Sftp(ssh::Upload),
    Ftp(ftp::Upload),
}

impl Upload {
    pub fn written(&self) -> u64 {
        match self {
            Upload::Sftp(u) => u.written(),
            Upload::Ftp(u) => u.written(),
        }
    }

    pub async fn write(&mut self, data: &[u8]) -> Result<(), FileErr> {
        match self {
            Upload::Sftp(u) => Ok(u.write(data).await?),
            Upload::Ftp(u) => Ok(u.write(data).await?),
        }
    }

    pub async fn finish(self) -> Result<(), FileErr> {
        match self {
            Upload::Sftp(u) => Ok(u.finish().await?),
            Upload::Ftp(u) => Ok(u.finish().await?),
        }
    }

    pub async fn abort(self) {
        match self {
            Upload::Sftp(u) => u.abort().await,
            Upload::Ftp(u) => u.abort().await,
        }
    }
}
