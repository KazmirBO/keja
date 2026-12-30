use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use model::Document;
use tokio::sync::oneshot;
use uuid::Uuid;
use vault::Vault;

use crate::config::Config;

pub struct Unlocked {
    pub vault: Vault,
    pub doc: Document,
}

pub struct Live {
    pub session: ssh::Session,
    /// `None` in a files tab (SFTP only, no terminal).
    pub shell: Option<ssh::ShellHandle>,
    /// Host name for the diagnostic log.
    pub name: String,
    /// SFTP channel for uploading files, opened with the first upload (`upload.rs`); in a files tab
    /// opened when connecting. Replaced when the server closed it (`upload::sftp`).
    pub sftp: tokio::sync::Mutex<Option<Arc<ssh::Sftp>>>,
    /// Port forwards saved with the host, started after the shell opened (terminal tabs only);
    /// taken out and dropped before the disconnect (`close_live`). One started later from the session
    /// bar is a group of its own; `None` means that the session is closing.
    pub forwards: Mutex<Option<Vec<ssh::Forwards>>>,
    /// State of every started forward, in the order of the host's list, for the session bar.
    pub forward_states: Mutex<Vec<crate::dto::ForwardStatus>>,
    pub host: model::Id,
}

/// A files tab of an FTP host.
pub struct FtpLive {
    pub client: ftp::Client,
    /// Host name for the diagnostic log.
    pub name: String,
}

pub enum TrustAnswer {
    Reject,
    /// Trust for this connection only.
    Once,
    Remember,
    /// The user remembered the same key in another question.
    Remembered,
}

/// An open question about trusting a server.
pub struct TrustQuestion {
    pub key: model::TrustedKey,
    /// The server presented another key than the remembered one.
    pub changed: bool,
    pub answer: oneshot::Sender<TrustAnswer>,
}

/// The user's answers to a question from the SSH server (keyboard-interactive), one per field;
/// `None` when the user cancelled the dialog.
pub type PromptAnswer = Option<Vec<zeroize::Zeroizing<String>>>;

const DIAG_LIMIT: usize = 500;

/// Time limit of an operation on the sync folder. The folder is often a network share (NFS, sshfs,
/// SMB), which after the network is lost can hang a read forever; the operation then keeps running
/// in a blocking thread, but the command returns with an error and holds nothing the file lock
/// waits for.
pub const FOLDER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Limit of an upload after a save. It runs in the background, so it can take longer than the
/// operations that the user waits for. An upload that ends after its limit leaves an older base than
/// the file in the folder, and when the file here changed in the meantime, nothing goes up by itself
/// any more.
const UPLOAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// A shorter limit for the check before saving (`sync_pre`): it is the only folder operation done
/// under the document lock, so this is the longest the file lock waits for it.
#[cfg(not(test))]
const PRE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
#[cfg(test)]
const PRE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// The folder and the hash of the remote file from before the save (the result of `sync_pre`).
pub type SyncPre = Option<Upload>;

/// Current time in seconds of the UNIX epoch (0 when the clock is before the epoch).
pub(crate) fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct AppState {
    pub path: PathBuf,
    pub data_dir: PathBuf,
    pub config: Mutex<Config>,
    /// Serializes the saving of `config.json` (a shared temporary file): the last save carries the
    /// newest state.
    pub config_save: Mutex<()>,
    /// The configuration could not be used at the start; the interface says so after the unlock.
    pub config_reset: Option<crate::config::Reset>,
    /// Diagnostic log in memory. Passwords and keys never go here.
    pub diag: Mutex<VecDeque<String>>,
    pub pending_link: Mutex<Option<String>>,
    /// The file adopted on the first run (`commands::adopt_vault`): the hash of its content and the
    /// lock counter from that moment. As long as both match, the file has not been unlocked yet and
    /// can be set aside (`commands::discard_adopted`).
    pub adopted: Mutex<Option<(String, u64)>>,
    pub inner: tokio::sync::Mutex<Option<Unlocked>>,
    /// A file decrypted with the password that waits for the code of the additional factor. No
    /// command other than `unlock_totp` has access to it.
    pub pending_unlock: Mutex<Option<crate::mfa::PendingUnlock>>,
    /// TOTP secret from a started enabling, not yet saved in the document.
    pub totp_enroll: Mutex<Option<crate::mfa::Enrollment>>,
    /// A file with a hardware key after the password was given: still encrypted, waiting for the
    /// key.
    pub pending_key: Mutex<Option<crate::hwkey::PendingKey>>,
    /// A started removal of a hardware key or of the recovery code (secrets of the keys that stay).
    pub key_removal: Mutex<Option<crate::hwkey::Removal>>,
    /// A recovery code that is on the screen and not yet saved in the file.
    pub recovery_new: Mutex<Option<crate::hwkey::NewCode>>,
    /// The hardware key of this system; `None` when not created yet or not supported.
    pub authenticator: Mutex<Option<crate::hwkey::Key>>,
    /// One hardware key operation at a time (there is one device).
    pub key_op: tokio::sync::Mutex<()>,
    /// Alive as long as the thread of the last key operation runs, also one given up after its time.
    pub key_thread: Mutex<std::sync::Weak<()>>,
    pub sessions: Mutex<HashMap<Uuid, Arc<Live>>>,
    /// FTP sessions (files tabs of FTP hosts).
    pub ftp: Mutex<HashMap<Uuid, Arc<FtpLive>>>,
    pub trust: Mutex<HashMap<Uuid, TrustQuestion>>,
    /// Open questions from SSH servers to the user (keyboard-interactive, e.g. a one-time code).
    pub prompts: Mutex<HashMap<Uuid, oneshot::Sender<PromptAnswer>>>,
    pub rdp: Mutex<HashMap<Uuid, rdp::RdpClient>>,
    pub rdp_clip: Mutex<HashMap<Uuid, crate::rdp_sessions::SessionClip>>,
    /// Flow control of the RDP session image (acknowledgments from the interface).
    pub rdp_flow: Mutex<HashMap<Uuid, Arc<crate::flow::Flow>>>,
    /// RDP servers that completed a TLS handshake with modern ciphers since the application started
    /// and whose certificate was accepted: the process does not go down to the older ciphers for
    /// them.
    pub(crate) rdp_modern_tls: Mutex<HashSet<crate::sessions::Address>>,
    /// VNC sessions (`vnc_sessions.rs`) and the flow control of their image.
    pub vnc: Mutex<HashMap<Uuid, crate::vnc_sessions::VncLive>>,
    pub vnc_flow: Mutex<HashMap<Uuid, Arc<crate::flow::Flow>>>,
    /// Flow control of the SSH session terminal output (acknowledgments from the interface).
    pub ssh_flow: Mutex<HashMap<Uuid, Arc<crate::flow::Flow>>>,
    /// Started file uploads over SFTP (`upload.rs`).
    pub uploads: crate::upload::Uploads,
    /// Prepared and running downloads over SFTP (`download.rs`).
    pub downloads: crate::download::Downloads,
    /// Walks over a directory on the server that the interface may cancel (`remote_files.rs`).
    pub scans: crate::remote_files::Scans,
    /// A newer release being downloaded or waiting for the installation (`updates.rs`).
    pub updates: crate::updates::Updates,
    /// Capture of system keys by an RDP session (at most one at a time).
    pub keys: crate::keys::Grabs,
    /// Interface reload counter. A connection that started before a reload and finished after it
    /// has no tab in the new interface and closes itself (as with a file lock).
    pub reloads: AtomicU64,
    /// Connection attempts of the interface that are still running (`attempt.rs`).
    pub attempts: Mutex<HashSet<Uuid>>,
    /// File lock counter (`lock_all`), changed under the `inner` lock. Unlocking remembers it at
    /// the start and drops the result when the file was locked in the meantime
    /// (`commands::unlock_guard`).
    pub locks: AtomicU64,
    /// The question about quitting the program has been sent and waits for an answer.
    pub quit_pending: AtomicBool,
    /// Moment of the user's last activity (automatic lock).
    pub activity: Mutex<crate::idle::Activity>,
    /// Access to the sync folder in use (`folder_io`); replaced together with the folder.
    folder: Mutex<Arc<FolderIo>>,
    /// When an upload that a save left behind was last sent again (`resend_upload`).
    resent: Mutex<Option<std::time::Instant>>,
    /// Directories in which commands may create files without asking (`picker::confirm_new_file`):
    /// the ones chosen in the system folder dialog and the ones the user confirmed in the system
    /// question, for the run of the program.
    pub write_dirs: Mutex<HashSet<PathBuf>>,
    /// Uploads to the sync folder in the background; empty until `open_uploads`.
    uploads_after_save: std::sync::OnceLock<UploadQueue>,
}

/// Access to one sync folder. Setting another folder makes a new one, so operations that hang in the
/// old folder (a network share that is gone) do not hold up the new one.
#[derive(Default)]
pub struct FolderIo {
    /// One operation on the folder at a time. Held in a blocking thread, never in an async task, so
    /// a hung folder does not block the tokio runtime.
    one: Mutex<()>,
    /// Operations started by `folder_io` and not finished yet, the running one included. A folder
    /// that hangs keeps them all; past `MAX_FOLDER_WAITING` the next operation is refused at once
    /// instead of adding another blocked thread.
    pending: AtomicUsize,
    /// When the operation running now began (`stuck`).
    began: Mutex<Option<std::time::Instant>>,
    /// The check of the folder state (`sync_status`) in progress. The next one waits for it as a
    /// task, so the checks every 30 s do not add threads waiting for a hung folder.
    pub checking: Arc<tokio::sync::Mutex<()>>,
    /// Held by `hang`, so an operation gives up after `HUNG_LIMIT`.
    #[cfg(test)]
    hung: AtomicBool,
}

/// Limit of an operation on a folder that a test holds: the test does not wait the whole time, while
/// the operations of the other tests keep the real limits and do not depend on the speed of the disk.
#[cfg(test)]
const HUNG_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Most operations on the sync folder that may wait for it at the same time (`folder_io`).
const MAX_FOLDER_WAITING: usize = 4;

/// An upload waiting in the queue: the sync folder and the hash of its file from before the save.
pub type Upload = (PathBuf, String);

/// Does the uploads after saves, one at a time, and tells the interface that the sync state changed.
/// Runs as long as the program.
pub async fn uploads(app: tauri::AppHandle) {
    use tauri::{Emitter, Manager};
    let state = app.state::<AppState>();
    let Some(mut queue) = state.open_uploads() else {
        return;
    };
    while let Some(upload) = queue.recv().await {
        state.run_upload(upload).await;
        let _ = app.emit("sync-changed", ());
    }
}

/// The sending side of the uploads after a save.
struct UploadQueue {
    tx: tokio::sync::mpsc::UnboundedSender<Upload>,
    /// How many are waiting, the running one included.
    left: tokio::sync::watch::Sender<usize>,
}

/// How long quitting the program waits for the saves in progress: the check of the folder before a
/// save and some time for the save itself.
const QUIT_SAVES: std::time::Duration =
    PRE_TIMEOUT.saturating_add(std::time::Duration::from_secs(5));

/// Shortest time between two attempts of `resend_upload`; the interface checks the state every 30 s.
const RESEND_PAUSE: std::time::Duration = std::time::Duration::from_secs(25);

/// How long quitting the program waits for the uploads after the last saves.
const QUIT_UPLOADS: std::time::Duration = std::time::Duration::from_secs(5);

/// The upload after a save: `Ok(Ok(hash))` uploaded, `Ok(Err(Some(state)))` skipped because of the
/// state, `Ok(Err(None))` skipped because the remote file changed during the upload. Each side is
/// read once: the decision and the upload use the same bytes, and the upload does not go on when
/// the remote file changed after the read. `base` is the remote file from before the save, and
/// `known` the last one uploaded: between two quick saves the upload of the first one may land
/// after the check before the second, and then the folder holds `known`.
fn auto_upload(
    path: &std::path::Path,
    dir: &std::path::Path,
    base: &str,
    known: Option<&str>,
) -> sync::Result<Result<String, Option<sync::Status>>> {
    let local = sync::read_capped(path)?.ok_or(sync::Error::LocalMissing)?;
    let remote = sync::read_remote(dir)?;
    let local_hash = sync::hash_bytes(&local);
    let remote_hash = remote.as_deref().map(sync::hash_bytes);
    let base = match known {
        Some(known) if remote_hash.as_deref() == Some(known) => known,
        _ => base,
    };
    match sync::classify(Some(&local_hash), remote_hash.as_deref(), Some(base)) {
        sync::Status::LocalChanged => {
            match sync::push_bytes(&local, dir, Some(base), remote_hash.as_deref()) {
                Ok(hash) => {
                    // The base copy for a later merge; without it a conflict offers only the
                    // choice of a whole version, so a failure does not stop the upload.
                    let _ = sync::save_base(path, &local);
                    Ok(Ok(hash))
                }
                Err(sync::Error::Changed) => Ok(Err(None)),
                Err(e) => Err(e),
            }
        }
        st => Ok(Err(Some(st))),
    }
}

/// Longest entry of the diagnostic log, in bytes; a longer one is cut.
const DIAG_ENTRY_MAX: usize = 4096;

/// Text of a diagnostic log entry. Entries quote names and errors from servers (a smart card
/// reader, a codec, a TLS alert), so control characters and the characters that reverse the
/// direction of text are written as escapes: a server must not be able to forge further entries or
/// hide part of one when the log is read or copied. A too long entry is cut.
fn diag_text(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len().min(DIAG_ENTRY_MAX) + 8);
    for (i, c) in msg.char_indices() {
        if i >= DIAG_ENTRY_MAX {
            out.push_str(" [...]");
            break;
        }
        let hidden = matches!(
            c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        );
        if c.is_control() || hidden {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// Decrements the counter of `folder_io` operations when the blocking thread ends, also by a panic.
struct Pending(Arc<FolderIo>);

impl Drop for Pending {
    fn drop(&mut self) {
        self.0.pending.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Clears `FolderIo::began` when the operation ends, also by a panic.
struct Running<'a>(&'a FolderIo);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        *self.0.began.lock().expect("began") = None;
    }
}

pub(crate) fn folder_not_responding() -> String {
    lang::pick(
        "The sync folder does not respond.",
        "Folder synchronizacji nie odpowiada.",
    )
    .into()
}

impl FolderIo {
    /// Holds the folder like one that does not answer, until the returned sender is dropped.
    #[cfg(test)]
    pub fn hang(self: Arc<Self>) -> std::sync::mpsc::Sender<()> {
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (held, is_held) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            let _one = self.one.lock().unwrap();
            self.hung.store(true, Ordering::SeqCst);
            held.send(()).unwrap();
            let _ = wait.recv();
            self.hung.store(false, Ordering::SeqCst);
        });
        is_held.recv().unwrap();
        release
    }

    /// Whether every operation started so far has ended.
    #[cfg(test)]
    pub fn idle(&self) -> bool {
        self.pending.load(Ordering::SeqCst) == 0
    }

    /// Whether the operation in progress has already taken longer than `limit`: another one would only
    /// wait behind it.
    fn stuck(&self, limit: std::time::Duration) -> bool {
        let began = *self.began.lock().expect("began");
        began.is_some_and(|t| t.elapsed() >= limit)
    }

    /// See `AppState::folder_io`.
    pub async fn run<T, F>(self: Arc<Self>, limit: std::time::Duration, f: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        #[cfg(test)]
        let limit = if self.hung.load(Ordering::SeqCst) {
            limit.min(HUNG_LIMIT)
        } else {
            limit
        };
        let waiting = self.pending.fetch_add(1, Ordering::SeqCst);
        let pending = Pending(self);
        if waiting >= MAX_FOLDER_WAITING {
            return Err(folder_not_responding());
        }
        let task = tokio::task::spawn_blocking(move || {
            let _one = pending
                .0
                .one
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *pending.0.began.lock().expect("began") = Some(std::time::Instant::now());
            let _running = Running(&pending.0);
            f()
        });
        match tokio::time::timeout(limit, task).await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(lang::tr!(
                "Sync folder operation failed: {e}",
                "Błąd operacji na folderze synchronizacji: {e}"
            )),
            Err(_) => Err(folder_not_responding()),
        }
    }
}

impl AppState {
    pub fn new(path: PathBuf) -> Self {
        let data_dir = path.parent().map(PathBuf::from).unwrap_or_default();
        let (config, problem) = Config::load(&data_dir.join("config.json"));
        let state = Self {
            path,
            data_dir,
            config: Mutex::new(config),
            config_save: Mutex::new(()),
            config_reset: problem.as_ref().and_then(|p| p.reset.clone()),
            diag: Mutex::new(VecDeque::new()),
            pending_link: Mutex::new(None),
            adopted: Mutex::new(None),
            inner: tokio::sync::Mutex::new(None),
            pending_unlock: Mutex::new(None),
            totp_enroll: Mutex::new(None),
            pending_key: Mutex::new(None),
            key_removal: Mutex::new(None),
            recovery_new: Mutex::new(None),
            authenticator: Mutex::new(None),
            key_op: tokio::sync::Mutex::new(()),
            key_thread: Mutex::default(),
            sessions: Mutex::new(HashMap::new()),
            ftp: Mutex::new(HashMap::new()),
            trust: Mutex::new(HashMap::new()),
            prompts: Mutex::new(HashMap::new()),
            rdp: Mutex::new(HashMap::new()),
            rdp_clip: Mutex::new(HashMap::new()),
            rdp_flow: Mutex::new(HashMap::new()),
            rdp_modern_tls: Mutex::new(HashSet::new()),
            vnc: Mutex::new(HashMap::new()),
            vnc_flow: Mutex::new(HashMap::new()),
            ssh_flow: Mutex::new(HashMap::new()),
            uploads: Mutex::new(HashMap::new()),
            downloads: Mutex::new(HashMap::new()),
            scans: Mutex::new(HashMap::new()),
            updates: crate::updates::Updates::default(),
            keys: crate::keys::Grabs::default(),
            reloads: AtomicU64::new(0),
            attempts: Mutex::new(HashSet::new()),
            locks: AtomicU64::new(0),
            quit_pending: AtomicBool::new(false),
            activity: Mutex::new(crate::idle::Activity::now()),
            folder: Mutex::default(),
            resent: Mutex::new(None),
            write_dirs: Mutex::new(HashSet::new()),
            uploads_after_save: std::sync::OnceLock::new(),
        };
        if let Some(p) = problem {
            state.log(p.log);
        }
        state
    }

    /// Number of SSH, FTP, RDP and VNC sessions in the maps.
    pub fn live_sessions(&self) -> usize {
        self.sessions.lock().expect("sessions").len()
            + self.ftp.lock().expect("ftp").len()
            + self.rdp.lock().expect("rdp").len()
            + self.vnc.lock().expect("vnc").len()
    }

    /// Remembers that the user has just used something (idle timing).
    pub fn touch_activity(&self) {
        *self.activity.lock().expect("activity") = crate::idle::Activity::now();
    }

    /// Appends an entry to the diagnostic log (time is seconds of the UNIX epoch).
    pub fn log(&self, msg: impl AsRef<str>) {
        let secs = unix_secs();
        let mut d = self.diag.lock().expect("diag");
        if d.len() >= DIAG_LIMIT {
            d.pop_front();
        }
        d.push_back(format!("{secs} {}", diag_text(msg.as_ref())));
    }

    /// Saves `config.json`. An error goes to the log and to the result: a settings command reports
    /// it to the user, and a background save (the sync base) only logs it.
    pub fn save_config(&self) -> Result<(), String> {
        let _serial = self.config_save.lock().expect("config_save");
        let cfg = self.config.lock().expect("config").clone();
        cfg.save(&self.data_dir.join("config.json")).map_err(|e| {
            self.log(format!("could not save the configuration: {e}"));
            lang::tr!(
                "Could not save the configuration: {e}",
                "Nie udało się zapisać konfiguracji: {e}"
            )
        })
    }

    /// Access to the sync folder in use now.
    pub fn folder_now(&self) -> Arc<FolderIo> {
        self.folder.lock().expect("folder").clone()
    }

    /// Takes `io` for the operations from now on, together with another sync folder.
    pub fn use_folder(&self, io: Arc<FolderIo>) {
        *self.folder.lock().expect("folder") = io;
    }

    /// Runs `f` (an operation on the sync folder) in a blocking thread, one at a time
    /// (`FolderIo::one`), and waits for the result at most `limit`. After the time is up it returns
    /// an error, and the operation ends by itself when the folder answers.
    pub async fn folder_io<T, F>(&self, limit: std::time::Duration, f: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        self.folder_now().run(limit, f).await
    }

    /// Before a save: whether the file can be uploaded automatically after it. It can when the file
    /// in the folder holds nothing new: it equals the local one, or it is the version from the last
    /// synchronization and among the earlier files of the document (an earlier save was not
    /// uploaded, because the folder did not answer then). The last synchronized version alone is not
    /// enough: after a backup took the place of the local file it is the newer one. Returns the
    /// folder and the hash of the remote file. That hash is the base for the upload after the save,
    /// not `sync_base` from the configuration, which is sometimes empty or stale (setting the folder
    /// zeroes it), so an ordinary save would look like a conflict and the upload would silently
    /// stop. The caller holds the document lock (`doc` is the document from before the save), so a
    /// folder that does not answer within `PRE_TIMEOUT` means no upload.
    pub async fn sync_pre(&self, doc: &Document) -> SyncPre {
        let (folder, known) = {
            let c = self.config.lock().expect("config");
            (c.sync_folder.clone()?, c.sync_base.clone())
        };
        // Every save would otherwise wait the whole `PRE_TIMEOUT` for a folder that hangs. The change
        // goes up with a later check (`resend_upload`).
        if self.folder_now().stuck(PRE_TIMEOUT) {
            self.log("sync: automatic upload skipped, the folder is still not responding");
            return None;
        }
        let known = known.filter(|hash| doc.lineage.contains(hash));
        let path = self.path.clone();
        let dir = folder.clone();
        let res = self
            .folder_io(PRE_TIMEOUT, move || {
                if !dir.is_dir() {
                    return None;
                }
                let local = sync::file_hash(&path).ok()??;
                let remote = sync::file_hash(&sync::remote_path(&dir)).ok()??;
                Some((local == remote || known.as_ref() == Some(&remote)).then_some(remote))
            })
            .await;
        match res {
            Ok(Some(Some(remote))) => Some((folder, remote)),
            Ok(Some(None)) => {
                self.log("sync: automatic upload skipped, the folder has another version");
                None
            }
            Ok(None) => {
                self.log("sync: automatic upload skipped, no file or no folder to compare with");
                None
            }
            Err(e) => {
                self.log(format!("sync: automatic upload skipped: {e}"));
                None
            }
        }
    }

    /// Opens the queue of the uploads after a save, so that saving does not wait for a slow folder.
    /// The caller passes everything it receives to `run_upload`, one at a time. Until this call an
    /// upload runs inside the save. `None` when the queue is already open.
    pub fn open_uploads(&self) -> Option<tokio::sync::mpsc::UnboundedReceiver<Upload>> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let left = tokio::sync::watch::Sender::new(0);
        self.uploads_after_save
            .set(UploadQueue { tx, left })
            .ok()
            .map(|()| rx)
    }

    /// Does one upload from the queue.
    pub async fn run_upload(&self, (folder, base): Upload) {
        self.sync_post(folder, base).await;
        if let Some(queue) = self.uploads_after_save.get() {
            queue.left.send_modify(|n| *n -= 1);
        }
    }

    /// Puts the upload after a save (`pre` from before it) in the queue. Called before the document
    /// lock is released, so that quitting the program, which waits for the lock and then for the
    /// queue (`finish_work`), cannot fall between the save and its upload. Returns `pre` when the
    /// queue is not open: `upload_saved` then does the upload, after the lock is released.
    pub fn enqueue_upload(&self, pre: SyncPre) -> SyncPre {
        let Some(queue) = self.uploads_after_save.get() else {
            return pre;
        };
        if let Some(upload) = pre {
            queue.left.send_modify(|n| *n += 1);
            // The receiver lives as long as the program.
            let _ = queue.tx.send(upload);
        }
        None
    }

    /// Uploads the file after a save: in the background when the queue is open.
    pub async fn upload_saved(&self, pre: SyncPre) {
        if let Some((folder, base)) = self.enqueue_upload(pre) {
            self.sync_post(folder, base).await;
        }
    }

    /// Sends again a change that its save did not upload (the folder was away or busy). Called by the
    /// check of the sync state, when the folder still holds `remote` from the last synchronization
    /// and the file here was made from it. Nothing happens while other uploads wait or shortly after
    /// the last attempt: every upload makes the interface check the state again, so a folder that
    /// refuses the write would keep the two busy.
    pub fn resend_upload(&self, folder: &std::path::Path, remote: String) {
        let Some(queue) = self.uploads_after_save.get() else {
            return;
        };
        if *queue.left.borrow() > 0 {
            return;
        }
        {
            let mut last = self.resent.lock().expect("resent");
            if last.is_some_and(|t| t.elapsed() < RESEND_PAUSE) {
                return;
            }
            *last = Some(std::time::Instant::now());
        }
        self.log("sync: uploading a change that was not uploaded after its save");
        let _ = self.enqueue_upload(Some((folder.to_owned(), remote)));
    }

    /// Before the program ends: waits for a save in progress, which may still be before its write
    /// (the check of a slow folder, the key derivation), and then for the uploads.
    pub async fn finish_work(&self) {
        let _ = tokio::time::timeout(QUIT_SAVES, self.inner.lock()).await;
        self.finish_uploads().await;
    }

    /// Waits for the uploads that have not ended yet, at most `QUIT_UPLOADS`. Without it quitting
    /// right after a change would leave the folder without it until the next save.
    pub async fn finish_uploads(&self) {
        let Some(queue) = self.uploads_after_save.get() else {
            return;
        };
        let mut left = queue.left.subscribe();
        let _ = tokio::time::timeout(QUIT_UPLOADS, left.wait_for(|n| *n == 0)).await;
    }

    /// After a save: uploads the file if it was in sync before the save. We check the state again,
    /// because the remote file may have changed during the save (e.g. Syncthing delivered a version
    /// from another machine); then we do not upload, and the user will see a conflict in the sync
    /// window. It is called after the document lock is released. An error goes only to the log.
    async fn sync_post(&self, folder: PathBuf, base: String) {
        let known = self.config.lock().expect("config").sync_base.clone();
        let path = self.path.clone();
        let dir = folder.clone();
        let res = self
            .folder_io(UPLOAD_TIMEOUT, move || {
                auto_upload(&path, &dir, &base, known.as_deref())
            })
            .await;
        let hash = match res.and_then(|r| r.map_err(|e| e.to_string())) {
            Ok(Ok(hash)) => hash,
            // The upload of an earlier save has already taken this version too.
            Ok(Err(Some(sync::Status::InSync))) => return,
            Ok(Err(Some(st))) => {
                self.log(format!(
                    "sync: automatic upload skipped, state after saving: {st:?}"
                ));
                return;
            }
            Ok(Err(None)) => {
                self.log(
                    "sync: automatic upload skipped, the remote file changed during the upload",
                );
                return;
            }
            Err(e) => {
                self.log(format!("sync: automatic upload failed: {e}"));
                return;
            }
        };
        let same = {
            let mut c = self.config.lock().expect("config");
            let same = c.sync_folder.as_deref() == Some(folder.as_path());
            if same {
                c.sync_base = Some(hash);
            }
            same
        };
        if same {
            // The save error is already in the log; a lost base gives a cautious conflict at most.
            let _ = self.save_config();
            self.log("sync: file uploaded automatically");
        } else {
            self.log("sync: the folder was changed during the upload, the base was not saved");
        }
    }

    /// Records in `doc` that the file on the disk is its earlier version (`model::lineage`). Called
    /// before every save of the document, whatever changes in the file.
    pub fn extend_lineage(&self, doc: &mut Document) {
        if let Ok(Some(hash)) = sync::file_hash(&self.path) {
            doc.lineage.push(&hash);
        }
    }

    /// Runs the mutation on a copy of the document, saves the file and only then swaps the state.
    pub async fn mutate<R>(
        &self,
        f: impl FnOnce(&mut Document) -> Result<R, String>,
    ) -> Result<R, String> {
        let mut guard = self.inner.lock().await;
        let u = guard.as_mut().ok_or(lang::pick(
            "The hosts file is locked",
            "Plik z hostami jest zablokowany",
        ))?;
        let mut next = u.doc.clone();
        let out = f(&mut next)?;
        // The list of earlier files belongs to this file, also when the content comes from
        // elsewhere (a restored backup).
        next.lineage = u.doc.lineage.clone();
        // A mutation without changes does not save the file: every save rotates the `.bak` copies
        // and uploads the file for sync, so an empty save would push older versions out of the
        // backups.
        if next == u.doc {
            return Ok(out);
        }
        let pre = self.sync_pre(&u.doc).await;
        // A document with an additional factor is saved in version 2 of the format, which an older
        // program will not open (otherwise it would skip this requirement and lose it on save).
        self.extend_lineage(&mut next);
        let was_protected = u.vault.protected();
        u.vault.set_protected(!next.mfa.is_empty());
        if let Err(e) = u.vault.save(&next) {
            u.vault.set_protected(was_protected);
            return Err(e.to_string());
        }
        u.doc = next;
        let pre = self.enqueue_upload(pre);
        // The upload already runs without the document lock: a hung folder does not hold up the
        // file lock.
        drop(guard);
        self.upload_saved(pre).await;
        Ok(out)
    }

    /// Cancels the open host key trust questions and the questions from SSH servers to the user.
    /// Dropping the senders ends the wait in `ask_trust` and `ask_ssh_prompt` with a receive error,
    /// so the connection rejects the key or aborts the login instead of waiting 120 s.
    pub fn cancel_trust(&self) {
        self.trust.lock().expect("trust").clear();
        self.prompts.lock().expect("prompts").clear();
    }

    /// Puts an open trust question into the map.
    #[cfg(test)]
    pub fn open_trust_question(&self) -> oneshot::Receiver<TrustAnswer> {
        let (answer, rx) = oneshot::channel();
        let key = model::TrustedKey {
            protocol: model::Protocol::Ssh,
            host: "srv".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:a".into(),
            via: None,
        };
        let question = TrustQuestion {
            key,
            changed: false,
            answer,
        };
        self.trust.lock().unwrap().insert(Uuid::new_v4(), question);
        rx
    }

    pub async fn read<R>(
        &self,
        f: impl FnOnce(&Document) -> Result<R, String>,
    ) -> Result<R, String> {
        let guard = self.inner.lock().await;
        let u = guard.as_ref().ok_or(lang::pick(
            "The hosts file is locked",
            "Plik z hostami jest zablokowany",
        ))?;
        f(&u.doc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault::KdfParams;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mrm-app-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("hosts.mrm")
    }

    async fn unlocked(name: &str) -> AppState {
        let path = tmp(name);
        let doc = Document::default();
        let vault = Vault::create(&path, "hidden-pass", KdfParams::FAST_FOR_TESTS, &doc).unwrap();
        let state = AppState::new(path);
        *state.inner.lock().await = Some(Unlocked { vault, doc });
        state
    }

    async fn sync_pre(state: &AppState) -> SyncPre {
        let guard = state.inner.lock().await;
        state.sync_pre(&guard.as_ref().unwrap().doc).await
    }

    #[tokio::test]
    async fn mutation_is_persisted_and_readable_after_reopen() {
        let state = unlocked("persist").await;
        state
            .mutate(|d| {
                d.tree
                    .add_folder("Company", None)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
            .await
            .unwrap();
        let (_, doc) = Vault::open::<Document>(&state.path, "hidden-pass").unwrap();
        assert_eq!(doc.tree.folders.len(), 1);
        assert_eq!(doc.tree.folders[0].name, "Company");
    }

    #[tokio::test]
    async fn failed_mutation_changes_neither_memory_nor_file() {
        let state = unlocked("fail").await;
        let res: Result<(), String> = state
            .mutate(|d| {
                d.tree
                    .add_folder("Temporary", None)
                    .map_err(|e| e.to_string())?;
                Err("error on the way".into())
            })
            .await;
        assert!(res.is_err());
        assert_eq!(state.read(|d| Ok(d.tree.folders.len())).await.unwrap(), 0);
        let (_, doc) = Vault::open::<Document>(&state.path, "hidden-pass").unwrap();
        assert!(doc.tree.folders.is_empty());
    }

    #[tokio::test]
    async fn autosync_pushes_only_when_previously_in_sync() {
        let state = unlocked("autosync").await;
        let remote = state.data_dir.join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        let (_, base) = sync::sync(&state.path, &remote, None, None).unwrap();
        {
            let mut c = state.config.lock().unwrap();
            c.sync_folder = Some(remote.clone());
            c.sync_base = base;
        }
        // A file in sync: the change is uploaded automatically.
        state
            .mutate(|d| {
                d.tree
                    .add_folder("A", None)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(&state.path).unwrap(),
            std::fs::read(sync::remote_path(&remote)).unwrap()
        );
        assert_eq!(
            state.config.lock().unwrap().sync_base,
            sync::file_hash(&state.path).unwrap()
        );

        // Someone changed the remote file: the next save must not overwrite it.
        std::fs::write(sync::remote_path(&remote), b"change from another machine").unwrap();
        state
            .mutate(|d| {
                d.tree
                    .add_folder("B", None)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(sync::remote_path(&remote)).unwrap(),
            b"change from another machine"
        );
        assert!(
            state
                .diag
                .lock()
                .unwrap()
                .iter()
                .all(|l| !l.contains("change from another machine"))
        );
    }

    #[tokio::test]
    async fn autosync_catches_up_after_a_save_without_the_folder() {
        let state = unlocked("autosync-later").await;
        let remote = state.data_dir.join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        let (_, base) = sync::sync(&state.path, &remote, None, None).unwrap();
        {
            let mut c = state.config.lock().unwrap();
            c.sync_folder = Some(remote.clone());
            c.sync_base = base;
        }
        let add = |name: &'static str| {
            state.mutate(move |d| {
                d.tree
                    .add_folder(name, None)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
        };
        let same = || {
            std::fs::read(&state.path).unwrap()
                == std::fs::read(sync::remote_path(&remote)).unwrap()
        };
        // The network drive is away during one save.
        let away = state.data_dir.join("away");
        std::fs::rename(&remote, &away).unwrap();
        add("A").await.unwrap();
        std::fs::rename(&away, &remote).unwrap();
        assert!(!same());
        add("B").await.unwrap();
        assert!(same(), "the next save uploads both changes");
    }

    #[tokio::test]
    async fn autosync_works_without_stored_base() {
        let state = unlocked("autosync-nobase").await;
        let remote = state.data_dir.join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        // The folder already has an identical file, and there is no base (this is the case after
        // the folder is set).
        std::fs::copy(&state.path, sync::remote_path(&remote)).unwrap();
        state.config.lock().unwrap().sync_folder = Some(remote.clone());
        assert_eq!(state.config.lock().unwrap().sync_base, None);
        state
            .mutate(|d| {
                d.tree
                    .add_folder("A", None)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(&state.path).unwrap(),
            std::fs::read(sync::remote_path(&remote)).unwrap(),
            "the save was uploaded despite the missing base"
        );
        assert_eq!(
            state.config.lock().unwrap().sync_base,
            sync::file_hash(&state.path).unwrap()
        );
        let conflicts = std::fs::read_dir(&remote)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".conflict-")
            })
            .count();
        assert_eq!(conflicts, 0);
    }

    #[tokio::test]
    async fn autosync_skips_push_when_remote_changed_during_save() {
        let state = unlocked("autosync-race").await;
        let remote = state.data_dir.join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        let (_, base) = sync::sync(&state.path, &remote, None, None).unwrap();
        {
            let mut c = state.config.lock().unwrap();
            c.sync_folder = Some(remote.clone());
            c.sync_base = base.clone();
        }
        let pre = sync_pre(&state).await;
        assert!(pre.is_some());
        // A local save and at the same time a new version from another machine.
        std::fs::write(&state.path, b"local write").unwrap();
        std::fs::write(sync::remote_path(&remote), b"from another machine").unwrap();
        state.upload_saved(pre).await;
        assert_eq!(
            std::fs::read(sync::remote_path(&remote)).unwrap(),
            b"from another machine"
        );
        assert_eq!(state.config.lock().unwrap().sync_base, base);
        let conflicts = std::fs::read_dir(&remote)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".conflict-")
            })
            .count();
        assert_eq!(conflicts, 0);
    }

    #[test]
    fn diagnostic_entries_escape_control_and_direction_characters() {
        assert_eq!(diag_text("reader A"), "reader A");
        assert_eq!(
            diag_text("a\nb\u{202e}c\u{1b}"),
            "a\\u{a}b\\u{202e}c\\u{1b}"
        );
        let long = "\u{105}".repeat(DIAG_ENTRY_MAX);
        let cut = diag_text(&long);
        assert!(cut.ends_with(" [...]"));
        assert!(cut.len() <= DIAG_ENTRY_MAX + 8);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hung_sync_folder_does_not_hold_the_document_lock() {
        let state = unlocked("autosync-hung").await;
        let remote = state.data_dir.join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        let (_, base) = sync::sync(&state.path, &remote, None, None).unwrap();
        {
            let mut c = state.config.lock().unwrap();
            c.sync_folder = Some(remote.clone());
            c.sync_base = base;
        }
        let hung = state.folder_now().hang();
        // The folder stays hung for the whole test, so a save or an upload that waited for it would
        // never end. The outer limit only tells such a wait from a slow test machine: a bound of a
        // few seconds above `PRE_TIMEOUT` failed on a loaded CI runner, while the property under
        // test does not depend on how fast the machine is.
        let outer = std::time::Duration::from_secs(60);
        // The check before the save gives up after `PRE_TIMEOUT`, and the save succeeds (without an
        // upload).
        tokio::time::timeout(
            outer,
            state.mutate(|d| {
                d.tree
                    .add_folder("A", None)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }),
        )
        .await
        .expect("the save waited for the hung folder")
        .unwrap();
        assert_eq!(state.read(|d| Ok(d.tree.folders.len())).await.unwrap(), 1);
        // The upload does not need the document lock and gives up after `UPLOAD_TIMEOUT`, even
        // when someone else holds the lock.
        let doc_lock = state.inner.lock().await;
        let hash = sync::file_hash(&state.path).unwrap().unwrap();
        tokio::time::timeout(outer, state.upload_saved(Some((remote.clone(), hash))))
            .await
            .expect("the upload waited for the hung folder");
        drop(doc_lock);
        let diag = state.diag.lock().unwrap().clone();
        assert_eq!(
            diag.iter()
                .filter(|l| l.contains("does not respond"))
                .count(),
            2,
            "{diag:?}"
        );
        drop(hung);
    }

    #[tokio::test]
    async fn a_save_does_not_wait_again_for_a_folder_that_hangs() {
        let state = unlocked("autosync-stuck").await;
        let remote = state.data_dir.join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        std::fs::copy(&state.path, sync::remote_path(&remote)).unwrap();
        state.config.lock().unwrap().sync_folder = Some(remote);
        // A check that the folder does not answer.
        let (answer, wait) = std::sync::mpsc::channel::<()>();
        let check = state.folder_io(PRE_TIMEOUT * 2, move || {
            let _ = wait.recv();
        });
        assert!(check.await.is_err());
        // `sync_pre` ends without waiting for anything.
        tokio::select! {
            biased;
            pre = sync_pre(&state) => assert!(pre.is_none()),
            () = std::future::ready(()) => panic!("waited for the folder"),
        }
        // The folder is back.
        drop(answer);
        while !state.folder_now().idle() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(sync_pre(&state).await.is_some());
    }

    #[tokio::test]
    async fn quitting_waits_for_a_save_that_has_not_written_yet() {
        let state = Arc::new(unlocked("quit-save").await);
        // The save has the lock and waits for a slow folder or for the key derivation.
        let (in_save, saving) = tokio::sync::oneshot::channel::<()>();
        let (go_on, wait) = tokio::sync::oneshot::channel::<()>();
        let save = tokio::spawn({
            let state = state.clone();
            async move {
                let mut guard = state.inner.lock().await;
                in_save.send(()).unwrap();
                wait.await.unwrap();
                let u = guard.as_mut().unwrap();
                u.doc.tree.add_folder("Late", None).unwrap();
                u.vault.save(&u.doc).unwrap();
            }
        });
        saving.await.unwrap();
        let mut quit = std::pin::pin!(state.finish_work());
        tokio::select! {
            biased;
            () = &mut quit => panic!("did not wait for the save"),
            () = tokio::task::yield_now() => {}
        }
        go_on.send(()).unwrap();
        quit.await;
        let (_, doc) = Vault::open::<Document>(&state.path, "hidden-pass").unwrap();
        assert_eq!(doc.tree.folders.len(), 1);
        save.await.unwrap();
    }

    #[tokio::test]
    async fn uploads_run_in_the_background_in_the_order_of_the_saves() {
        let state = unlocked("autosync-queue").await;
        let remote = state.data_dir.join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        let (_, base) = sync::sync(&state.path, &remote, None, None).unwrap();
        {
            let mut c = state.config.lock().unwrap();
            c.sync_folder = Some(remote.clone());
            c.sync_base = base;
        }
        let mut queue = state.open_uploads().unwrap();
        assert!(state.open_uploads().is_none(), "one queue");
        let add = |name: &'static str| {
            state.mutate(move |d| {
                d.tree
                    .add_folder(name, None)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
        };
        let same = || {
            std::fs::read(&state.path).unwrap()
                == std::fs::read(sync::remote_path(&remote)).unwrap()
        };
        // Two saves before the first upload starts.
        add("A").await.unwrap();
        add("B").await.unwrap();
        assert!(!same(), "saving does not wait for the upload");
        let first = queue.recv().await.unwrap();
        state.run_upload(first).await;
        assert!(same(), "the first upload takes the newest version");
        let second = queue.recv().await.unwrap();
        state.run_upload(second).await;
        assert!(same());

        // The upload of the first save lands between the check and the write of the second one.
        add("C").await.unwrap();
        let pre = sync_pre(&state).await;
        let first = queue.recv().await.unwrap();
        state.run_upload(first).await;
        state
            .inner
            .lock()
            .await
            .as_ref()
            .unwrap()
            .vault
            .save(&Document::default())
            .unwrap();
        state.upload_saved(pre).await;
        // Quitting waits for what is still in the queue.
        let (_, ()) = tokio::join!(state.finish_uploads(), async {
            let upload = queue.recv().await.unwrap();
            state.run_upload(upload).await;
        });
        assert!(same(), "the second save is uploaded too");
        assert_eq!(
            state.config.lock().unwrap().sync_base,
            sync::file_hash(&state.path).unwrap()
        );
        let diag = state.diag.lock().unwrap().clone();
        assert!(diag.iter().all(|l| !l.contains("skipped")), "{diag:?}");
        state.finish_uploads().await;
    }

    #[tokio::test]
    async fn diagnostics_are_bounded() {
        let state = AppState::new(tmp("diag"));
        for i in 0..700 {
            state.log(format!("entry {i}"));
        }
        let d = state.diag.lock().unwrap();
        assert_eq!(d.len(), 500);
        assert!(d.back().unwrap().ends_with("entry 699"));
    }

    #[tokio::test]
    async fn mutation_without_changes_does_not_write_file() {
        let state = unlocked("noop").await;
        let before = std::fs::read(&state.path).unwrap();
        state.mutate(|_| Ok(())).await.unwrap();
        assert_eq!(std::fs::read(&state.path).unwrap(), before);
        assert!(!vault::backup_file(&state.path, 1).exists());

        // A real change still saves the file (a new nonce changes the bytes).
        state
            .mutate(|d| {
                d.tree
                    .add_folder("Change", None)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
            .await
            .unwrap();
        assert_ne!(std::fs::read(&state.path).unwrap(), before);
    }

    #[tokio::test]
    async fn cancel_trust_drops_pending_questions() {
        let state = AppState::new(tmp("cancel-trust"));
        let rx = state.open_trust_question();
        let (ptx, prx) = oneshot::channel::<PromptAnswer>();
        state.prompts.lock().unwrap().insert(Uuid::new_v4(), ptx);
        state.cancel_trust();
        assert!(state.trust.lock().unwrap().is_empty());
        assert!(rx.await.is_err());
        // A question from the SSH server (e.g. for a one-time code) is dropped together with the
        // trust questions.
        assert!(state.prompts.lock().unwrap().is_empty());
        assert!(prx.await.is_err());
    }

    /// Puts a real client with a stand-in process (no network) into the RDP map. The stand-in ends
    /// only after its input is closed, so the end event on the returned receiver proves that the
    /// client was closed. Outside Unix there is no stand-in (`None`).
    #[cfg(unix)]
    fn insert_fake_rdp(state: &AppState) -> Option<tokio::sync::mpsc::Receiver<rdp::Event>> {
        // A real RDP client with a stand-in process (no network): it ends only after its input is
        // closed, so the process end event proves that `close` was called.
        let worker = tmp("reload-worker").with_file_name("rdp-worker");
        std::fs::write(&worker, "#!/bin/sh\ncat > /dev/null\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let (etx, erx) = tokio::sync::mpsc::channel(rdp::EVENT_QUEUE);
        let params = rdp::ConnectParams {
            host: "127.0.0.1".into(),
            port: 3389,
            username: "u".into(),
            domain: None,
            password: "p".into(),
            kerberos: false,
            kdc: None,
            width: 800,
            height: 600,
            profile: rdp::LinkProfile::Fast,
            webauthn: false,
            smartcard: rdp::CardRedirect::Off,
            hardware_decoding: true,
            tunnel_port: None,
            audio: false,
            scale: 100,
            window: None,
            modern_tls: false,
        };
        let mut attempts = 0;
        let client = loop {
            match rdp::RdpClient::spawn(&worker, params.clone(), etx.clone()) {
                Ok(c) => break c,
                // A freshly written script is sometimes momentarily busy (ETXTBSY) in parallel
                // tests.
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 50 => {
                    attempts += 1;
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(e) => panic!("stand-in process: {e}"),
            }
        };
        drop(etx);
        state.rdp.lock().unwrap().insert(Uuid::new_v4(), client);
        Some(erx)
    }

    #[cfg(not(unix))]
    fn insert_fake_rdp(_state: &AppState) -> Option<tokio::sync::mpsc::Receiver<rdp::Event>> {
        None
    }

    /// An FTP server that answers just enough to sign in; returns its port.
    fn tiny_ftp_server() -> u16 {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut out, _)) = listener.accept() else {
                return;
            };
            let input = BufReader::new(out.try_clone().unwrap());
            let _ = out.write_all(b"220 test\r\n");
            for line in input.lines().map_while(Result::ok) {
                let reply = match line.split(' ').next().unwrap_or_default() {
                    "USER" => "331 go on",
                    "PASS" => "230 signed in",
                    "FEAT" => "502 no",
                    "PWD" => "257 \"/\"",
                    "QUIT" => "221 bye",
                    _ => "200 ok",
                };
                let _ = out.write_all(format!("{reply}\r\n").as_bytes());
            }
        });
        port
    }

    #[tokio::test]
    async fn lock_closes_ftp_vnc_and_rdp_sessions() {
        let state = unlocked("lock-all").await;
        let params = ftp::Params {
            host: "127.0.0.1".into(),
            port: tiny_ftp_server(),
            username: "u".into(),
            password: zeroize::Zeroizing::new(String::new()),
            tls: false,
        };
        let client = ftp::Client::connect(params, |_| async { false })
            .await
            .unwrap();
        state.ftp.lock().unwrap().insert(
            Uuid::new_v4(),
            Arc::new(FtpLive {
                client: client.clone(),
                name: "files".into(),
            }),
        );
        let (vnc, vnc_ended) = crate::vnc_sessions::VncLive::for_test();
        state.vnc.lock().unwrap().insert(Uuid::new_v4(), vnc);
        let rdp = insert_fake_rdp(&state);
        assert_eq!(state.live_sessions(), if rdp.is_some() { 3 } else { 2 });

        // The interface hears about the lock before the sessions are closed.
        let mut open_when_told = None;
        let told = || {
            let locked = state.inner.try_lock().is_ok_and(|inner| inner.is_none());
            open_when_told = Some((locked, state.live_sessions()));
        };
        let before = state.live_sessions();
        crate::commands::lock_and_close(&state, told).await;
        assert_eq!(open_when_told, Some((true, before)));
        assert_eq!(state.live_sessions(), 0);
        assert!(state.read(|_| Ok(())).await.is_err(), "the file is locked");
        assert!(client.is_closed(), "the FTP client was not closed");
        let limit = std::time::Duration::from_secs(10);
        tokio::time::timeout(limit, vnc_ended)
            .await
            .expect("the VNC session was not told to end");
        if let Some(mut rdp) = rdp {
            tokio::time::timeout(limit, rdp.recv())
                .await
                .expect("the RDP client was not closed");
        }
    }

    #[tokio::test]
    async fn reload_closes_sessions_and_trust_but_keeps_file_unlocked() {
        let state = unlocked("reload").await;
        *state.pending_link.lock().unwrap() = Some("ssh://srv".into());
        let rx = state.open_trust_question();
        let erx = insert_fake_rdp(&state);
        crate::commands::reset_after_reload(&state).await;
        assert!(state.sessions.lock().unwrap().is_empty());
        assert!(state.rdp.lock().unwrap().is_empty(), "RDP entry removed");
        if let Some(mut erx) = erx {
            assert!(
                tokio::time::timeout(std::time::Duration::from_secs(10), erx.recv())
                    .await
                    .is_ok(),
                "the RDP client was not closed"
            );
        }
        assert!(state.trust.lock().unwrap().is_empty());
        assert!(rx.await.is_err());
        // The file stays unlocked, and the link waiting for the unlock is not lost.
        assert!(state.read(|_| Ok(())).await.is_ok());
        assert_eq!(
            state.pending_link.lock().unwrap().as_deref(),
            Some("ssh://srv")
        );
        assert_eq!(state.reloads.load(std::sync::atomic::Ordering::SeqCst), 1);
        // A closed session leaves an entry in the log (on Windows there is no stand-in, so no
        // entry).
        let logged = state.diag.lock().unwrap().len();
        assert_eq!(logged, usize::from(cfg!(unix)));
    }

    #[tokio::test]
    async fn closing_all_sessions_ends_those_still_connecting() {
        let state = unlocked("connecting").await;
        let (attempt, _running) =
            crate::attempt::Attempt::begin(&state, Some(uuid::Uuid::new_v4()));
        assert!(!attempt.over(&state));
        // Quitting and the installation of an update, without a lock or a reload.
        crate::commands::close_all_sessions(&state).await;
        assert!(attempt.over(&state));
    }

    #[tokio::test]
    async fn reload_and_close_release_key_grab() {
        let state = unlocked("keys").await;
        let released = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let r = released.clone();
        state.keys.set(
            Uuid::new_v4(),
            Box::new(move || {
                r.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }),
        );
        // `lock_all` and `reset_after_reload` close the sessions through `close_all_sessions`.
        crate::commands::reset_after_reload(&state).await;
        assert_eq!(released.load(std::sync::atomic::Ordering::SeqCst), 1);
        // The second time there is nothing to release.
        crate::commands::close_all_sessions(&state).await;
        assert_eq!(released.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn locked_state_rejects_access() {
        let state = AppState::new(tmp("locked"));
        assert!(state.read(|_| Ok(())).await.is_err());
        assert!(state.mutate(|_| Ok(())).await.is_err());
    }
}
