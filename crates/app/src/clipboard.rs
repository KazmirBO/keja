//! System clipboard for RDP sessions: text, HTML, images and files in both directions.
//!
//! Clipboard contents never go to the log or to the frontend. We detect local changes by a
//! fingerprint (only when the session window has focus), and data set from the remote session is
//! recorded as the "last fingerprint" right away, so that we do not send the server back what it
//! sent itself.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, mpsc};
use std::time::Duration;

use rdp::clipfmt::{self, Rgba};
use rdp::{ClipKind, ToWorker};

/// Limits of the transferred data (the same orders of magnitude as in the RDP process).
pub const TEXT_LIMIT: usize = 1024 * 1024;
const HTML_LIMIT: usize = 4 * 1024 * 1024;
const IMAGE_LIMIT: usize = 32 * 1024 * 1024;
const MAX_FILES: usize = 5000;

/// Message about contents of the local clipboard the server does not get because of their size.
pub fn local_too_large() -> String {
    let [text, html, image] = limits();
    lang::tr!(
        "The local clipboard is too large for the session (limits: text {text} MiB, HTML {html} MiB, image {image} MiB uncompressed).",
        "Zawartość lokalnego schowka jest za duża dla sesji (limity: tekst {text} MiB, HTML {html} MiB, obraz {image} MiB bez kompresji)."
    )
}

/// The same for the remote clipboard.
pub fn remote_too_large() -> String {
    let [text, html, image] = limits();
    lang::tr!(
        "The clipboard of the remote session is too large (limits: text {text} MiB, HTML {html} MiB, image {image} MiB uncompressed).",
        "Zawartość schowka zdalnej sesji jest za duża (limity: tekst {text} MiB, HTML {html} MiB, obraz {image} MiB bez kompresji)."
    )
}

/// The limits of text, HTML and an image in MiB.
fn limits() -> [usize; 3] {
    [TEXT_LIMIT, HTML_LIMIT, IMAGE_LIMIT].map(|limit| limit / (1024 * 1024))
}

#[derive(Default, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub text: Option<String>,
    pub html: Option<String>,
    pub image: Option<Rgba>,
    pub files: Vec<PathBuf>,
    /// Some of the contents were left out because of their size.
    pub too_large: bool,
    /// Fingerprint of what was left out: another copy too large for the server is a change, too.
    left_out: u64,
}

impl Snapshot {
    pub fn kinds(&self) -> Vec<ClipKind> {
        let mut k = Vec::new();
        if self.text.is_some() {
            k.push(ClipKind::Text);
        }
        if self.html.is_some() {
            k.push(ClipKind::Html);
        }
        if self.image.is_some() {
            k.push(ClipKind::Image);
        }
        k
    }

    /// Fingerprint for detecting changes (it is not a cryptographic hash).
    pub fn fingerprint(&self) -> u64 {
        let mut h = DefaultHasher::new();
        self.text.hash(&mut h);
        self.html.hash(&mut h);
        if let Some(img) = &self.image {
            (img.width, img.height, img.rgba.len()).hash(&mut h);
            img.rgba.hash(&mut h);
        }
        self.files.hash(&mut h);
        self.too_large.hash(&mut h);
        self.left_out.hash(&mut h);
        h.finish()
    }

    /// Message announcing the clipboard contents to the server (files take priority).
    pub fn announcement(&self) -> Option<ToWorker> {
        if !self.files.is_empty() {
            return Some(ToWorker::ClipAnnounceFiles {
                paths: self
                    .files
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect(),
            });
        }
        let kinds = self.kinds();
        (!kinds.is_empty()).then_some(ToWorker::ClipAnnounce { kinds })
    }

    /// Data in the format the server asked for (empty when there is none): text and HTML as UTF-8,
    /// an image as DIB.
    pub fn data_for(&self, kind: ClipKind) -> Vec<u8> {
        match kind {
            ClipKind::Text => self.text.clone().unwrap_or_default().into_bytes(),
            ClipKind::Html => self.html.clone().unwrap_or_default().into_bytes(),
            ClipKind::Image => self
                .image
                .as_ref()
                .and_then(clipfmt::rgba_to_dib)
                .unwrap_or_default(),
        }
    }
}

/// What to fetch after the remote clipboard changes: files, and otherwise an image, HTML or text.
#[derive(Debug, PartialEq, Eq)]
pub enum Fetch {
    Files,
    Kind(ClipKind),
}

impl Fetch {
    pub fn command(&self) -> ToWorker {
        match self {
            Fetch::Files => ToWorker::ClipFetchFiles,
            Fetch::Kind(kind) => ToWorker::ClipFetch { kind: *kind },
        }
    }
}

/// An item ready to be put into the local clipboard.
#[derive(Debug, PartialEq, Eq)]
pub enum Item {
    Text(String),
    Html { html: String, alt: Option<String> },
    Image(Rgba),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Set(Item),
    Fetch(ClipKind),
    /// No format of the remote clipboard could be used, at least one because of its size.
    TooLarge,
    /// No format of the remote clipboard could be used.
    Unusable,
    /// Data nobody waits for any more.
    Ignore,
}

/// Assembles the remote clipboard from several fetches: HTML also needs the fallback text, and when
/// one format fails (refused, unreadable, too large), the next one of the same contents is taken.
#[derive(Default)]
pub struct RemoteAssembler {
    /// The kind whose data is on its way.
    asked: Option<ClipKind>,
    /// Other kinds of the same contents, the best first.
    rest: Vec<ClipKind>,
    /// HTML waiting for the fallback text.
    html: Option<String>,
    /// A kind that failed was too large.
    too_large: bool,
}

impl RemoteAssembler {
    pub fn on_remote(&mut self, kinds: &[ClipKind], files: bool) -> Option<Fetch> {
        *self = Self::default();
        if files {
            return Some(Fetch::Files);
        }
        self.rest = [ClipKind::Image, ClipKind::Html, ClipKind::Text]
            .into_iter()
            .filter(|kind| kinds.contains(kind))
            .collect();
        self.ask_next().map(Fetch::Kind)
    }

    /// Data still on its way is not needed any more.
    pub fn cancel(&mut self) {
        *self = Self::default();
    }

    fn ask_next(&mut self) -> Option<ClipKind> {
        self.asked = (!self.rest.is_empty()).then(|| self.rest.remove(0));
        self.asked
    }

    pub fn on_blob(&mut self, kind: ClipKind, data: Vec<u8>) -> Outcome {
        if self.asked != Some(kind) {
            return Outcome::Ignore;
        }
        let limit = match kind {
            ClipKind::Text => TEXT_LIMIT,
            ClipKind::Html => HTML_LIMIT,
            // The process has checked the image.
            ClipKind::Image => usize::MAX,
        };
        let too_large = data.len() > limit;
        let item = if too_large {
            None
        } else if kind == ClipKind::Image {
            clipfmt::dib_to_rgba(&data).map(Item::Image)
        } else {
            let text = String::from_utf8(data).ok().filter(|t| !t.is_empty());
            text.map(|text| match kind {
                ClipKind::Html => Item::Html {
                    html: text,
                    alt: None,
                },
                _ => Item::Text(text),
            })
        };
        let Some(item) = item else {
            return self.on_failed(kind, too_large);
        };
        if let Item::Html { html, .. } = &item
            && let Some(i) = self.rest.iter().position(|k| *k == ClipKind::Text)
        {
            self.rest.remove(i);
            self.html = Some(html.clone());
            self.asked = Some(ClipKind::Text);
            return Outcome::Fetch(ClipKind::Text);
        }
        let html = self.html.take();
        self.cancel();
        Outcome::Set(match (item, html) {
            (Item::Text(text), Some(html)) => Item::Html {
                html,
                alt: Some(text),
            },
            (item, _) => item,
        })
    }

    /// Data of this kind will not come or cannot be used.
    pub fn on_failed(&mut self, kind: ClipKind, too_large: bool) -> Outcome {
        if self.asked != Some(kind) {
            return Outcome::Ignore;
        }
        self.too_large |= too_large;
        // The HTML is good also without its fallback text.
        if let Some(html) = self.html.take() {
            self.cancel();
            return Outcome::Set(Item::Html { html, alt: None });
        }
        match self.ask_next() {
            Some(kind) => Outcome::Fetch(kind),
            None if self.too_large => Outcome::TooLarge,
            None => Outcome::Unusable,
        }
    }
}

// ---- access to the system clipboard (arboard) ----
//
// All access goes through one thread, which holds a single `arboard::Clipboard` instance for the
// whole run of the application. On X11 data put on the clipboard exists only as long as the
// instance that put it there is alive (without a clipboard manager it disappeared right away), and
// on Windows opening the clipboard from several threads in parallel gives errors and empty reads.

/// Result of putting data on the system clipboard; the error describes the cause (without clipboard
/// contents).
type SetResult = Result<(), String>;

enum Req {
    /// `None`: the clipboard could not be read (no access, or another program holds it).
    Snapshot(mpsc::Sender<Option<Snapshot>>),
    Item(Item, mpsc::Sender<SetResult>),
    Files(Vec<PathBuf>, mpsc::Sender<SetResult>),
    Text(mpsc::Sender<Option<String>>),
}

/// Error when access to the system clipboard could not be created.
const NO_CLIPBOARD: &str = "no access to the system clipboard";

/// Time limit for the clipboard thread's answer. No answer means no knowledge about the clipboard,
/// not an empty clipboard.
const HOST_TIMEOUT: Duration = Duration::from_secs(5);

/// Loop of the thread serving the requests. A panic while serving one request (e.g. in the
/// clipboard library on unusual contents put there by another program) does not end the thread:
/// that request stays unanswered, `reset` restores the state, and further requests keep working.
/// Without this one panic would turn off the clipboard of all RDP sessions until the application
/// exits.
fn serve<R, S>(
    rx: mpsc::Receiver<R>,
    mut state: S,
    handle: impl Fn(&mut S, R),
    reset: impl Fn(&mut S),
) {
    for req in rx {
        let outcome =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle(&mut state, req)));
        if outcome.is_err() {
            reset(&mut state);
        }
    }
}

fn handle_req(cb: &mut Option<arboard::Clipboard>, req: Req) {
    if cb.is_none() {
        *cb = arboard::Clipboard::new().ok();
    }
    match (req, cb.as_mut()) {
        (Req::Snapshot(reply), Some(c)) => {
            let _ = reply.send(patiently(|| read_snapshot(c)).ok());
        }
        (Req::Snapshot(reply), None) => {
            let _ = reply.send(None);
        }
        (Req::Item(item, reply), Some(c)) => {
            let _ = reply.send(write_item(c, &item).map_err(|e| e.to_string()));
        }
        (Req::Files(paths, reply), Some(c)) => {
            let _ = reply.send(write_files(c, &paths).map_err(|e| e.to_string()));
        }
        (Req::Text(reply), Some(c)) => {
            let _ = reply.send(c.get_text().ok());
        }
        (Req::Text(reply), None) => {
            let _ = reply.send(None);
        }
        (Req::Item(_, reply) | Req::Files(_, reply), None) => {
            let _ = reply.send(Err(NO_CLIPBOARD.into()));
        }
    }
}

fn host() -> &'static Mutex<mpsc::Sender<Req>> {
    static HOST: OnceLock<Mutex<mpsc::Sender<Req>>> = OnceLock::new();
    HOST.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<Req>();
        std::thread::Builder::new()
            .name("clipboard".into())
            // After a panic the clipboard instance is created anew on the next request.
            .spawn(move || serve(rx, None, handle_req, |cb| *cb = None))
            .expect("clipboard thread");
        Mutex::new(tx)
    })
}

/// Sends a request to the clipboard thread. `None` when the thread did not answer in time or the
/// request ended with a panic.
fn ask<T>(make: impl FnOnce(mpsc::Sender<T>) -> Req) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    host().lock().expect("clipboard").send(make(tx)).ok()?;
    rx.recv_timeout(HOST_TIMEOUT).ok()
}

/// Current contents of the system clipboard (blocking). `None` means no read.
pub fn snapshot() -> Option<Snapshot> {
    ask(Req::Snapshot).flatten()
}

/// The longest text pasted from the clipboard by the interface.
const MAX_PASTE: usize = 1024 * 1024;

/// Text from the system clipboard for pasting with the right button (reading in WebKitGTK is
/// sometimes blocked, so it goes through the clipboard thread). It does not depend on the RDP
/// clipboard switch, and the content does not go to the log.
#[tauri::command]
pub async fn read_clipboard_text() -> Result<String, String> {
    let reply = tokio::task::spawn_blocking(|| ask(Req::Text))
        .await
        .map_err(|e| e.to_string())?
        .ok_or(lang::pick(
            "Cannot read the clipboard.",
            "Nie można odczytać schowka.",
        ))?;
    let text = reply.unwrap_or_default();
    if text.len() > MAX_PASTE {
        return Err(lang::pick(
            "The text in the clipboard is too large to paste (the limit is 1 MiB).",
            "Tekst w schowku jest za duży do wklejenia (limit 1 MiB).",
        )
        .into());
    }
    Ok(text)
}

/// What is known about the last seen contents of the local clipboard.
#[derive(Default)]
struct Seen {
    /// Fingerprint of the contents last announced or last set from the remote session.
    fp: Option<u64>,
    /// After data from the remote session was set the clipboard could not be read: the next
    /// successful read is accepted as known without announcing, so that the server's data does not
    /// come back to it as an echo.
    adopt_next: bool,
    /// Number of the newest data from the remote session that was set, or that a local change has
    /// overtaken (`ClipSync::issued`).
    newest: u64,
}

impl Seen {
    /// Result of a clipboard read; returns a snapshot if the contents are new and have to be
    /// announced. No read changes nothing: treated as an empty clipboard it would replace the
    /// announced contents with empty ones, and announce them a second time a moment later.
    fn observe(&mut self, snap: Option<Snapshot>) -> Option<Snapshot> {
        let snap = snap?;
        let fp = snap.fingerprint();
        let adopt = std::mem::take(&mut self.adopt_next);
        if adopt || self.fp == Some(fp) {
            self.fp = Some(fp);
            return None;
        }
        self.fp = Some(fp);
        Some(snap)
    }

    /// After data from the remote session was set; `after` is the clipboard read after setting.
    fn applied(&mut self, after: Option<Snapshot>) {
        match after {
            Some(snap) => {
                self.fp = Some(snap.fingerprint());
                self.adopt_next = false;
            }
            None => self.adopt_next = true,
        }
    }
}

/// Repeats an operation while another program holds the clipboard. On Windows programs that watch
/// the clipboard open it right after every change, and the library waits for them only 25 ms.
fn patiently<T>(
    mut operation: impl FnMut() -> Result<T, arboard::Error>,
) -> Result<T, arboard::Error> {
    for _ in 0..10 {
        match operation() {
            Err(arboard::Error::ClipboardOccupied) => {
                std::thread::sleep(Duration::from_millis(50));
            }
            done => return done,
        }
    }
    operation()
}

/// A clipboard read of one format: `Ok(None)` when the clipboard does not have it, `Err` when it
/// could not be read at all (another program holds it). A failed read must not look like an
/// empty format: the snapshot would announce only part of the contents.
fn read_format<T>(r: Result<T, arboard::Error>) -> Result<Option<T>, arboard::Error> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e @ arboard::Error::ClipboardOccupied) => Err(e),
        Err(_) => Ok(None),
    }
}

/// Contents of the clipboard; an error when it could not be read.
fn read_snapshot(c: &mut arboard::Clipboard) -> Result<Snapshot, arboard::Error> {
    let files: Vec<PathBuf> = read_format(c.get().file_list())?
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.exists())
        .take(MAX_FILES)
        .collect();
    if !files.is_empty() {
        return Ok(Snapshot {
            files,
            ..Default::default()
        });
    }
    let text = read_format(c.get_text())?;
    let html = read_format(c.get().html())?;
    let image = read_format(c.get_image())?;
    let mut too_large = false;
    let mut left_out = DefaultHasher::new();
    let mut fits = |data: &[u8], limit: usize| {
        let fits = data.len() <= limit;
        if !fits {
            too_large = true;
            data.hash(&mut left_out);
        }
        fits
    };
    let text = text.filter(|t| !t.is_empty() && fits(t.as_bytes(), TEXT_LIMIT));
    let html = html.filter(|h| !h.is_empty() && fits(h.as_bytes(), HTML_LIMIT));
    let image = image.filter(|i| fits(&i.bytes, IMAGE_LIMIT));
    Ok(Snapshot {
        too_large,
        left_out: left_out.finish(),
        text,
        html,
        image: image.and_then(|i| {
            Some(Rgba {
                width: u32::try_from(i.width).ok()?,
                height: u32::try_from(i.height).ok()?,
                rgba: i.bytes.into_owned(),
            })
        }),
        files: Vec::new(),
    })
}

fn write_item(c: &mut arboard::Clipboard, item: &Item) -> Result<(), arboard::Error> {
    patiently(|| match item {
        Item::Text(t) => c.set_text(t),
        Item::Html { html, alt } => c.set().html(html, alt.as_ref()),
        Item::Image(img) => c.set_image(arboard::ImageData {
            width: img.width as usize,
            height: img.height as usize,
            bytes: (&img.rgba).into(),
        }),
    })
}

fn write_files(c: &mut arboard::Clipboard, paths: &[PathBuf]) -> Result<(), arboard::Error> {
    // On Windows the library adds the files to what the clipboard already holds, unlike the other
    // formats and systems: programs would still paste the old text, and the file manager the files
    // copied before. The clipboard is emptied only when there is something to put on it.
    if cfg!(windows) {
        if !paths.iter().any(|p| p.exists()) {
            return Err(arboard::Error::ConversionFailure);
        }
        patiently(|| c.clear())?;
    }
    patiently(|| c.set().file_list(paths))
}

/// Data from the remote clipboard ready to be put on the local clipboard.
#[derive(Debug, PartialEq, Eq)]
pub enum Ready {
    Item(Item),
    /// Files downloaded from the server (paths in the session's download directory).
    Files(Vec<PathBuf>),
}

/// What waits for focus to return.
enum Pending {
    /// A change of the remote clipboard that has not been fetched yet.
    Changed(Vec<ClipKind>, bool),
    /// Data fetched when the session window no longer had focus.
    Ready(Ready),
}

/// What to do after focus returns (`ClipSync::take_pending`).
#[derive(Debug, PartialEq, Eq)]
pub enum Resume {
    /// Fetch the deferred remote change.
    Fetch(Fetch),
    /// Set the ready data (`ClipSync::put` with this number).
    Put(Ready, u64),
}

/// Fate of data that arrived from the remote clipboard (`ClipSync::arrived`).
#[derive(Debug, PartialEq, Eq)]
pub enum Arrived {
    /// The window has focus: set now (`ClipSync::put` with this number).
    Apply(Ready, u64),
    /// No focus: the data waits for it to return.
    Held,
    /// No focus, and a newer remote change is already waiting: the data is dropped.
    Superseded,
}

/// Fate of data to be put on the local clipboard (`ClipSync::put`).
#[derive(Debug, PartialEq, Eq)]
pub enum Put {
    Done,
    Failed(String),
    /// The focus went away in the meantime: the data waits for it to return.
    Held,
    /// Something newer has already been put there or copied.
    Superseded,
}

/// What a check of the local clipboard found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LocalChange {
    /// Announcement for the server.
    pub message: Option<ToWorker>,
    /// The new contents are too large, so the server does not get them.
    pub too_large: bool,
}

/// How many downloads put on the local clipboard stay on the disk: the current one, and the one
/// before, whose files may still be being pasted.
const KEPT_DOWNLOADS: usize = 2;

/// Folders with files downloaded from the server, by number.
#[derive(Default)]
struct Downloads {
    next: u32,
    on_disk: Vec<u32>,
    /// The folder given to the process whose files have not arrived yet.
    loading: Option<u32>,
    /// The folders whose files were put on the local clipboard, the newest first.
    used: Vec<u32>,
    /// The session has ended: nothing more goes to the clipboard.
    closed: bool,
}

impl Downloads {
    /// Takes the folders older than `before` that are not kept off the list.
    fn unused(&mut self, before: u32) -> Vec<u32> {
        let used = &self.used;
        self.on_disk
            .extract_if(.., |n| *n < before && !used.contains(n))
            .collect()
    }

    /// Takes the folder of a download that will not be finished off the list.
    fn unfinished(&mut self) -> Vec<u32> {
        let gone = self.loading.take();
        self.on_disk.retain(|n| Some(*n) != gone);
        gone.into_iter().collect()
    }
}

/// After this many failed checks in a row remote data does not wait for the local clipboard any more.
/// The contents of a program that hangs cannot be read until something replaces them, and the data
/// from the server is often the only thing that will.
const FAILED_CHECKS: u8 = 3;

/// Clipboard sync state of one session.
pub struct ClipSync {
    /// Whether the session window has focus: only then do we announce local clipboard changes and
    /// accept remote ones.
    pub watching: AtomicBool,
    /// The window got focus and the local clipboard has not been read since then: it may hold
    /// something newer, so remote data waits for that check like without focus.
    unchecked: AtomicBool,
    /// Checks of the local clipboard that failed since the last successful one (`FAILED_CHECKS`).
    failed_checks: AtomicU8,
    /// Counts the remote changes that came with focus: one that comes while the local clipboard is
    /// being read is newer than what the read finds.
    remote_changes: AtomicU64,
    /// Last seen clipboard contents. The lock covers the whole clipboard read and write, so that a
    /// change check does not fall between setting and recording the fingerprint.
    last: Mutex<Seen>,
    /// Snapshot from the moment of the last announcement: the server gets data only from it, never
    /// from the current clipboard, so it will not read anything copied later in another program.
    announced: Mutex<Option<Snapshot>>,
    /// A change of the remote clipboard, or ready data from it, that arrived without focus; they
    /// wait for focus to return (`take_pending`). Under this lock we also check `watching`, so that
    /// deferring does not miss the return of focus.
    pending: Mutex<Option<Pending>>,
    pub remote: Mutex<RemoteAssembler>,
    /// Whether the clipboard of the server holds our last announcement.
    ours: AtomicBool,
    /// Number of the last data from the remote clipboard that was ready to be set. The data is set
    /// in separate tasks, so the number says which is newer.
    issued: AtomicU64,
    download_root: PathBuf,
    downloads: Mutex<Downloads>,
}

impl ClipSync {
    pub fn new(download_root: PathBuf) -> Self {
        Self {
            watching: AtomicBool::new(false),
            unchecked: AtomicBool::new(false),
            failed_checks: AtomicU8::new(0),
            remote_changes: AtomicU64::new(0),
            last: Mutex::default(),
            announced: Mutex::new(None),
            pending: Mutex::new(None),
            remote: Mutex::default(),
            ours: AtomicBool::new(false),
            issued: AtomicU64::new(0),
            download_root,
            downloads: Mutex::default(),
        }
    }

    /// The session window got or lost focus.
    pub fn focus(&self, focused: bool) {
        if focused {
            self.unchecked.store(true, Ordering::Relaxed);
        }
        self.watching.store(focused, Ordering::Relaxed);
    }

    /// Whether remote data may go to the local clipboard now.
    fn open(&self) -> bool {
        self.watching.load(Ordering::Relaxed)
            && (!self.unchecked.load(Ordering::Relaxed)
                || self.failed_checks.load(Ordering::Relaxed) >= FAILED_CHECKS)
    }

    /// An announcement, if the local clipboard changed since the last one (blocking, called from
    /// `spawn_blocking`). An announcement invalidates the deferred remote change and the remote data
    /// still on its way: the newer local change wins.
    pub fn local_announcement(&self) -> LocalChange {
        self.announce(snapshot)
    }

    fn announce(&self, read: impl FnOnce() -> Option<Snapshot>) -> LocalChange {
        let mut last = self.last.lock().expect("clip");
        let remote_changes = self.remote_changes.load(Ordering::Relaxed);
        let read = read();
        let failed = match read {
            Some(_) => 0,
            None => self.failed_checks.load(Ordering::Relaxed).saturating_add(1),
        };
        self.failed_checks.store(failed, Ordering::Relaxed);
        // The read can take seconds: when the window lost focus in the meantime, the contents may
        // come from another program the user switched to, so they wait for focus to return
        // (`last` is not updated, the next read sees them as new).
        if !self.watching.load(Ordering::Relaxed) {
            return LocalChange::default();
        }
        if read.is_some() {
            self.unchecked.store(false, Ordering::Relaxed);
        }
        let Some(snap) = last.observe(read) else {
            return LocalChange::default();
        };
        let message = snap.announcement();
        let too_large = snap.too_large && message.is_none();
        let mut pending = self.pending.lock().expect("clip");
        // The user copied something in the session during the read: that is newer.
        if self.remote_changes.load(Ordering::Relaxed) != remote_changes {
            return LocalChange::default();
        }
        *self.announced.lock().expect("clip") = Some(snap);
        // Contents too large for the server are what the user copied last, too.
        if message.is_some() || too_large {
            *pending = None;
            self.remote.lock().expect("clip").cancel();
            // Files on their way from the server are not wanted any more (`arrived`).
            self.downloads.lock().expect("clip").loading = None;
            last.newest = self.issued.load(Ordering::Relaxed);
        }
        // Contents that cannot be announced replace the previous ones too: the server would go on
        // offering those, and every paste there would fail. The clipboard of the server is emptied
        // only when it holds our announcement.
        let ours = self.ours.swap(message.is_some(), Ordering::Relaxed);
        LocalChange {
            message: message
                .or_else(|| ours.then_some(ToWorker::ClipAnnounce { kinds: Vec::new() })),
            too_large,
        }
    }

    /// Forgets the announced snapshot (e.g. after the clipboard is turned off): the server will no
    /// longer get this data.
    pub fn forget_announced(&self) {
        *self.announced.lock().expect("clip") = None;
        // Remote data waiting for focus or on its way would otherwise still be put into the local
        // clipboard after the clipboard was turned off.
        *self.last.lock().expect("clip") = Seen {
            newest: self.issued.load(Ordering::Relaxed),
            ..Seen::default()
        };
        *self.pending.lock().expect("clip") = None;
        self.remote.lock().expect("clip").cancel();
        self.ours.store(false, Ordering::Relaxed);
        let gone = self.downloads.lock().expect("clip").unfinished();
        self.remove_downloads(gone);
    }

    /// Answer to the server's request for data: only the announced kinds from the announced
    /// snapshot.
    pub fn answer(&self, kind: ClipKind) -> ToWorker {
        let data = self
            .announced
            .lock()
            .expect("clip")
            .as_ref()
            .filter(|s| s.kinds().contains(&kind))
            .map(|s| s.data_for(kind))
            .unwrap_or_default();
        ToWorker::ClipData { kind, data }
    }

    /// The remote clipboard changed. With focus returns what to fetch; without focus defers the
    /// change (also in place of ready data deferred earlier: the newer change wins).
    pub fn on_remote(&self, kinds: Vec<ClipKind>, files: bool) -> Option<Fetch> {
        // The process ended the download of the previous contents before it told about the new ones.
        let gone = self.downloads.lock().expect("clip").unfinished();
        self.remove_downloads(gone);
        let mut pending = self.pending.lock().expect("clip");
        self.ours.store(false, Ordering::Relaxed);
        let mut remote = self.remote.lock().expect("clip");
        if self.watching.load(Ordering::Relaxed) && (files || !kinds.is_empty()) {
            self.remote_changes.fetch_add(1, Ordering::Relaxed);
        }
        if self.open() {
            *pending = None;
            remote.on_remote(&kinds, files)
        } else {
            remote.cancel();
            *pending = Some(Pending::Changed(kinds, files));
            None
        }
    }

    /// After focus returns and the local clipboard was checked: a deferred remote change to fetch or
    /// ready data to set.
    pub fn take_pending(&self) -> Option<Resume> {
        let mut pending = self.pending.lock().expect("clip");
        // Focus may have gone in the meantime, or the local clipboard could not be read: then
        // everything keeps waiting.
        if !self.open() {
            return None;
        }
        match pending.take()? {
            Pending::Changed(kinds, files) => self
                .remote
                .lock()
                .expect("clip")
                .on_remote(&kinds, files)
                .map(Resume::Fetch),
            Pending::Ready(ready) => Some(Resume::Put(ready, self.issue())),
        }
    }

    /// Data from the remote clipboard arrived (fetched on a request sent with focus). Without focus
    /// it does not go to the local clipboard, because it would replace the clipboard used in
    /// another program (the server may answer arbitrarily later): it waits ready for focus to
    /// return, without fetching again. A newer remote change deferred in the meantime wins, and
    /// then this data is dropped.
    pub fn arrived(&self, ready: Ready) -> Arrived {
        // The files of a download that something newer has overtaken still come when they were
        // complete before the process learned about it.
        if let Some(n) = self.folder(&ready) {
            let mut downloads = self.downloads.lock().expect("clip");
            if downloads.loading != Some(n) {
                return Arrived::Superseded;
            }
            downloads.loading = None;
        }
        let mut pending = self.pending.lock().expect("clip");
        if self.open() {
            return Arrived::Apply(ready, self.issue());
        }
        if matches!(*pending, Some(Pending::Changed(..))) {
            return Arrived::Superseded;
        }
        *pending = Some(Pending::Ready(ready));
        Arrived::Held
    }

    /// Number for data ready to be set, always given under the lock of `pending`.
    fn issue(&self) -> u64 {
        self.issued.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Puts data from the remote clipboard on the local one and remembers the fingerprint so as not
    /// to send it back (blocking). `number` comes with the data (`Arrived::Apply`, `Resume::Put`).
    pub fn put(&self, ready: Ready, number: u64) -> Put {
        self.put_with(ready, number, |ready, last| {
            let reply = match ready {
                Ready::Item(item) => ask(|tx| Req::Item(item, tx)),
                Ready::Files(paths) => ask(|tx| Req::Files(paths, tx)),
            };
            Self::finish_apply(last, reply)
        })
    }

    fn put_with(
        &self,
        ready: Ready,
        number: u64,
        set: impl FnOnce(Ready, &mut Seen) -> SetResult,
    ) -> Put {
        let mut last = self.last.lock().expect("clip");
        // Waiting for the lock can take seconds when the system clipboard does not respond.
        // Meanwhile newer data may have been set or copied locally, or the focus may have gone:
        // the user would then find old data in place of what they copied in another program.
        if number <= last.newest {
            return Put::Superseded;
        }
        {
            let mut pending = self.pending.lock().expect("clip");
            if !self.open() {
                if pending.is_some() {
                    return Put::Superseded;
                }
                *pending = Some(Pending::Ready(ready));
                return Put::Held;
            }
        }
        let folder = self.folder(&ready);
        if folder.is_some() && self.downloads.lock().expect("clip").closed {
            return Put::Superseded;
        }
        last.newest = number;
        if let Err(e) = set(ready, &mut last) {
            return Put::Failed(e);
        }
        if let Some(n) = folder {
            let gone = {
                let mut downloads = self.downloads.lock().expect("clip");
                downloads.used.retain(|used| *used != n);
                downloads.used.insert(0, n);
                downloads.used.truncate(KEPT_DOWNLOADS);
                // Newer folders can belong to a download in progress.
                downloads.unused(n)
            };
            self.remove_downloads(gone);
        }
        Put::Done
    }

    /// After an attempt to set: the fingerprint only after success. Without an answer from the
    /// clipboard thread (time limit) the data may still have reached the clipboard, so the next
    /// read is accepted without announcing, so that it does not come back to the server as an echo.
    fn finish_apply(last: &mut Seen, reply: Option<SetResult>) -> SetResult {
        match reply {
            Some(Ok(())) => {
                last.applied(snapshot());
                Ok(())
            }
            Some(Err(e)) => Err(format!("could not set the clipboard: {e}")),
            None => {
                last.applied(None);
                Err("the system clipboard did not respond".into())
            }
        }
    }

    /// A new directory for downloaded files. The one of a download that did not finish is removed;
    /// those put on the local clipboard only when newer files have taken their place there (`put`),
    /// because the new download may still fail, and the files may be being pasted right now.
    pub fn next_download_dir(&self) -> PathBuf {
        let (n, gone) = {
            let mut downloads = self.downloads.lock().expect("clip");
            let gone = downloads.unfinished();
            let n = downloads.next;
            downloads.next += 1;
            downloads.on_disk.push(n);
            downloads.loading = Some(n);
            (n, gone)
        };
        self.remove_downloads(gone);
        self.download_root.join(n.to_string())
    }

    /// Number of the download directory the files lie in.
    fn folder(&self, ready: &Ready) -> Option<u32> {
        let Ready::Files(paths) = ready else {
            return None;
        };
        let rest = paths.first()?.strip_prefix(&self.download_root).ok()?;
        rest.components().next()?.as_os_str().to_str()?.parse().ok()
    }

    /// Removing up to 5000 files takes time: a separate thread does it, so as not to hold up the
    /// session's event loop (the image). The RDP process has already stopped downloading to these
    /// directories.
    fn remove_downloads(&self, numbers: Vec<u32>) {
        if numbers.is_empty() {
            return;
        }
        let root = self.download_root.clone();
        std::thread::spawn(move || {
            for n in numbers {
                let _ = std::fs::remove_dir_all(root.join(n.to_string()));
            }
        });
    }

    /// The session has ended (blocking): removes the downloaded files that are not on the local
    /// clipboard. True when some are left, because users close a session and only then paste; they
    /// are removed with [`Self::remove_leftovers`].
    pub fn close(&self) -> bool {
        // Data being set right now is set first.
        let _last = self.last.lock().expect("clip");
        // The files left on the clipboard can keep this state for hours: the contents of the
        // clipboard go now, together with the session.
        *self.announced.lock().expect("clip") = None;
        *self.pending.lock().expect("clip") = None;
        self.remote.lock().expect("clip").cancel();
        let mut downloads = self.downloads.lock().expect("clip");
        downloads.closed = true;
        if downloads.used.is_empty() {
            let _ = std::fs::remove_dir_all(&self.download_root);
            return false;
        }
        for n in downloads.unused(u32::MAX) {
            let _ = std::fs::remove_dir_all(self.download_root.join(n.to_string()));
        }
        true
    }

    /// Removes the files left after the end of the session, unless the system clipboard still
    /// points at them or cannot be read (blocking). True when nothing is left.
    pub fn remove_leftovers(&self) -> bool {
        let Ok(root) = self.download_root.canonicalize() else {
            return true;
        };
        let Some(snap) = snapshot() else {
            return false;
        };
        if points_into(&snap.files, &root) {
            return false;
        }
        std::fs::remove_dir_all(&root).is_ok()
    }
}

/// Whether any of the files lies in the directory `root` (a canonical path).
fn points_into(files: &[PathBuf], root: &Path) -> bool {
    files
        .iter()
        .any(|f| f.canonicalize().is_ok_and(|f| f.starts_with(root)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn img() -> Rgba {
        Rgba {
            width: 2,
            height: 1,
            rgba: vec![1, 2, 3, 255, 4, 5, 6, 255],
        }
    }

    fn text(t: &str) -> Snapshot {
        Snapshot {
            text: Some(t.into()),
            ..Default::default()
        }
    }

    #[test]
    fn panic_in_one_request_does_not_stop_the_clipboard_thread() {
        let (tx, rx) = mpsc::channel::<(u32, mpsc::Sender<u32>)>();
        let worker = std::thread::spawn(move || {
            serve(
                rx,
                0u32,
                |served, (n, reply): (u32, mpsc::Sender<u32>)| {
                    assert!(n != 13, "simulated panic of the clipboard library");
                    *served += 1;
                    let _ = reply.send(*served);
                },
                |served| *served = 100,
            )
        });
        let ask = |n: u32| {
            let (reply, answer) = mpsc::channel();
            tx.send((n, reply)).unwrap();
            answer.recv_timeout(Duration::from_secs(5)).ok()
        };
        assert_eq!(ask(1), Some(1));
        assert_eq!(ask(13), None, "a request that panics stays unanswered");
        assert_eq!(
            ask(2),
            Some(101),
            "the thread is alive and the state was restored"
        );
        drop(tx);
        worker.join().unwrap();
    }

    #[test]
    fn failed_clipboard_read_is_not_an_empty_clipboard() {
        // `Snapshot` deliberately has no `Debug` (clipboard contents do not go to logs), so we
        // compare text.
        let mut seen = Seen::default();
        let mut see = |s: Option<Snapshot>| seen.observe(s).and_then(|s| s.text);
        assert_eq!(see(Some(text("a"))).as_deref(), Some("a"));
        assert_eq!(see(Some(text("a"))), None, "no change");
        // No read (time limit) does not change the state: the same contents are not announced a
        // second time.
        assert_eq!(see(None), None);
        assert_eq!(see(Some(text("a"))), None);
        assert_eq!(see(Some(text("b"))).as_deref(), Some("b"));
    }

    #[test]
    fn remote_item_is_not_echoed_even_when_read_back_fails() {
        let mut seen = Seen::default();
        // The read after setting succeeded: these contents are known.
        seen.applied(Some(text("from remote")));
        assert!(seen.observe(Some(text("from remote"))).is_none());
        // The read after setting failed: the next successful read is accepted without announcing.
        seen.applied(None);
        assert!(seen.observe(None).is_none());
        assert!(seen.observe(Some(text("from remote 2"))).is_none());
        let announced = seen.observe(Some(text("local"))).and_then(|s| s.text);
        assert_eq!(announced.as_deref(), Some("local"));
    }

    #[test]
    fn remote_priority_is_files_image_html_text() {
        let mut a = RemoteAssembler::default();
        let all = [ClipKind::Text, ClipKind::Html, ClipKind::Image];
        assert_eq!(a.on_remote(&all, true), Some(Fetch::Files));
        assert_eq!(a.on_remote(&all, false), Some(Fetch::Kind(ClipKind::Image)));
        assert_eq!(
            a.on_remote(&[ClipKind::Text, ClipKind::Html], false),
            Some(Fetch::Kind(ClipKind::Html))
        );
        assert_eq!(
            a.on_remote(&[ClipKind::Text], false),
            Some(Fetch::Kind(ClipKind::Text))
        );
        assert_eq!(a.on_remote(&[], false), None);
    }

    #[test]
    fn html_with_text_waits_for_text_then_sets_both() {
        let mut a = RemoteAssembler::default();
        a.on_remote(&[ClipKind::Text, ClipKind::Html], false);
        assert_eq!(
            a.on_blob(ClipKind::Html, b"<b>x</b>".to_vec()),
            Outcome::Fetch(ClipKind::Text)
        );
        assert_eq!(
            a.on_blob(ClipKind::Text, "x".as_bytes().to_vec()),
            Outcome::Set(Item::Html {
                html: "<b>x</b>".into(),
                alt: Some("x".into())
            })
        );
        // Data nobody waits for any more is skipped; the next contents start from scratch.
        assert_eq!(a.on_blob(ClipKind::Text, b"y".to_vec()), Outcome::Ignore);
        a.on_remote(&[ClipKind::Text], false);
        assert_eq!(
            a.on_blob(ClipKind::Text, b"y".to_vec()),
            Outcome::Set(Item::Text("y".into()))
        );
    }

    #[test]
    fn a_format_that_fails_gives_way_to_the_next_one() {
        let all = [ClipKind::Text, ClipKind::Html, ClipKind::Image];
        let mut a = RemoteAssembler::default();
        // An unsupported image, then HTML over the limit, then text.
        a.on_remote(&all, false);
        assert_eq!(
            a.on_blob(ClipKind::Image, vec![1, 2, 3]),
            Outcome::Fetch(ClipKind::Html)
        );
        assert_eq!(
            a.on_blob(ClipKind::Html, vec![b'a'; HTML_LIMIT + 1]),
            Outcome::Fetch(ClipKind::Text)
        );
        assert_eq!(
            a.on_blob(ClipKind::Text, b"t".to_vec()),
            Outcome::Set(Item::Text("t".into()))
        );
        // HTML that came stays also without its text: empty, too large or refused.
        type Fail = fn(&mut RemoteAssembler) -> Outcome;
        let failures: [Fail; 3] = [
            |a| a.on_blob(ClipKind::Text, Vec::new()),
            |a| a.on_blob(ClipKind::Text, vec![b'a'; TEXT_LIMIT + 1]),
            |a| a.on_failed(ClipKind::Text, false),
        ];
        for fail in failures {
            a.on_remote(&[ClipKind::Text, ClipKind::Html], false);
            a.on_blob(ClipKind::Html, b"<b>x</b>".to_vec());
            assert_eq!(
                fail(&mut a),
                Outcome::Set(Item::Html {
                    html: "<b>x</b>".into(),
                    alt: None
                })
            );
        }
        // Nothing is left: the user hears about the size, the log about the rest.
        a.on_remote(&[ClipKind::Text, ClipKind::Image], false);
        assert_eq!(
            a.on_failed(ClipKind::Image, true),
            Outcome::Fetch(ClipKind::Text)
        );
        // An answer to a request of older contents changes nothing.
        assert_eq!(a.on_failed(ClipKind::Image, false), Outcome::Ignore);
        assert_eq!(a.on_failed(ClipKind::Text, false), Outcome::TooLarge);
        a.on_remote(&[ClipKind::Text], false);
        assert_eq!(a.on_failed(ClipKind::Text, false), Outcome::Unusable);
    }

    #[test]
    fn html_without_text_is_set_directly() {
        let mut a = RemoteAssembler::default();
        a.on_remote(&[ClipKind::Html], false);
        assert_eq!(
            a.on_blob(ClipKind::Html, b"<i>a</i>".to_vec()),
            Outcome::Set(Item::Html {
                html: "<i>a</i>".into(),
                alt: None
            })
        );
    }

    #[test]
    fn bad_blobs_are_not_used() {
        let mut a = RemoteAssembler::default();
        for (kind, data, outcome) in [
            (ClipKind::Text, vec![0xff, 0xfe], Outcome::Unusable),
            (ClipKind::Text, Vec::new(), Outcome::Unusable),
            (
                ClipKind::Text,
                vec![b'a'; TEXT_LIMIT + 1],
                Outcome::TooLarge,
            ),
            (ClipKind::Image, vec![1, 2, 3], Outcome::Unusable),
        ] {
            a.on_remote(&[kind], false);
            assert_eq!(a.on_blob(kind, data), outcome);
        }
    }

    #[test]
    fn image_round_trips_through_dib() {
        let snap = Snapshot {
            image: Some(img()),
            ..Default::default()
        };
        let dib = snap.data_for(ClipKind::Image);
        let mut a = RemoteAssembler::default();
        a.on_remote(&[ClipKind::Image], false);
        assert_eq!(
            a.on_blob(ClipKind::Image, dib),
            Outcome::Set(Item::Image(img()))
        );
        assert!(Snapshot::default().data_for(ClipKind::Image).is_empty());
    }

    #[test]
    fn announcements_prefer_files_and_skip_empty() {
        assert_eq!(Snapshot::default().announcement(), None);
        let s = Snapshot {
            text: Some("a".into()),
            image: Some(img()),
            ..Default::default()
        };
        assert_eq!(
            s.announcement(),
            Some(ToWorker::ClipAnnounce {
                kinds: vec![ClipKind::Text, ClipKind::Image]
            })
        );
        let f = Snapshot {
            text: Some("a".into()),
            files: vec!["/tmp/x".into()],
            ..Default::default()
        };
        assert_eq!(
            f.announcement(),
            Some(ToWorker::ClipAnnounceFiles {
                paths: vec!["/tmp/x".into()]
            })
        );
    }

    #[test]
    fn fingerprint_changes_with_content_and_is_stable() {
        let a = Snapshot {
            text: Some("a".into()),
            ..Default::default()
        };
        let b = Snapshot {
            text: Some("b".into()),
            ..Default::default()
        };
        assert_eq!(a.fingerprint(), a.clone().fingerprint());
        assert_ne!(a.fingerprint(), b.fingerprint());
        let mut c = a.clone();
        c.image = Some(img());
        assert_ne!(a.fingerprint(), c.fingerprint());
        // Two copies too large for the server are two copies.
        let big = |left_out| Snapshot {
            too_large: true,
            left_out,
            ..Default::default()
        };
        assert_ne!(big(1).fingerprint(), big(2).fingerprint());
    }

    /// A session clipboard with focus and its download directory.
    fn session(name: &str) -> (ClipSync, PathBuf) {
        let root = std::env::temp_dir().join(format!("mrm-dl-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let sync = ClipSync::new(root.clone());
        sync.watching.store(true, Ordering::Relaxed);
        (sync, root)
    }

    /// Files downloaded by the process to a new directory.
    fn download(sync: &ClipSync) -> (PathBuf, Ready) {
        let dir = sync.next_download_dir();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a"), b"x").unwrap();
        let files = Ready::Files(vec![dir.join("a")]);
        (dir, files)
    }

    fn number(arrived: Arrived) -> (Ready, u64) {
        match arrived {
            Arrived::Apply(ready, number) => (ready, number),
            other => panic!("{other:?}"),
        }
    }

    /// Puts data that arrived, without the system clipboard.
    fn put(sync: &ClipSync, ready: Ready, result: SetResult) -> Put {
        let (ready, number) = number(sync.arrived(ready));
        sync.put_with(ready, number, |_, _| result)
    }

    /// Removal runs in the background.
    fn wait_until_gone(dir: &Path) {
        let start = std::time::Instant::now();
        while dir.exists() && start.elapsed() < Duration::from_secs(30) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!dir.exists(), "{} should be removed", dir.display());
    }

    #[test]
    fn downloaded_files_stay_until_newer_ones_replace_them_on_the_clipboard() {
        let (sync, root) = session("kept");
        let (first, files) = download(&sync);
        assert_eq!(put(&sync, files, Ok(())), Put::Done);
        // The next download does not finish (over the limit, interrupted): the files on the
        // clipboard stay, and what it left goes with the next one.
        let (broken, _) = download(&sync);
        let (refused, files) = download(&sync);
        wait_until_gone(&broken);
        assert!(first.exists());
        assert!(matches!(
            put(&sync, files, Err("busy".into())),
            Put::Failed(_)
        ));
        assert!(first.exists() && refused.exists());
        // Files put in place of the first ones: the first may still be being pasted.
        let (second, files) = download(&sync);
        assert_eq!(put(&sync, files, Ok(())), Put::Done);
        wait_until_gone(&refused);
        assert!(first.exists() && second.exists());
        let (third, files) = download(&sync);
        assert!(first.exists() && second.exists());
        assert_eq!(put(&sync, files, Ok(())), Put::Done);
        wait_until_gone(&first);
        assert!(second.exists() && third.exists());
        // New contents of the remote clipboard end a download in progress.
        let (broken, _) = download(&sync);
        sync.on_remote(vec![ClipKind::Text], false);
        wait_until_gone(&broken);
        assert!(second.exists() && third.exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn the_end_of_a_session_leaves_only_the_files_from_the_clipboard() {
        let (sync, root) = session("end");
        let (on_clipboard, files) = download(&sync);
        assert_eq!(put(&sync, files, Ok(())), Put::Done);
        assert!(sync.announce(|| Some(text("secret"))).message.is_some());
        let (late, late_files) = download(&sync);
        let (late_files, late_number) = number(sync.arrived(late_files));
        assert!(sync.close(), "the files on the clipboard are left");
        // The contents announced to the server do not stay in memory with them.
        assert!(sync.announced.lock().unwrap().is_none());
        assert!(on_clipboard.join("a").exists());
        assert!(!late.exists());
        // Files whose directory is already gone do not go to the clipboard.
        let set = |_: Ready, _: &mut Seen| panic!("nothing is set");
        assert_eq!(sync.put_with(late_files, late_number, set), Put::Superseded);
        // They are removed only when the clipboard does not point at them.
        let canonical = root.canonicalize().unwrap();
        assert!(points_into(&[on_clipboard.join("a")], &canonical));
        assert!(!points_into(&[std::env::temp_dir()], &canonical));
        let _ = std::fs::remove_dir_all(root);

        // Without files on the clipboard nothing is left.
        let (sync, root) = session("end-empty");
        let _ = download(&sync);
        assert!(!sync.close());
        assert!(!root.exists());
    }

    #[test]
    fn data_set_in_separate_tasks_does_not_go_back_in_time() {
        let (sync, _) = session("order");
        let item = |t: &str| Ready::Item(Item::Text(t.into()));
        let set = |_: Ready, _: &mut Seen| Ok(());
        let never = |_: Ready, _: &mut Seen| panic!("nothing is set");
        let (a, first) = number(sync.arrived(item("a")));
        let (b, second) = number(sync.arrived(item("b")));
        // The task of the newer data got the clipboard first.
        assert_eq!(sync.put_with(b, second, set), Put::Done);
        assert_eq!(sync.put_with(a, first, never), Put::Superseded);
        // A local copy made while the data waited for the clipboard wins too.
        let (c, third) = number(sync.arrived(item("c")));
        let change = sync.announce(|| Some(text("local")));
        assert!(change.message.is_some());
        assert_eq!(sync.put_with(c, third, never), Put::Superseded);
        // The focus went away while the data waited: it waits for it to return.
        let (d, fourth) = number(sync.arrived(item("d")));
        sync.watching.store(false, Ordering::Relaxed);
        assert_eq!(sync.put_with(d, fourth, never), Put::Held);
        sync.watching.store(true, Ordering::Relaxed);
        let Some(Resume::Put(d, fifth)) = sync.take_pending() else {
            panic!("the data should wait");
        };
        assert_eq!(sync.put_with(d, fifth, set), Put::Done);
    }

    #[test]
    fn a_local_copy_cancels_remote_data_on_its_way() {
        let (sync, _) = session("cancel");
        sync.on_remote(vec![ClipKind::Text, ClipKind::Html], false);
        assert!(sync.announce(|| Some(text("local"))).message.is_some());
        let mut remote = sync.remote.lock().unwrap();
        let html = b"<b>x</b>".to_vec();
        assert_eq!(remote.on_blob(ClipKind::Html, html), Outcome::Ignore);
        assert_eq!(remote.on_failed(ClipKind::Html, false), Outcome::Ignore);
    }

    #[test]
    fn a_local_copy_ends_a_download_that_has_just_finished() {
        let (sync, root) = session("overtaken");
        let (dir, old) = download(&sync);
        // Of two downloads in a row only the newer one counts.
        let (newer, files) = download(&sync);
        assert_eq!(sync.arrived(old), Arrived::Superseded);
        assert_ne!(dir, newer);
        assert!(sync.announce(|| Some(text("local"))).message.is_some());
        assert_eq!(sync.arrived(files), Arrived::Superseded);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn remote_data_waits_until_the_local_clipboard_was_read_after_the_return_of_focus() {
        let item = |t: &str| Ready::Item(Item::Text(t.into()));
        let (sync, _) = session("unread");
        sync.focus(false);
        assert_eq!(sync.arrived(item("remote")), Arrived::Held);
        // Another program holds the clipboard: the user may have copied something newer.
        sync.focus(true);
        assert_eq!(sync.announce(|| None), LocalChange::default());
        assert_eq!(sync.take_pending(), None);
        assert!(sync.announce(|| Some(text("local"))).message.is_some());
        assert_eq!(sync.take_pending(), None, "the local copy is newer");
        // Without a local copy the data goes in after the check, also data that comes before it.
        sync.focus(false);
        sync.focus(true);
        assert_eq!(sync.arrived(item("remote")), Arrived::Held);
        let change = sync.announce(|| Some(text("local")));
        assert_eq!(change, LocalChange::default());
        assert!(matches!(sync.take_pending(), Some(Resume::Put(..))));
    }

    #[test]
    fn a_local_clipboard_that_cannot_be_read_does_not_hold_remote_data_for_ever() {
        let (sync, _) = session("unreadable");
        let fetch = Fetch::Kind(ClipKind::Text);
        let copy = || sync.on_remote(vec![ClipKind::Text], false);
        // The user goes back and forth between the session and another program in the meantime.
        for _ in 0..FAILED_CHECKS {
            sync.focus(true);
            assert_eq!(copy(), None);
            assert_eq!(sync.take_pending(), None);
            assert_eq!(sync.announce(|| None), LocalChange::default());
            sync.focus(false);
        }
        sync.focus(true);
        assert_eq!(sync.take_pending(), Some(Resume::Fetch(fetch)));
        assert!(copy().is_some());
        // Once the clipboard can be read, a check counts again.
        assert!(sync.announce(|| Some(text("local"))).message.is_some());
        sync.focus(true);
        assert_eq!(copy(), None);
    }

    #[test]
    fn a_copy_on_the_server_during_a_slow_local_read_is_newer() {
        let (sync, _) = session("slow");
        sync.focus(true);
        let change = sync.announce(|| {
            assert_eq!(sync.on_remote(vec![ClipKind::Text], false), None);
            Some(text("local"))
        });
        assert_eq!(change, LocalChange::default());
        let fetch = Fetch::Kind(ClipKind::Text);
        assert_eq!(sync.take_pending(), Some(Resume::Fetch(fetch)));
        // The local contents are known now, and do not replace the newer ones a moment later.
        let change = sync.announce(|| Some(text("local")));
        assert_eq!(change, LocalChange::default());
    }

    #[test]
    fn a_busy_clipboard_is_tried_again() {
        let mut left = 3;
        let mut busy = || {
            left -= 1;
            if left > 0 {
                Err(arboard::Error::ClipboardOccupied)
            } else {
                Ok(left)
            }
        };
        assert!(matches!(patiently(&mut busy), Ok(0)));
        let mut tries = 0;
        let failed: Result<(), _> = patiently(|| {
            tries += 1;
            Err(arboard::Error::ContentNotAvailable)
        });
        assert!(failed.is_err());
        assert_eq!(tries, 1, "other errors do not go away");
    }

    #[test]
    fn contents_that_cannot_be_announced_empty_only_our_announcement() {
        let (sync, _) = session("empty");
        let empty = ToWorker::ClipAnnounce { kinds: Vec::new() };
        let big = || {
            Some(Snapshot {
                too_large: true,
                ..Default::default()
            })
        };
        // The server holds its own clipboard: it stays, the user hears about the size.
        let change = sync.announce(big);
        assert_eq!((change.message, change.too_large), (None, true));
        assert_eq!(sync.announce(big), LocalChange::default(), "said once");
        // After our announcement the server would offer data that is gone.
        assert!(sync.announce(|| Some(text("a"))).message.is_some());
        let change = sync.announce(big);
        assert_eq!((change.message, change.too_large), (Some(empty), true));
        let change = sync.announce(|| Some(Snapshot::default()));
        assert_eq!(change, LocalChange::default(), "already empty");
        // The server copied something in the meantime.
        assert!(sync.announce(|| Some(text("b"))).message.is_some());
        sync.on_remote(vec![ClipKind::Text], false);
        assert_eq!(sync.announce(big).message, None);
        // The data the server had for us does not replace what the user has just copied.
        let blob = |data: &[u8]| {
            let mut remote = sync.remote.lock().unwrap();
            remote.on_blob(ClipKind::Text, data.to_vec())
        };
        assert_eq!(blob(b"remote"), Outcome::Ignore);
        // A part that fits is announced as usual.
        let change = sync.announce(|| {
            Some(Snapshot {
                too_large: true,
                ..text("c")
            })
        });
        assert!(change.message.is_some() && !change.too_large);
    }

    #[test]
    fn server_gets_only_announced_kinds_from_announced_snapshot() {
        let sync = ClipSync::new(std::env::temp_dir().join("mrm-clip-answer"));
        let data = |m: ToWorker| match m {
            ToWorker::ClipData { data, .. } => data,
            other => panic!("{other:?}"),
        };
        // Nothing was announced: the server gets nothing.
        assert!(data(sync.answer(ClipKind::Text)).is_empty());
        *sync.announced.lock().unwrap() = Some(Snapshot {
            text: Some("announced".into()),
            ..Default::default()
        });
        assert_eq!(data(sync.answer(ClipKind::Text)), "announced".as_bytes());
        assert!(
            data(sync.answer(ClipKind::Html)).is_empty(),
            "a kind not announced"
        );
        sync.forget_announced();
        assert!(data(sync.answer(ClipKind::Text)).is_empty());
    }

    #[test]
    fn remote_change_without_focus_waits_for_focus() {
        let sync = ClipSync::new(std::env::temp_dir().join("mrm-clip-pending"));
        assert_eq!(sync.on_remote(vec![ClipKind::Text], false), None);
        assert_eq!(sync.take_pending(), None, "without focus nothing moves");
        sync.watching.store(true, Ordering::Relaxed);
        assert_eq!(
            sync.take_pending(),
            Some(Resume::Fetch(Fetch::Kind(ClipKind::Text)))
        );
        assert_eq!(
            sync.take_pending(),
            None,
            "the deferred change is fetched once"
        );
        assert_eq!(
            sync.on_remote(vec![ClipKind::Image], false),
            Some(Fetch::Kind(ClipKind::Image)),
            "with focus we fetch right away"
        );
    }

    #[test]
    fn data_arriving_without_focus_is_put_on_focus_without_a_new_fetch() {
        let sync = ClipSync::new(std::env::temp_dir().join("mrm-clip-late"));
        sync.watching.store(true, Ordering::Relaxed);
        assert_eq!(
            sync.on_remote(vec![ClipKind::Text], false),
            Some(Fetch::Kind(ClipKind::Text))
        );
        // With focus the data goes to the clipboard right away.
        let item = || Ready::Item(Item::Text("remote".into()));
        assert_eq!(sync.arrived(item()), Arrived::Apply(item(), 1));
        // The user moved to another program before the server answered: the data waits ready.
        sync.watching.store(false, Ordering::Relaxed);
        assert_eq!(sync.arrived(item()), Arrived::Held);
        assert_eq!(
            sync.take_pending(),
            None,
            "without focus the data keeps waiting"
        );
        sync.watching.store(true, Ordering::Relaxed);
        assert_eq!(sync.take_pending(), Some(Resume::Put(item(), 2)));
        assert_eq!(sync.take_pending(), None, "it is set once");

        // Files likewise: after focus returns the downloaded paths are set, without a new `Fetch`.
        let files = || Ready::Files(vec![PathBuf::from("/tmp/clip/0/a.txt")]);
        sync.watching.store(false, Ordering::Relaxed);
        assert_eq!(sync.arrived(files()), Arrived::Held);
        sync.watching.store(true, Ordering::Relaxed);
        assert_eq!(sync.take_pending(), Some(Resume::Put(files(), 3)));
    }

    #[test]
    fn newer_remote_change_wins_with_late_data() {
        let sync = ClipSync::new(std::env::temp_dir().join("mrm-clip-newer"));
        // Ready data waits, and then a newer change arrives without focus: we fetch the newer one.
        assert_eq!(
            sync.arrived(Ready::Item(Item::Text("old".into()))),
            Arrived::Held
        );
        assert_eq!(sync.on_remote(vec![ClipKind::Image], true), None);
        // A late answer to an older change does not replace the deferred newer one.
        assert_eq!(
            sync.arrived(Ready::Item(Item::Text("late".into()))),
            Arrived::Superseded
        );
        sync.watching.store(true, Ordering::Relaxed);
        assert_eq!(sync.take_pending(), Some(Resume::Fetch(Fetch::Files)));
    }

    #[test]
    fn failed_set_is_reported_and_does_not_record_a_fingerprint() {
        let mut last = Seen::default();
        let err = ClipSync::finish_apply(&mut last, Some(Err("refused".into())));
        assert!(err.unwrap_err().contains("refused"));
        assert_eq!(last.fp, None);
        assert!(!last.adopt_next);
        // No answer from the thread: the data may have reached the clipboard after all, so it does
        // not come back as an echo.
        assert!(ClipSync::finish_apply(&mut last, None).is_err());
        assert!(last.adopt_next);
    }
}
