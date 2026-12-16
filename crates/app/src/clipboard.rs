//! System clipboard for RDP sessions: text, HTML, images and files in both directions.
//!
//! Clipboard contents never go to the log or to the frontend. We detect local changes by a
//! fingerprint (only when the session window has focus), and data set from the remote session is
//! recorded as the "last fingerprint" right away, so that we do not send the server back what it
//! sent itself.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock, mpsc};
use std::time::Duration;

use rdp::clipfmt::{self, Rgba};
use rdp::{ClipKind, ToWorker};

/// Limits of the transferred data (the same orders of magnitude as in the RDP process).
pub const TEXT_LIMIT: usize = 1024 * 1024;
const HTML_LIMIT: usize = 4 * 1024 * 1024;
const IMAGE_LIMIT: usize = 32 * 1024 * 1024;
const MAX_FILES: usize = 5000;

#[derive(Default, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub text: Option<String>,
    pub html: Option<String>,
    pub image: Option<Rgba>,
    pub files: Vec<PathBuf>,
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
    Ignore,
}

/// Assembles the remote clipboard from several fetches (HTML also needs the fallback text).
#[derive(Default)]
pub struct RemoteAssembler {
    remote_has_text: bool,
    html: Option<String>,
}

impl RemoteAssembler {
    pub fn on_remote(&mut self, kinds: &[ClipKind], files: bool) -> Option<Fetch> {
        self.html = None;
        self.remote_has_text = kinds.contains(&ClipKind::Text);
        if files {
            Some(Fetch::Files)
        } else if kinds.contains(&ClipKind::Image) {
            Some(Fetch::Kind(ClipKind::Image))
        } else if kinds.contains(&ClipKind::Html) {
            Some(Fetch::Kind(ClipKind::Html))
        } else if kinds.contains(&ClipKind::Text) {
            Some(Fetch::Kind(ClipKind::Text))
        } else {
            None
        }
    }

    pub fn on_blob(&mut self, kind: ClipKind, data: Vec<u8>) -> Outcome {
        match kind {
            ClipKind::Text => {
                let Ok(text) = String::from_utf8(data) else {
                    return Outcome::Ignore;
                };
                if text.is_empty() || text.len() > TEXT_LIMIT {
                    return Outcome::Ignore;
                }
                match self.html.take() {
                    Some(html) => Outcome::Set(Item::Html {
                        html,
                        alt: Some(text),
                    }),
                    None => Outcome::Set(Item::Text(text)),
                }
            }
            ClipKind::Html => {
                let Ok(html) = String::from_utf8(data) else {
                    return Outcome::Ignore;
                };
                if html.is_empty() || html.len() > HTML_LIMIT {
                    return Outcome::Ignore;
                }
                if self.remote_has_text {
                    self.html = Some(html);
                    Outcome::Fetch(ClipKind::Text)
                } else {
                    Outcome::Set(Item::Html { html, alt: None })
                }
            }
            ClipKind::Image => match clipfmt::dib_to_rgba(&data) {
                Some(img) => Outcome::Set(Item::Image(img)),
                None => Outcome::Ignore,
            },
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
            let _ = reply.send(read_snapshot(c));
        }
        (Req::Snapshot(reply), None) => {
            let _ = reply.send(None);
        }
        (Req::Item(item, reply), Some(c)) => {
            let _ = reply.send(write_item(c, item).map_err(|e| e.to_string()));
        }
        (Req::Files(paths, reply), Some(c)) => {
            let _ = reply.send(c.set().file_list(&paths).map_err(|e| e.to_string()));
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

/// A clipboard read of one format: `Ok(None)` when the clipboard does not have it, `Err` when it
/// could not be read at all (another program holds it). A failed read must not look like an
/// empty format: the snapshot would announce only part of the contents.
fn read_format<T>(r: Result<T, arboard::Error>) -> Result<Option<T>, ()> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(arboard::Error::ClipboardOccupied) => Err(()),
        Err(_) => Ok(None),
    }
}

/// Contents of the clipboard; `None` when it could not be read.
fn read_snapshot(c: &mut arboard::Clipboard) -> Option<Snapshot> {
    let files: Vec<PathBuf> = read_format(c.get().file_list())
        .ok()?
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.exists())
        .take(MAX_FILES)
        .collect();
    if !files.is_empty() {
        return Some(Snapshot {
            files,
            ..Default::default()
        });
    }
    let text = read_format(c.get_text()).ok()?;
    let html = read_format(c.get().html()).ok()?;
    let image = read_format(c.get_image()).ok()?;
    Some(Snapshot {
        text: text.filter(|t| !t.is_empty() && t.len() <= TEXT_LIMIT),
        html: html.filter(|h| !h.is_empty() && h.len() <= HTML_LIMIT),
        image: image
            .filter(|i| i.bytes.len() <= IMAGE_LIMIT)
            .and_then(|i| {
                Some(Rgba {
                    width: u32::try_from(i.width).ok()?,
                    height: u32::try_from(i.height).ok()?,
                    rgba: i.bytes.into_owned(),
                })
            }),
        files: Vec::new(),
    })
}

fn write_item(c: &mut arboard::Clipboard, item: Item) -> Result<(), arboard::Error> {
    match item {
        Item::Text(t) => c.set_text(t),
        Item::Html { html, alt } => c.set().html(html, alt),
        Item::Image(img) => c.set_image(arboard::ImageData {
            width: img.width as usize,
            height: img.height as usize,
            bytes: img.rgba.into(),
        }),
    }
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
    /// Set the ready data.
    Put(Ready),
}

/// Fate of data that arrived from the remote clipboard (`ClipSync::arrived`).
#[derive(Debug, PartialEq, Eq)]
pub enum Arrived {
    /// The window has focus: set now.
    Apply(Ready),
    /// No focus: the data waits for it to return.
    Held,
    /// No focus, and a newer remote change is already waiting: the data is dropped.
    Superseded,
}

/// Clipboard sync state of one session.
pub struct ClipSync {
    /// Whether the session window has focus: only then do we announce local clipboard changes and
    /// accept remote ones.
    pub watching: AtomicBool,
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
    download_root: PathBuf,
    counter: AtomicU32,
}

impl ClipSync {
    pub fn new(download_root: PathBuf) -> Self {
        Self {
            watching: AtomicBool::new(false),
            last: Mutex::default(),
            announced: Mutex::new(None),
            pending: Mutex::new(None),
            remote: Mutex::default(),
            download_root,
            counter: AtomicU32::new(0),
        }
    }

    /// An announcement, if the local clipboard changed since the last one (blocking, called from
    /// `spawn_blocking`). An announcement invalidates the deferred remote change: the newer local
    /// change wins.
    pub fn local_announcement(&self) -> Option<ToWorker> {
        let mut last = self.last.lock().expect("clip");
        let read = snapshot();
        // The read can take seconds: when the window lost focus in the meantime, the contents may
        // come from another program the user switched to, so they wait for focus to return
        // (`last` is not updated, the next read sees them as new).
        if !self.watching.load(Ordering::Relaxed) {
            return None;
        }
        let snap = last.observe(read)?;
        let msg = snap.announcement();
        *self.announced.lock().expect("clip") = Some(snap);
        if msg.is_some() {
            *self.pending.lock().expect("clip") = None;
        }
        msg
    }

    /// Forgets the announced snapshot (e.g. after the clipboard is turned off): the server will no
    /// longer get this data.
    pub fn forget_announced(&self) {
        *self.announced.lock().expect("clip") = None;
        *self.last.lock().expect("clip") = Seen::default();
        // Remote data waiting for focus would otherwise still be put into the local clipboard
        // after the clipboard was turned off.
        *self.pending.lock().expect("clip") = None;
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
        let mut pending = self.pending.lock().expect("clip");
        if self.watching.load(Ordering::Relaxed) {
            *pending = None;
            self.remote.lock().expect("clip").on_remote(&kinds, files)
        } else {
            *pending = Some(Pending::Changed(kinds, files));
            None
        }
    }

    /// After focus returns: a deferred remote change to fetch or ready data to set.
    pub fn take_pending(&self) -> Option<Resume> {
        let mut pending = self.pending.lock().expect("clip");
        // Focus may have gone in the meantime: then everything keeps waiting.
        if !self.watching.load(Ordering::Relaxed) {
            return None;
        }
        match pending.take()? {
            Pending::Changed(kinds, files) => self
                .remote
                .lock()
                .expect("clip")
                .on_remote(&kinds, files)
                .map(Resume::Fetch),
            Pending::Ready(ready) => Some(Resume::Put(ready)),
        }
    }

    /// Data from the remote clipboard arrived (fetched on a request sent with focus). Without focus
    /// it does not go to the local clipboard, because it would replace the clipboard used in
    /// another program (the server may answer arbitrarily later): it waits ready for focus to
    /// return, without fetching again. A newer remote change deferred in the meantime wins, and
    /// then this data is dropped.
    pub fn arrived(&self, ready: Ready) -> Arrived {
        let mut pending = self.pending.lock().expect("clip");
        if self.watching.load(Ordering::Relaxed) {
            return Arrived::Apply(ready);
        }
        if matches!(*pending, Some(Pending::Changed(..))) {
            return Arrived::Superseded;
        }
        *pending = Some(Pending::Ready(ready));
        Arrived::Held
    }

    /// Sets an item from the remote clipboard and remembers the fingerprint so as not to send it
    /// back (blocking).
    pub fn apply(&self, item: Item) -> SetResult {
        let mut last = self.last.lock().expect("clip");
        Self::finish_apply(&mut last, ask(|tx| Req::Item(item, tx)))
    }

    pub fn apply_files(&self, paths: Vec<PathBuf>) -> SetResult {
        let mut last = self.last.lock().expect("clip");
        Self::finish_apply(&mut last, ask(|tx| Req::Files(paths, tx)))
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

    /// A new directory for downloaded files; the previous one of this session is removed, so that
    /// they do not grow without end.
    pub fn next_download_dir(&self) -> PathBuf {
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        if n > 0 {
            // Removing up to 5000 files takes time: a separate thread does it, so as not to hold up
            // the session's event loop (the image). The RDP process has already stopped downloading
            // to this directory.
            let old = self.download_root.join((n - 1).to_string());
            std::thread::spawn(move || {
                let _ = std::fs::remove_dir_all(old);
            });
        }
        self.download_root.join(n.to_string())
    }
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
        // After assembling, the next text is ordinary text.
        assert_eq!(
            a.on_blob(ClipKind::Text, b"y".to_vec()),
            Outcome::Set(Item::Text("y".into()))
        );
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
    fn bad_blobs_are_ignored() {
        let mut a = RemoteAssembler::default();
        a.on_remote(&[ClipKind::Text, ClipKind::Image], false);
        assert_eq!(a.on_blob(ClipKind::Text, vec![0xff, 0xfe]), Outcome::Ignore);
        assert_eq!(a.on_blob(ClipKind::Text, Vec::new()), Outcome::Ignore);
        assert_eq!(
            a.on_blob(ClipKind::Text, vec![b'a'; TEXT_LIMIT + 1]),
            Outcome::Ignore
        );
        assert_eq!(a.on_blob(ClipKind::Image, vec![1, 2, 3]), Outcome::Ignore);
    }

    #[test]
    fn image_round_trips_through_dib() {
        let snap = Snapshot {
            image: Some(img()),
            ..Default::default()
        };
        let dib = snap.data_for(ClipKind::Image);
        let mut a = RemoteAssembler::default();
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
    }

    #[test]
    fn download_dirs_are_unique_and_previous_is_removed() {
        let root = std::env::temp_dir().join(format!("mrm-dl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let sync = ClipSync::new(root.clone());
        let first = sync.next_download_dir();
        std::fs::create_dir_all(&first).unwrap();
        std::fs::write(first.join("a"), b"x").unwrap();
        let second = sync.next_download_dir();
        assert_ne!(first, second);
        // Removal runs in the background; we wait at most 5 s.
        let start = std::time::Instant::now();
        while first.exists() && start.elapsed() < std::time::Duration::from_secs(5) {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(!first.exists(), "the previous directory should be removed");
        let _ = std::fs::remove_dir_all(root);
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
        assert_eq!(sync.arrived(item()), Arrived::Apply(item()));
        // The user moved to another program before the server answered: the data waits ready.
        sync.watching.store(false, Ordering::Relaxed);
        assert_eq!(sync.arrived(item()), Arrived::Held);
        assert_eq!(
            sync.take_pending(),
            None,
            "without focus the data keeps waiting"
        );
        sync.watching.store(true, Ordering::Relaxed);
        assert_eq!(sync.take_pending(), Some(Resume::Put(item())));
        assert_eq!(sync.take_pending(), None, "it is set once");

        // Files likewise: after focus returns the downloaded paths are set, without a new `Fetch`.
        let files = || Ready::Files(vec![PathBuf::from("/tmp/clip/0/a.txt")]);
        sync.watching.store(false, Ordering::Relaxed);
        assert_eq!(sync.arrived(files()), Arrived::Held);
        sync.watching.store(true, Ordering::Relaxed);
        assert_eq!(sync.take_pending(), Some(Resume::Put(files())));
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
