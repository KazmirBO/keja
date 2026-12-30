//! VNC (RFB) client for the session view: the login (`login.rs`), the messages of the server
//! (`reader.rs`) with the Raw, CopyRect and ZRLE (`zrle.rs`) encodings, and a framebuffer kept
//! here, so that every change reaches the view as a plain RGBA rectangle (CopyRect included) and
//! the view needs no image of its own.
//!
//! The changes are collected in the framebuffer and handed over together (`Client::take_updates`):
//! the number of messages for the view depends on how often the session loop takes them, not on how
//! many rectangles, cursor shapes or sizes the server sends.
//!
//! The server sends an update only when asked (`Input::Refresh`) and `Client::next` reports the end
//! of each one, so the session loop asks again only after the last one is decoded and while the
//! view keeps up with the image. A server that sends updates on its own is stopped too: the reader
//! waits until the earlier ones are reported, and does not read from the network meanwhile.

mod damage;
mod login;
mod reader;
mod zrle;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use damage::Damage;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

/// Time for the handshake and the authentication, after the TCP connection is up.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest side of a cursor passed on; a larger one is replaced by the default cursor.
pub const MAX_CURSOR_SIDE: u16 = 128;
/// Longest side of a desktop.
const MAX_SIDE: u16 = 16_384;
/// Most pixels of a desktop (8K); the image takes 4 bytes for each.
const MAX_PIXELS: u32 = 7680 * 4320;
/// Updates decoded but not reported by `Client::next` yet, above which nothing is read.
const MAX_UNREPORTED: usize = 2;
/// Messages waiting for the network. More means that the server does not read them.
const MAX_WAITING: usize = 4096;
/// Time for the last messages (e.g. released keys) when the session is closed.
const CLOSE_TIMEOUT: Duration = Duration::from_millis(500);

/// Login data. `username` turns on Apple Remote Desktop authentication (macOS accounts); the
/// password alone serves the classic VNC authentication.
#[derive(Default)]
pub struct Credentials {
    pub password: Option<Zeroizing<String>>,
    pub username: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "{}",
        lang::pick("a password is required by the VNC server", "serwer VNC wymaga hasła")
    )]
    NeedsPassword,
    /// With the reason given by the server, when there is one.
    #[error("{}", rejected(.0.as_deref()))]
    WrongPassword(Option<String>),
    #[error("{}", lang::tr!("the VNC server refused the connection: {}", "serwer VNC odmówił połączenia: {}", .0))]
    Refused(String),
    #[error(
        "{}",
        lang::pick(
            "the VNC server did not finish the handshake in time",
            "serwer VNC nie zakończył powitania na czas"
        )
    )]
    Timeout,
    #[error(
        "{}",
        lang::pick(
            "the server offers only VNC security types that Keja does not support (e.g. TLS or VeNCrypt)",
            "serwer oferuje tylko typy zabezpieczeń VNC, których Keja nie obsługuje (np. TLS albo VeNCrypt)"
        )
    )]
    Unsupported,
    /// Apple Remote Desktop alone, and no user name was given.
    #[error(
        "{}",
        lang::pick(
            "this server logs in with an account: enter the user name in the settings of the host",
            "ten serwer wymaga logowania kontem: wpisz nazwę użytkownika w ustawieniach hosta"
        )
    )]
    NeedsAccount,
    #[error(
        "{}",
        lang::pick(
            "this is not a VNC server (check the port)",
            "to nie jest serwer VNC (sprawdź port)"
        )
    )]
    NotVnc,
    #[error(
        "{}",
        lang::pick(
            "the user name or the password is longer than the 63 bytes a macOS account login takes",
            "nazwa użytkownika albo hasło jest dłuższe niż 63 bajty, które przyjmuje logowanie kontem macOS"
        )
    )]
    AccountTooLong,
    #[error("{}", lang::tr!(
        "the remote desktop is too large: {}x{}, and Keja shows VNC desktops of at most 33 177 600 pixels (7680x4320) with sides up to 16384; set a lower resolution or share one monitor on the server",
        "zdalny pulpit jest za duży: {}x{}, a Keja pokazuje pulpity VNC do 33 177 600 pikseli (7680x4320) i boków do 16384; ustaw na serwerze niższą rozdzielczość albo udostępnij jeden monitor",
        .width, .height
    ))]
    TooLarge { width: u16, height: u16 },
    #[error(
        "{}",
        lang::pick(
            "the image from the VNC server could not be read",
            "nie udało się odczytać obrazu z serwera VNC"
        )
    )]
    BadImage,
    #[error(
        "{}",
        lang::pick(
            "the VNC server does not receive the keys and the mouse",
            "serwer VNC nie odbiera klawiszy ani myszy"
        )
    )]
    NotReading,
    #[error("{}", lang::tr!("VNC protocol error: {}", "błąd protokołu VNC: {}", .0))]
    Protocol(String),
    #[error(
        "{}",
        lang::pick("the VNC connection was closed", "połączenie VNC zostało zamknięte")
    )]
    Closed,
}

impl Error {
    /// A password given now could help (none was saved, or the saved one was rejected).
    pub fn password_may_help(&self) -> bool {
        matches!(self, Error::NeedsPassword | Error::WrongPassword(_))
    }
}

fn rejected(reason: Option<&str>) -> String {
    match reason {
        Some(r) => lang::tr!(
            "the password was rejected by the VNC server: {}",
            "serwer VNC odrzucił hasło: {}",
            r
        ),
        None => lang::pick(
            "the password was rejected by the VNC server",
            "serwer VNC odrzucił hasło",
        )
        .to_owned(),
    }
}

/// Text from the server shown in an error or the log: control and direction characters dropped,
/// limited in length.
fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() && !matches!(*c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .take(200)
        .collect()
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            Error::Closed
        } else {
            Error::Protocol(clean(&e.to_string()))
        }
    }
}

/// Refuses a desktop whose image would take too much memory.
fn check_size(width: u16, height: u16) -> Result<(), Error> {
    if width == 0 || height == 0 {
        return Err(Error::Protocol("empty desktop".into()));
    }
    if width > MAX_SIDE || height > MAX_SIDE || u32::from(width) * u32::from(height) > MAX_PIXELS {
        return Err(Error::TooLarge { width, height });
    }
    Ok(())
}

/// A pixel, RGBA.
type Pixel = [u8; 4];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rect {
    x: u16,
    y: u16,
    width: u16,
    height: u16,
}

impl Rect {
    fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }
}

/// One change for the view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Update {
    /// New desktop size; the whole image follows.
    Resized { width: u16, height: u16 },
    /// A changed rectangle, `rgba` of `width * height * 4` bytes, alpha always 255.
    Image {
        x: u16,
        y: u16,
        width: u16,
        height: u16,
        rgba: Vec<u8>,
    },
    /// The remote cursor shape (`rgba` with transparency from the mask).
    Cursor {
        hot_x: u16,
        hot_y: u16,
        width: u16,
        height: u16,
        rgba: Vec<u8>,
    },
    /// The server hides the cursor (an empty shape) or sent one too large to pass on.
    CursorDefault,
}

/// What `Client::next` waited for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// The first change since the last `Client::take_updates`: a large update shows piece by piece.
    Started,
    /// The server answered an update request; all its changes are ready. `changed`: there were any,
    /// also when `Client::take_updates` took them before the end of the update.
    Answered { changed: bool },
}

/// Input for the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    /// An X11 keysym pressed or released.
    Key { keysym: u32, down: bool },
    /// Pointer position and the mask of pressed buttons (bit 0 left, 1 middle, 2 right, 3 and 4
    /// the wheel up and down, 5 and 6 left and right).
    Pointer { x: u16, y: u16, buttons: u8 },
    /// Asks for the changes since the last update.
    Refresh,
    /// Asks for the whole image.
    FullRefresh,
}

/// The image of the desktop, RGBA.
struct Framebuffer {
    width: u16,
    height: u16,
    data: Vec<u8>,
}

impl Framebuffer {
    fn new(width: u16, height: u16) -> Self {
        Self {
            width,
            height,
            data: vec![0; usize::from(width) * usize::from(height) * 4],
        }
    }

    /// Whether the rectangle lies inside the image and is not empty.
    fn holds(&self, r: &Rect) -> bool {
        !r.is_empty()
            && u32::from(r.x) + u32::from(r.width) <= u32::from(self.width)
            && u32::from(r.y) + u32::from(r.height) <= u32::from(self.height)
    }

    /// Where a row of the rectangle lies in `data`.
    fn row(&self, r: &Rect, row: usize) -> std::ops::Range<usize> {
        let at = (usize::from(r.y) + row) * usize::from(self.width) + usize::from(r.x);
        at * 4..(at + usize::from(r.width)) * 4
    }

    fn put(&mut self, r: &Rect, rgba: &[u8]) {
        for (i, line) in rgba.chunks_exact(usize::from(r.width) * 4).enumerate() {
            let at = self.row(r, i);
            self.data[at].copy_from_slice(line);
        }
    }

    /// Copies `to` from the place that starts at `x`, `y`; both lie inside and may overlap.
    fn copy(&mut self, to: &Rect, x: u16, y: u16) {
        let from = Rect { x, y, ..*to };
        for i in 0..usize::from(to.height) {
            // Moved down, the lower rows go first, before they are overwritten.
            let i = if to.y > y {
                usize::from(to.height) - 1 - i
            } else {
                i
            };
            let at = self.row(to, i).start;
            let row = self.row(&from, i);
            self.data.copy_within(row, at);
        }
    }

    fn take(&self, r: &Rect) -> Vec<u8> {
        let mut out = Vec::with_capacity(usize::from(r.width) * usize::from(r.height) * 4);
        for i in 0..usize::from(r.height) {
            out.extend_from_slice(&self.data[self.row(r, i)]);
        }
        out
    }
}

/// What the reader of the connection and the owner of the client share.
struct State {
    fb: Framebuffer,
    damage: Damage,
    /// The desktop size changed since the last `take_updates`.
    resized: bool,
    /// The next request asks for the whole image: a new desktop size leaves it empty here.
    whole: bool,
    /// The last cursor shape since the last `take_updates`.
    cursor: Option<Update>,
    /// The update that is being read has changed something.
    changed: bool,
    /// Decoded updates that `Client::next` has not reported yet, with their `changed`.
    finished: VecDeque<bool>,
    /// Changes appeared since the last `take_updates` and `Client::next` has not said so yet.
    started: bool,
    end: Option<Error>,
    /// Keysyms and the pointer the server knows as pressed, released by `Client::close`.
    held: Held,
}

#[derive(Default)]
struct Held {
    /// In the order they were pressed.
    keys: Vec<u32>,
    /// The last position and mask of the pointer.
    pointer: (u16, u16, u8),
}

impl Held {
    fn follow(&mut self, input: Input) {
        match input {
            Input::Key { keysym, down } => {
                self.keys.retain(|k| *k != keysym);
                if down {
                    self.keys.push(keysym);
                }
            }
            Input::Pointer { x, y, buttons } => self.pointer = (x, y, buttons),
            Input::Refresh | Input::FullRefresh => {}
        }
    }

    /// The input that releases everything.
    fn release(&mut self) -> Vec<Input> {
        let mut out: Vec<_> = std::mem::take(&mut self.keys)
            .into_iter()
            .map(|keysym| Input::Key {
                keysym,
                down: false,
            })
            .collect();
        let (x, y, buttons) = self.pointer;
        if buttons != 0 {
            out.push(Input::Pointer { x, y, buttons: 0 });
        }
        out
    }
}

struct Shared {
    state: Mutex<State>,
    /// An update is finished or the connection ended.
    news: Notify,
    /// An update was reported, so the reader may go on.
    room: Notify,
}

impl Shared {
    fn new(width: u16, height: u16) -> Self {
        Self {
            state: Mutex::new(State {
                fb: Framebuffer::new(width, height),
                damage: Damage::new(width, height),
                resized: false,
                whole: false,
                cursor: None,
                changed: false,
                finished: VecDeque::new(),
                started: false,
                end: None,
                held: Held::default(),
            }),
            news: Notify::new(),
            room: Notify::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes the state; the first change since the last `take_updates` wakes `Client::next`.
    fn change<T>(&self, change: impl FnOnce(&mut State) -> T) -> T {
        let mut state = self.lock();
        let had = state.has_updates();
        let out = change(&mut state);
        if state.has_updates() {
            state.changed = true;
            if !had {
                state.started = true;
                self.news.notify_one();
            }
        }
        out
    }

    /// The first reason for the end stays.
    fn end(&self, why: Error) {
        self.lock().end.get_or_insert(why);
        self.news.notify_one();
    }
}

/// A connected VNC session.
pub struct Client {
    shared: Arc<Shared>,
    /// Messages for the server, written by their own task: a server that does not read them does
    /// not stop the session loop.
    out: Option<mpsc::Sender<Vec<u8>>>,
    writer: JoinHandle<()>,
    reader: JoinHandle<()>,
    name: String,
}

impl Drop for Client {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
    }
}

impl Client {
    /// Handshake and login over a connected stream (TCP, or the local end of an SSH tunnel). Asks
    /// for the first image too.
    pub async fn connect<S>(mut stream: S, creds: Credentials) -> Result<Self, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let greeting = tokio::time::timeout(HANDSHAKE_TIMEOUT, login::log_in(&mut stream, creds))
            .await
            .map_err(|_| Error::Timeout)??;
        let shared = Arc::new(Shared::new(greeting.width, greeting.height));
        let (from, mut to) = tokio::io::split(stream);
        let (out, mut waiting) = mpsc::channel::<Vec<u8>>(MAX_WAITING);
        let for_writer = shared.clone();
        let writer = tokio::spawn(async move {
            while let Some(message) = waiting.recv().await {
                if let Err(e) = to.write_all(&message).await {
                    for_writer.end(e.into());
                    return;
                }
            }
            let _ = to.shutdown().await;
        });
        let for_reader = shared.clone();
        let reader = tokio::spawn(async move {
            let why = reader::run(from, &for_reader).await;
            for_reader.end(why);
        });
        let client = Self {
            shared,
            out: Some(out),
            writer,
            reader,
            name: greeting.name,
        };
        client.send(reader::setup())?;
        client.input(Input::FullRefresh)?;
        Ok(client)
    }

    /// Desktop name given by the server (cleaned of control characters).
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn size(&self) -> (u16, u16) {
        let state = self.shared.lock();
        (state.fb.width, state.fb.height)
    }

    /// The whole desktop image (for a view that lost its own), with the size when the view does not
    /// know it yet. Nothing else waits to be handed over then, apart from the cursor.
    pub fn whole(&self) -> Vec<Update> {
        let mut state = self.shared.lock();
        let (width, height) = (state.fb.width, state.fb.height);
        state.damage.add(&Rect {
            x: 0,
            y: 0,
            width,
            height,
        });
        state.take_image()
    }

    /// Waits for the server. Cancel-safe.
    ///
    /// `Answered` comes also when nothing changed on the screen: servers answer a request with the
    /// cursor or the desktop layout alone, so the next request must not wait for an image.
    pub async fn next(&mut self) -> Result<Progress, Error> {
        loop {
            {
                let mut state = self.shared.lock();
                if let Some(changed) = state.finished.pop_front() {
                    state.started = false;
                    self.shared.room.notify_one();
                    return Ok(Progress::Answered { changed });
                }
                if std::mem::take(&mut state.started) {
                    return Ok(Progress::Started);
                }
                if let Some(why) = state.end.take() {
                    state.end = Some(Error::Closed);
                    return Err(why);
                }
            }
            self.shared.news.notified().await;
        }
    }

    /// Whether `take_updates` has something to hand over.
    pub fn has_updates(&self) -> bool {
        self.shared.lock().has_updates()
    }

    /// The changes since the last call: the size, the changed parts of the image as they are now
    /// and the last cursor shape.
    pub fn take_updates(&mut self) -> Vec<Update> {
        let mut state = self.shared.lock();
        state.started = false;
        let mut out = state.take_image();
        out.extend(state.cursor.take());
        out
    }

    pub fn input(&self, input: Input) -> Result<(), Error> {
        let mut state = self.shared.lock();
        let (width, height) = (state.fb.width, state.fb.height);
        state.held.follow(input);
        let message = match input {
            Input::Key { keysym, down } => {
                let mut m = vec![4, u8::from(down), 0, 0];
                m.extend(keysym.to_be_bytes());
                m
            }
            Input::Pointer { x, y, buttons } => {
                let mut m = vec![5, buttons];
                m.extend(x.min(width - 1).to_be_bytes());
                m.extend(y.min(height - 1).to_be_bytes());
                m
            }
            Input::Refresh | Input::FullRefresh => {
                let whole = std::mem::take(&mut state.whole) || input == Input::FullRefresh;
                let mut m = vec![3, u8::from(!whole), 0, 0, 0, 0];
                m.extend(width.to_be_bytes());
                m.extend(height.to_be_bytes());
                m
            }
        };
        drop(state);
        self.send(message)
    }

    fn send(&self, message: Vec<u8>) -> Result<(), Error> {
        use mpsc::error::TrySendError;
        let out = self.out.as_ref().ok_or(Error::Closed)?;
        out.try_send(message).map_err(|e| match e {
            TrySendError::Full(_) => Error::NotReading,
            TrySendError::Closed(_) => Error::Closed,
        })
    }

    /// Ends the session after the messages that wait. Releases what is still pressed first: some
    /// servers keep the keys of a client that is gone, and a Ctrl left like that spoils the typing
    /// at the remote computer.
    pub async fn close(mut self) {
        let release = self.shared.lock().held.release();
        for input in release {
            // A connection that has already ended has nobody to tell.
            if self.input(input).is_err() {
                break;
            }
        }
        self.out = None;
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, &mut self.writer).await;
    }
}

impl State {
    fn has_updates(&self) -> bool {
        self.resized || self.cursor.is_some() || !self.damage.is_empty()
    }

    fn resize(&mut self, width: u16, height: u16) -> Result<(), Error> {
        check_size(width, height)?;
        if (width, height) != (self.fb.width, self.fb.height) {
            self.fb = Framebuffer::new(width, height);
            self.damage = Damage::new(width, height);
            self.resized = true;
            self.whole = true;
        }
        Ok(())
    }

    fn take_image(&mut self) -> Vec<Update> {
        let mut out = Vec::new();
        if std::mem::take(&mut self.resized) {
            out.push(Update::Resized {
                width: self.fb.width,
                height: self.fb.height,
            });
        }
        for r in self.damage.take() {
            out.push(Update::Image {
                x: r.x,
                y: r.y,
                width: r.width,
                height: r.height,
                rgba: self.fb.take(&r),
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framebuffer_copies_rectangles() {
        let mut fb = Framebuffer::new(4, 2);
        let r = Rect {
            x: 0,
            y: 0,
            width: 2,
            height: 2,
        };
        let px: Vec<u8> = (0..16).collect();
        fb.put(&r, &px);
        let to = Rect { x: 2, ..r };
        fb.copy(&to, 0, 0);
        assert_eq!(fb.take(&to), px);
        assert!(!fb.holds(&Rect { x: 3, ..r }));
        assert!(!fb.holds(&Rect { width: 0, ..r }));
    }

    #[test]
    fn a_copy_may_overlap_its_source() {
        // Rows and columns of a 4x4 image as numbers, moved by one in every direction.
        let image: Vec<u8> = (0..16u8).flat_map(|n| [n; 4]).collect();
        for (from, to) in [
            ((0, 0), (1, 1)),
            ((1, 1), (0, 0)),
            ((1, 0), (0, 1)),
            ((0, 1), (1, 0)),
        ] {
            let mut fb = Framebuffer::new(4, 4);
            fb.data.copy_from_slice(&image);
            let rect = |(x, y)| Rect {
                x,
                y,
                width: 3,
                height: 3,
            };
            let wanted = fb.take(&rect(from));
            fb.copy(&rect(to), from.0, from.1);
            assert_eq!(fb.take(&rect(to)), wanted, "{from:?} {to:?}");
        }
    }

    #[test]
    fn desktops_up_to_8k_are_accepted() {
        for (w, h) in [(7680, 4320), (5760, 2160), (16_384, 2025), (3840, 2400)] {
            assert!(check_size(w, h).is_ok(), "{w}x{h}");
        }
        for (w, h) in [(7681, 4320), (16_385, 1), (1, u16::MAX)] {
            let err = check_size(w, h).unwrap_err();
            assert!(err.to_string().contains(&format!("{w}x{h}")), "{err}");
        }
        assert!(matches!(check_size(0, 5), Err(Error::Protocol(_))));
    }

    #[test]
    fn server_text_is_cleaned() {
        assert_eq!(clean("bad\u{1b}[31m pass\u{202e}word"), "bad[31m password");
        assert_eq!(clean(&"x".repeat(500)).len(), 200);
    }
}
