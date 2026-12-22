//! VNC (RFB) client for the session view, over `vnc-rs`: the handshake with VNC or Apple Remote
//! Desktop authentication, and a framebuffer kept here, so that every change reaches the view as a
//! plain RGBA rectangle (CopyRect included) and the view needs no image of its own.
//!
//! The changes are collected (`Client::next`) and handed over together (`Client::take_updates`):
//! the number of messages for the view depends on how often the session loop takes them, not on how
//! many rectangles, cursor shapes or sizes the server sends.
//!
//! The server sends an update only when asked (`Input::Refresh`), so the session loop asks only
//! while the view keeps up with the image; that is the whole flow control towards the server.
//!
//! `vnc-rs` holds its client lock while waiting for an event, so input sent from another task would
//! wait for the next event: one loop has to own the client and send input between the waits
//! (`next` is cancel-safe for `tokio::select!`).

mod damage;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use damage::Damage;
use tokio::io::{AsyncRead, AsyncWrite};
use vnc::{PixelFormat, VncConnector, VncEncoding, VncError, VncEvent, X11Event};
use zeroize::Zeroizing;

/// Time for the handshake and the authentication, after the TCP connection is up.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest side of a cursor passed on; a larger one is replaced by the default cursor.
pub const MAX_CURSOR_SIDE: u16 = 128;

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
    /// `vnc-rs` refuses such a desktop by its size alone (8192 on a side, 3840 x 2160 pixels in
    /// total) and does not say what the size was.
    #[error(
        "{}",
        lang::pick(
            "the remote desktop is too large: Keja shows VNC desktops of at most 8 294 400 pixels (3840x2160 or 5120x1440); set a lower resolution or share one monitor on the server",
            "zdalny pulpit jest za duży: Keja pokazuje pulpity VNC do 8 294 400 pikseli (3840x2160 albo 5120x1440); ustaw na serwerze niższą rozdzielczość albo udostępnij jeden monitor"
        )
    )]
    TooLarge,
    #[error(
        "{}",
        lang::pick(
            "the image from the VNC server could not be read (a desktop enlarged above 3840x2160 pixels ends the session this way too)",
            "nie udało się odczytać obrazu z serwera VNC (tak samo kończy się powiększenie pulpitu ponad 3840x2160 pikseli)"
        )
    )]
    BadImage,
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
        .filter(|c| !c.is_control() && !matches!(*c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .take(200)
        .collect()
}

fn from_vnc(e: VncError) -> Error {
    match e {
        VncError::NoPassword => Error::NeedsPassword,
        VncError::WrongPassword | VncError::ArdAuthFailed(_) => Error::WrongPassword(None),
        VncError::InvalidImageData => Error::BadImage,
        VncError::ArdNotOffered | VncError::InvalidSecurityTyep(_) => Error::Unsupported,
        VncError::General(m) if m.starts_with("Security type apart") => Error::Unsupported,
        VncError::General(m) if m == "Channel closed" => Error::Closed,
        // In RFB 3.8 a refused login or connection comes with a reason from the server.
        VncError::General(m) => Error::Refused(clean(&m)),
        VncError::ClientNotRunning => Error::Closed,
        VncError::IoError(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Error::Closed,
        other => Error::Protocol(clean(&other.to_string())),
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
    fn holds(&self, r: &vnc::Rect) -> bool {
        r.width > 0
            && r.height > 0
            && u32::from(r.x) + u32::from(r.width) <= u32::from(self.width)
            && u32::from(r.y) + u32::from(r.height) <= u32::from(self.height)
    }

    fn put(&mut self, r: &vnc::Rect, rgba: &[u8]) {
        let row = usize::from(r.width) * 4;
        let stride = usize::from(self.width) * 4;
        for (i, line) in rgba.chunks_exact(row).enumerate() {
            let at = (usize::from(r.y) + i) * stride + usize::from(r.x) * 4;
            self.data[at..at + row].copy_from_slice(line);
        }
    }

    fn take(&self, r: &vnc::Rect) -> Vec<u8> {
        let row = usize::from(r.width) * 4;
        let stride = usize::from(self.width) * 4;
        let mut out = Vec::with_capacity(row * usize::from(r.height));
        for i in 0..usize::from(r.height) {
            let at = (usize::from(r.y) + i) * stride + usize::from(r.x) * 4;
            out.extend_from_slice(&self.data[at..at + row]);
        }
        out
    }
}

/// A connected VNC session.
pub struct Client {
    vnc: vnc::VncClient,
    fb: Framebuffer,
    damage: Damage,
    /// The desktop size changed since the last `take_updates`.
    resized: bool,
    /// The last cursor shape since the last `take_updates`.
    cursor: Option<Update>,
    name: String,
}

impl Client {
    /// Handshake and login over a connected stream (TCP, or the local end of an SSH tunnel).
    pub async fn connect<S>(stream: S, creds: Credentials) -> Result<Self, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    {
        let Credentials { password, username } = creds;
        let mut connector = VncConnector::new(stream)
            .add_encoding(VncEncoding::Zrle)
            .add_encoding(VncEncoding::CopyRect)
            .add_encoding(VncEncoding::Raw)
            .add_encoding(VncEncoding::CursorPseudo)
            .add_encoding(VncEncoding::DesktopSizePseudo)
            .add_encoding(VncEncoding::ExtendedDesktopSizePseudo)
            .allow_shared(true)
            .set_pixel_format(PixelFormat::rgba());
        let username = username.filter(|u| !u.is_empty());
        // Login by an account needs both; without the password the server's offer looks unsupported.
        let account_without_password = username.is_some() && password.is_none();
        // Set when the library takes the password for the VNC authentication. In RFB 3.8 a rejected
        // password and a refusal without one both come as a bare text from the server.
        let password_used = Arc::new(AtomicBool::new(false));
        if let Some(pw) = &password {
            // The library takes the password as a plain `String`; it lives as long as the
            // handshake.
            let (used, pw_text) = (password_used.clone(), pw.to_string());
            connector = connector.set_auth_method(async move {
                used.store(true, Ordering::Relaxed);
                Ok(pw_text)
            });
            if let Some(user) = username {
                connector = connector.set_ard_credentials(user, pw.to_string());
            }
        }
        let started = async {
            connector
                .build()
                .map_err(from_vnc)?
                .try_start()
                .await
                .map_err(from_vnc)?
                .finish()
                .map_err(from_vnc)
        };
        let vnc = tokio::time::timeout(HANDSHAKE_TIMEOUT, started)
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|e| match e {
                Error::Refused(reason) if password_used.load(Ordering::Relaxed) => {
                    Error::WrongPassword(Some(reason))
                }
                Error::Unsupported if account_without_password => Error::NeedsPassword,
                // Before the first update the library checks only the size of the desktop.
                Error::BadImage => Error::TooLarge,
                e => e,
            })?;
        let name = clean(vnc.server_name());
        // The first event is the size from the server's greeting.
        let (width, height) = match vnc.recv_event().await.map_err(from_vnc)? {
            VncEvent::SetResolution(s) => (s.width, s.height),
            _ => return Err(Error::Protocol("no desktop size".into())),
        };
        Ok(Self {
            vnc,
            fb: Framebuffer::new(width, height),
            damage: Damage::new(width, height),
            resized: false,
            cursor: None,
            name,
        })
    }

    /// Desktop name given by the server (cleaned of control characters).
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn size(&self) -> (u16, u16) {
        (self.fb.width, self.fb.height)
    }

    /// The whole desktop image, RGBA (for a view that lost its own).
    pub fn image(&self) -> &[u8] {
        &self.fb.data
    }

    /// Waits for the next event of the server and collects the changes it brings. Cancel-safe: the
    /// only wait is for the event itself.
    ///
    /// `true` means that the event is a part of an answer to an update request, also when nothing
    /// changes on the screen: servers count an update with the cursor or the desktop layout alone
    /// as the answer, so the next request must not wait for an image.
    pub async fn next(&mut self) -> Result<bool, Error> {
        let event = self.vnc.recv_event().await.map_err(from_vnc)?;
        self.apply(event)
    }

    /// Whether `take_updates` has something to hand over.
    pub fn has_updates(&self) -> bool {
        self.resized || self.cursor.is_some() || !self.damage.is_empty()
    }

    /// The changes since the last call: the size, the changed parts of the image as they are now
    /// and the last cursor shape.
    pub fn take_updates(&mut self) -> Vec<Update> {
        let mut out = Vec::new();
        if std::mem::take(&mut self.resized) {
            let (width, height) = self.size();
            out.push(Update::Resized { width, height });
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
        out.extend(self.cursor.take());
        out
    }

    fn resize(&mut self, width: u16, height: u16) {
        if (width, height) != (self.fb.width, self.fb.height) {
            self.fb = Framebuffer::new(width, height);
            self.damage = Damage::new(width, height);
            self.resized = true;
        }
    }

    fn apply(&mut self, event: VncEvent) -> Result<bool, Error> {
        match event {
            VncEvent::SetResolution(s) => self.resize(s.width, s.height),
            VncEvent::DesktopUpdate(u) => {
                if let Some(l) = u.layout {
                    self.resize(l.width, l.height);
                }
            }
            VncEvent::RawImage(r, mut rgba) => {
                if !self.fb.holds(&r)
                    || rgba.len() != usize::from(r.width) * usize::from(r.height) * 4
                {
                    return Err(Error::Protocol("image outside the desktop".into()));
                }
                // The fourth byte is padding in the pixel format; the view draws it as alpha.
                for px in rgba.as_chunks_mut::<4>().0 {
                    px[3] = 255;
                }
                self.fb.put(&r, &rgba);
                self.damage.add(&r);
            }
            VncEvent::Copy(dst, src) => {
                let src = vnc::Rect {
                    width: dst.width,
                    height: dst.height,
                    ..src
                };
                if !self.fb.holds(&dst) || !self.fb.holds(&src) {
                    return Err(Error::Protocol("copy outside the desktop".into()));
                }
                let block = self.fb.take(&src);
                self.fb.put(&dst, &block);
                self.damage.add(&dst);
            }
            VncEvent::SetCursor(r, rgba) => {
                let ok = r.width > 0
                    && r.height > 0
                    && r.width <= MAX_CURSOR_SIDE
                    && r.height <= MAX_CURSOR_SIDE
                    && rgba.len() == usize::from(r.width) * usize::from(r.height) * 4;
                self.cursor = Some(if ok {
                    Update::Cursor {
                        // The rectangle position of a cursor is its hot spot.
                        hot_x: r.x.min(r.width - 1),
                        hot_y: r.y.min(r.height - 1),
                        width: r.width,
                        height: r.height,
                        rgba,
                    }
                } else {
                    Update::CursorDefault
                });
            }
            // An error of the reading side arrives as its text alone.
            VncEvent::Error(m) if m == VncError::InvalidImageData.to_string() => {
                return Err(Error::BadImage);
            }
            VncEvent::Error(m) => return Err(Error::Protocol(clean(&m))),
            // Tight (JPEG) is not asked for, the pixel format is fixed, the bell is not played and
            // the clipboard is not used: `vnc-rs` writes the text as UTF-8 where RFB expects
            // Latin-1. The server sends these on its own, not as an answer.
            _ => return Ok(false),
        }
        Ok(true)
    }

    pub async fn input(&self, input: Input) -> Result<(), Error> {
        let event = match input {
            Input::Key { keysym, down } => X11Event::KeyEvent((keysym, down).into()),
            Input::Pointer { x, y, buttons } => {
                let (w, h) = (self.fb.width, self.fb.height);
                X11Event::PointerEvent(
                    (
                        x.min(w.saturating_sub(1)),
                        y.min(h.saturating_sub(1)),
                        buttons,
                    )
                        .into(),
                )
            }
            Input::Refresh => X11Event::Refresh,
            Input::FullRefresh => X11Event::FullRefresh,
        };
        self.vnc.input(event).await.map_err(from_vnc)
    }

    pub async fn close(&self) {
        let _ = self.vnc.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framebuffer_copies_rectangles() {
        let mut fb = Framebuffer::new(4, 2);
        let r = vnc::Rect {
            x: 0,
            y: 0,
            width: 2,
            height: 2,
        };
        let px: Vec<u8> = (0..16).collect();
        fb.put(&r, &px);
        let to = vnc::Rect { x: 2, ..r };
        let block = fb.take(&r);
        fb.put(&to, &block);
        assert_eq!(fb.take(&to), px);
        assert!(!fb.holds(&vnc::Rect { x: 3, ..r }));
        assert!(!fb.holds(&vnc::Rect { width: 0, ..r }));
    }

    #[test]
    fn server_text_is_cleaned() {
        assert_eq!(clean("bad\u{1b}[31m pass\u{202e}word"), "bad[31m password");
        assert_eq!(clean(&"x".repeat(500)).len(), 200);
    }
}
