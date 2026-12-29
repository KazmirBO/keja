//! Protocol between the application and the `rdp-worker` process (IronRDP runs in a separate
//! process, because its dependencies do not fit in one `Cargo.lock` with `russh`).
//!
//! Frame: `u32 LE length | u8 kind | content`, where the length includes the kind and the content.
//! Kind 1: JSON ([`ToWorker`] or [`FromWorker`]). Kind 2: a piece of the image (`x,y,w,h` as `u16
//! LE`, then `w*h*4` bytes of RGBA). Kind 3: clipboard data (a byte with the kind of data, then the
//! data). Kind 4: a mouse pointer bitmap ([`Pointer`]: `w,h,hot_x,hot_y` as `u16 LE`, then `w*h*4`
//! bytes of RGBA, alpha not premultiplied, rows from the top; a side from 1 to
//! [`MAX_POINTER_SIDE`]).

pub mod clipfmt;

use std::fmt;
use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

/// Upper limit of a frame, so that a damaged stream does not cause a huge allocation.
pub const MAX_FRAME: usize = 64 * 1024 * 1024;

/// Version of the protocol between the application and the RDP process. The process gives it in the
/// first message (`FromWorker::Hello`), and the application rejects a process that did not give it
/// or gave a different one. Increase it with every change of `ToWorker`, `FromWorker` or the
/// frames: an old process next to a new application silently ran without the newer features (e.g.
/// without the clipboard), which looked like a bug in the application.
pub const PROTOCOL: u32 = 10;
const KIND_JSON: u8 = 1;
const KIND_IMAGE: u8 = 2;
const KIND_CLIP: u8 = 3;
const KIND_POINTER: u8 = 4;

/// Largest side of a pointer bitmap (the limit of the RDP "large pointer" is 384 x 384). The
/// process replaces larger shapes with [`FromWorker::PointerDefault`], and reading a frame with
/// such a bitmap rejects it.
pub const MAX_POINTER_SIDE: u16 = 384;

/// Link profile: the choice of the performance settings of a session (wallpaper, animations,
/// themes).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LinkProfile {
    /// Local network or a fast link: the default settings.
    #[default]
    Fast,
    /// Slow link: without wallpaper, animations, themes and the cursor shadow.
    Slow,
}

/// Redirection of smart card readers to the session (the `rdpdr` channel).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CardRedirect {
    #[default]
    Off,
    /// Readers under their real names.
    On,
    /// Readers under neutral names ("Smart Card Reader 1").
    Neutral,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectParams {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub domain: Option<String>,
    pub password: String,
    pub kerberos: bool,
    /// Address of the KDC (`tcp://host:88`) or of a KKDCP proxy.
    pub kdc: Option<String>,
    pub width: u16,
    pub height: u16,
    /// Link profile; a missing field (an older sender) means `Fast`.
    #[serde(default)]
    pub profile: LinkProfile,
    /// Redirection of security keys (the WebAuthn channel); a missing field means off.
    #[serde(default)]
    pub webauthn: bool,
    /// Redirection of smart card readers; a missing field means off.
    #[serde(default)]
    pub smartcard: CardRedirect,
    /// H.264 decoding on the graphics card (the hardware acceleration setting of the computer).
    /// When off, the process uses only software decoders; a missing field means on.
    #[serde(default = "default_true")]
    pub hardware_decoding: bool,
    /// Port on `127.0.0.1` of a tunnel through an SSH bastion (set up by the application). The
    /// process then connects there instead of `host:port`, and TLS, NLA and the certificate still
    /// concern `host`. A missing field means a direct connection.
    #[serde(default)]
    pub tunnel_port: Option<u16>,
    /// Playback of the session sound on this computer; a missing field means off.
    #[serde(default)]
    pub audio: bool,
    /// Scale of the screen in percent (100-500), so that the server draws at the size the user is
    /// used to: `width` and `height` are in physical pixels. A missing field means 100.
    #[serde(default = "default_scale")]
    pub scale: u16,
    /// Handle of the application window (Windows): the parent of the system window that asks for
    /// a security key.
    #[serde(default)]
    pub window: Option<i64>,
    /// The server already completed a TLS handshake with the built-in library (rustls) since the
    /// application started: a broken handshake is then an error, not a reason to go down to the
    /// system library with its older ciphers.
    #[serde(default)]
    pub modern_tls: bool,
}

fn default_scale() -> u16 {
    100
}

fn default_true() -> bool {
    true
}

impl fmt::Debug for ConnectParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectParams")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("domain", &self.domain)
            .field("password", &"***")
            .field("kerberos", &self.kerberos)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("tunnel_port", &self.tunnel_port)
            .field("audio", &self.audio)
            .field("scale", &self.scale)
            .field("window", &self.window)
            .field("modern_tls", &self.modern_tls)
            .field("profile", &self.profile)
            .field("webauthn", &self.webauthn)
            .field("smartcard", &self.smartcard)
            .field("hardware_decoding", &self.hardware_decoding)
            .finish()
    }
}

/// Commands of the application for the process.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ToWorker {
    Connect(ConnectParams),
    /// Answer to [`FromWorker::Cert`].
    Trust {
        accept: bool,
    },
    MouseMove {
        x: u16,
        y: u16,
    },
    /// 0 left, 1 middle, 2 right, 3 and 4 the side buttons.
    MouseButton {
        button: u8,
        down: bool,
    },
    Wheel {
        vertical: bool,
        delta: i16,
    },
    Key {
        scancode: u8,
        extended: bool,
        down: bool,
    },
    /// Ctrl+Alt+Del.
    CtrlAltDel,
    /// Request to change the desktop size (the Display Control channel); the server may not support
    /// it.
    Resize {
        width: u16,
        height: u16,
        /// Scale of the screen in percent, as in [`ConnectParams::scale`].
        #[serde(default = "default_scale")]
        scale: u16,
    },
    /// Whether the user sees the session. The process asks the server to stop sending the image of
    /// a hidden one and to draw it again when it is shown.
    Visible {
        visible: bool,
    },
    /// State of the lock keys on this computer, sent before the first input after the session gets
    /// focus: the keys could have been switched in another window.
    Locks {
        caps: bool,
        num: bool,
        scroll: bool,
    },
    /// The interface lost its image (a lost WebGL context): the process sends the whole desktop
    /// again, without asking the server.
    Refresh,
    /// The view of the session gained or lost the focus. Without it the server cannot reach the
    /// security key of the user (a WebAuthn operation, challenge-response).
    Focus {
        focused: bool,
    },
    /// The local clipboard holds the given formats: announce them to the server (it will fetch the
    /// data through [`FromWorker::ClipRequest`]).
    ClipAnnounce {
        kinds: Vec<ClipKind>,
    },
    /// The local clipboard holds files or folders (absolute paths); the process lists and serves
    /// them itself.
    ClipAnnounceFiles {
        paths: Vec<String>,
    },
    /// Fetch the data of the remote clipboard in the given format (answer: a [`Message::Clip`]
    /// frame or [`FromWorker::ClipFailed`]).
    ClipFetch {
        kind: ClipKind,
    },
    /// Fetch the list of remote files (answer: [`FromWorker::ClipFiles`]).
    ClipFetchFiles,
    /// Download the remote files from the last list to the given directory.
    ClipDownload {
        dir: String,
    },
    /// Answer to [`FromWorker::ClipRequest`]: empty data means no data. It is not serialized to
    /// JSON, because it travels in a binary frame ([`Message::Clip`]).
    #[serde(skip)]
    ClipData {
        kind: ClipKind,
        data: Vec<u8>,
    },
    Close,
}

/// Kind of clipboard data.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ClipKind {
    /// UTF-8 text.
    Text,
    /// HTML fragment in UTF-8 (without the CF_HTML header).
    Html,
    /// Image as a DIB (see [`clipfmt`]).
    Image,
}

impl ClipKind {
    fn to_byte(self) -> u8 {
        match self {
            ClipKind::Text => 1,
            ClipKind::Html => 2,
            ClipKind::Image => 3,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(ClipKind::Text),
            2 => Some(ClipKind::Html),
            3 => Some(ClipKind::Image),
            _ => None,
        }
    }
}

/// Remote file or folder from the clipboard list.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteFile {
    /// Relative path with the `/` separator.
    pub path: String,
    pub size: u64,
    pub dir: bool,
}

/// Events of the process for the application.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum FromWorker {
    /// The server certificate waits for a decision ([`ToWorker::Trust`]); the password has not been
    /// sent yet.
    Cert {
        fingerprint: String,
        subject: String,
    },
    Connected {
        width: u16,
        height: u16,
    },
    Resized {
        width: u16,
        height: u16,
    },
    /// The content of the remote clipboard changed: the available formats.
    ClipRemote {
        kinds: Vec<ClipKind>,
        files: bool,
    },
    /// The server asks for data in the given format (answer: a [`Message::Clip`] frame).
    ClipRequest {
        kind: ClipKind,
    },
    /// List of remote files ready to download.
    ClipFiles {
        files: Vec<RemoteFile>,
    },
    /// Files downloaded to the directory; `paths` are the top-level items.
    ClipFilesDone {
        paths: Vec<String>,
    },
    /// The data asked for with [`ToWorker::ClipFetch`] will not come: the server refused, sent
    /// something unreadable, or more than the process accepts (`too_large`). The application can
    /// then try another format of the same clipboard.
    ClipFailed {
        kind: ClipKind,
        too_large: bool,
    },
    /// The server restored the default system pointer (the local cursor goes back to the arrow).
    PointerDefault,
    /// The server hid the pointer. With a shape from the cache the library reports this right
    /// before the bitmap ([`Message::Pointer`]), so the receiver is to take the state from the last
    /// message.
    PointerHidden,
    /// First message of the process: the protocol version (`PROTOCOL`).
    Hello {
        protocol: u32,
    },
    /// Information for the user (e.g. an error of a file transfer).
    Notice {
        message: String,
    },
    /// Entry for the diagnostic log of the application (e.g. the stages of the clipboard
    /// initialization). It does not reach the interface and must not contain clipboard content or
    /// passwords.
    Log {
        message: String,
    },
    Error {
        message: String,
    },
    Closed {
        reason: String,
    },
    /// The H.264 decoder of the image changed: the decoder (a GStreamer element on Linux, `mf-hw`
    /// or `mf-sw` on Windows) and whether it runs on the graphics card. Without this message the
    /// image comes in codecs decoded by the processor (bitmaps, RemoteFX).
    Video {
        decoder: String,
        hardware: bool,
    },
    /// The TLS handshake is done: with the built-in library (`modern`) or, for a server that has
    /// no modern version or cipher suite, with the system one. `summary` names the TLS version and
    /// the cipher suite.
    Tls {
        modern: bool,
        summary: String,
    },
}

/// Position and dimensions of a piece of the image, in pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Area {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

impl Area {
    fn rgba_len(self) -> usize {
        usize::from(self.width) * usize::from(self.height) * 4
    }
}

/// Piece of the RGBA image, kept as the content of its frame (`x,y,w,h` as `u16 LE`, then the
/// pixels). The interface takes the same layout, so the application hands the buffer over without
/// copying the pixels.
#[derive(Clone, PartialEq, Eq)]
pub struct Image {
    body: Vec<u8>,
}

/// Length of the `x,y,w,h` header of an image and of the header of a pointer.
const HEAD: usize = 8;

impl Image {
    /// `None` when the length of the content does not match the dimensions in its header.
    fn from_body(body: Vec<u8>) -> Option<Self> {
        let image = Self { body };
        (image.body.len() >= HEAD && image.rgba().len() == image.area().rgba_len()).then_some(image)
    }

    pub fn area(&self) -> Area {
        let at = |i: usize| u16::from_le_bytes([self.body[i], self.body[i + 1]]);
        Area {
            x: at(0),
            y: at(2),
            width: at(4),
            height: at(6),
        }
    }

    pub fn rgba(&self) -> &[u8] {
        &self.body[HEAD..]
    }

    /// The whole buffer: the header and the pixels.
    pub fn into_body(self) -> Vec<u8> {
        self.body
    }
}

impl fmt::Debug for Image {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Image {:?} ({} B)", self.area(), self.rgba().len())
    }
}

/// Mouse pointer bitmap: RGBA, alpha not premultiplied, rows from the top; `hot_x`/`hot_y` is the
/// hot spot in the pixels of the bitmap.
#[derive(Clone, PartialEq, Eq)]
pub struct Pointer {
    pub width: u16,
    pub height: u16,
    pub hot_x: u16,
    pub hot_y: u16,
    pub rgba: Vec<u8>,
}

impl fmt::Debug for Pointer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Pointer {}x{} hot {},{} ({} B)",
            self.width,
            self.height,
            self.hot_x,
            self.hot_y,
            self.rgba.len()
        )
    }
}

impl Pointer {
    /// Whether the dimensions are allowed (a side from 1 to [`MAX_POINTER_SIDE`]) and match the
    /// length of the data.
    pub fn is_valid(&self) -> bool {
        (1..=MAX_POINTER_SIDE).contains(&self.width)
            && (1..=MAX_POINTER_SIDE).contains(&self.height)
            && self.rgba.len() == usize::from(self.width) * usize::from(self.height) * 4
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Message {
    Json(Vec<u8>),
    Image(Image),
    /// Mouse pointer bitmap (from the process to the application).
    Pointer(Pointer),
    /// Clipboard data (text, HTML or an image) in one direction.
    Clip {
        kind: ClipKind,
        data: Vec<u8>,
    },
}

fn write_frame(w: &mut impl Write, kind: u8, parts: &[&[u8]]) -> io::Result<()> {
    let len = 1 + parts.iter().map(|p| p.len()).sum::<usize>();
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame too large",
        ));
    }
    let mut out = Vec::with_capacity(4 + len);
    out.extend_from_slice(&(len as u32).to_le_bytes());
    out.push(kind);
    for p in parts {
        out.extend_from_slice(p);
    }
    // A single `write_all`, so that frames from different threads (under the lock) do not
    // interleave.
    w.write_all(&out)?;
    w.flush()
}

pub fn write_json<T: Serialize>(w: &mut impl Write, msg: &T) -> io::Result<()> {
    let body = serde_json::to_vec(msg).map_err(io::Error::other)?;
    write_frame(w, KIND_JSON, &[&body])
}

pub fn write_clip(w: &mut impl Write, kind: ClipKind, data: &[u8]) -> io::Result<()> {
    write_frame(w, KIND_CLIP, &[&[kind.to_byte()], data])
}

/// Writes the piece `area` of an RGBA image with rows of `stride` bytes. The rows go straight to
/// `w`, without a copy of the whole piece; `w` should be buffered, and other frames must not
/// interleave (the caller holds the lock).
pub fn write_image(w: &mut impl Write, data: &[u8], stride: usize, area: Area) -> io::Result<()> {
    let len = 1 + HEAD + area.rgba_len();
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame too large",
        ));
    }
    let row = usize::from(area.width) * 4;
    let left = usize::from(area.x) * 4;
    let rows = usize::from(area.y)..usize::from(area.y) + usize::from(area.height);
    // Checked before the first byte: a frame cut short would break the whole stream.
    if left + row > stride || rows.end * stride > data.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the piece does not fit in the image",
        ));
    }
    w.write_all(&(len as u32).to_le_bytes())?;
    w.write_all(&[KIND_IMAGE])?;
    w.write_all(&head([area.x, area.y, area.width, area.height]))?;
    for y in rows {
        w.write_all(&data[y * stride + left..][..row])?;
    }
    w.flush()
}

fn head(values: [u16; 4]) -> [u8; HEAD] {
    let mut out = [0u8; HEAD];
    for (i, v) in values.into_iter().enumerate() {
        out[i * 2..i * 2 + 2].copy_from_slice(&v.to_le_bytes());
    }
    out
}

pub fn write_pointer(w: &mut impl Write, p: &Pointer) -> io::Result<()> {
    if !p.is_valid() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pointer dimensions are not allowed or do not match the buffer",
        ));
    }
    let head = head([p.width, p.height, p.hot_x, p.hot_y]);
    write_frame(w, KIND_POINTER, &[&head, &p.rgba])
}

/// Reads the next message; `Ok(None)` at a clean end of the stream.
pub fn read_message(r: &mut impl Read) -> io::Result<Option<Message>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid frame length",
        ));
    }
    let mut kind = [0u8; 1];
    r.read_exact(&mut kind)?;
    let [kind] = kind;
    let mut payload = vec![0u8; len - 1];
    r.read_exact(&mut payload)?;
    match kind {
        KIND_JSON => Ok(Some(Message::Json(payload))),
        KIND_IMAGE => Image::from_body(payload)
            .map(|image| Some(Message::Image(image)))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "image size does not match the dimensions",
                )
            }),
        KIND_POINTER => {
            if payload.len() < HEAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated pointer header",
                ));
            }
            let u16_at = |i: usize| u16::from_le_bytes([payload[i], payload[i + 1]]);
            let pointer = Pointer {
                width: u16_at(0),
                height: u16_at(2),
                hot_x: u16_at(4),
                hot_y: u16_at(6),
                rgba: payload.split_off(HEAD),
            };
            if !pointer.is_valid() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "pointer dimensions are not allowed or do not match the data size",
                ));
            }
            Ok(Some(Message::Pointer(pointer)))
        }
        KIND_CLIP => {
            let kind = payload
                .first()
                .copied()
                .and_then(ClipKind::from_byte)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "unknown clipboard data kind")
                })?;
            Ok(Some(Message::Clip {
                kind,
                data: payload.split_off(1),
            }))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown frame kind {other}"),
        )),
    }
}

pub fn parse_json<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> io::Result<T> {
    serde_json::from_slice(bytes).map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> ConnectParams {
        ConnectParams {
            host: "dc01".into(),
            port: 3389,
            username: "u".into(),
            domain: Some("D".into()),
            password: "hidden-pass".into(),
            kerberos: false,
            kdc: None,
            width: 1280,
            height: 800,
            profile: LinkProfile::Fast,
            webauthn: false,
            smartcard: CardRedirect::Off,
            hardware_decoding: true,
            tunnel_port: Some(50001),
            audio: true,
            scale: 150,
            window: Some(66),
            modern_tls: true,
        }
    }

    #[test]
    fn json_round_trip_and_clean_eof() {
        let mut buf = Vec::new();
        write_json(&mut buf, &ToWorker::Connect(params())).unwrap();
        write_json(
            &mut buf,
            &ToWorker::Key {
                scancode: 0x1e,
                extended: false,
                down: true,
            },
        )
        .unwrap();
        let mut r = buf.as_slice();
        let Some(Message::Json(a)) = read_message(&mut r).unwrap() else {
            panic!()
        };
        assert_eq!(
            parse_json::<ToWorker>(&a).unwrap(),
            ToWorker::Connect(params())
        );
        let Some(Message::Json(b)) = read_message(&mut r).unwrap() else {
            panic!()
        };
        assert_eq!(
            parse_json::<ToWorker>(&b).unwrap(),
            ToWorker::Key {
                scancode: 0x1e,
                extended: false,
                down: true
            }
        );
        assert_eq!(read_message(&mut r).unwrap(), None);
    }

    #[test]
    fn image_round_trip() {
        // A 4x3 image with numbered pixels; the piece is 2x2 at (1, 1).
        let data: Vec<u8> = (0..4 * 3).flat_map(|p| [p, p, p, 255]).collect();
        let area = Area {
            x: 1,
            y: 1,
            width: 2,
            height: 2,
        };
        let mut buf = Vec::new();
        write_image(&mut buf, &data, 16, area).unwrap();
        let Some(Message::Image(img)) = read_message(&mut buf.as_slice()).unwrap() else {
            panic!()
        };
        assert_eq!(img.area(), area);
        let pixels: Vec<u8> = img.rgba().chunks(4).map(|p| p[0]).collect();
        assert_eq!(pixels, [5, 6, 9, 10]);
        // The interface gets the content of the frame unchanged.
        assert_eq!(img.into_body(), buf[5..]);
    }

    #[test]
    fn rejects_bad_frames() {
        // A piece outside the image is refused before anything is written.
        for (x, y, width, height) in [(1, 0, 2, 1), (0, 1, 2, 2)] {
            let area = Area {
                x,
                y,
                width,
                height,
            };
            let mut out = Vec::new();
            assert!(write_image(&mut out, &[0; 16], 8, area).is_err());
            assert!(out.is_empty());
        }
        // Pixels that do not match the dimensions in the header, and a truncated header.
        assert!(
            read_message(&mut [10u8, 0, 0, 0, 2, 0, 0, 0, 0, 1, 0, 1, 0, 7].as_slice()).is_err()
        );
        assert!(read_message(&mut [2u8, 0, 0, 0, 2, 0].as_slice()).is_err());
        // A zero and a too large length.
        assert!(read_message(&mut [0u8, 0, 0, 0].as_slice()).is_err());
        assert!(read_message(&mut u32::MAX.to_le_bytes().as_slice()).is_err());
        // An unknown kind.
        assert!(read_message(&mut [1u8, 0, 0, 0, 9].as_slice()).is_err());
        // Truncated content.
        assert!(read_message(&mut [10u8, 0, 0, 0, 1, b'{'].as_slice()).is_err());
    }

    #[test]
    fn debug_hides_password() {
        let s = format!("{:?}", ToWorker::Connect(params()));
        assert!(!s.contains("hidden-pass"));
        assert!(s.contains("***"));
    }

    #[test]
    fn resize_is_tagged_snake_case() {
        let json = serde_json::to_string(&ToWorker::Resize {
            width: 800,
            height: 600,
            scale: 100,
        })
        .unwrap();
        assert_eq!(
            json,
            r#"{"t":"resize","width":800,"height":600,"scale":100}"#
        );
    }

    #[test]
    fn clipboard_messages_round_trip() {
        for m in [
            ToWorker::ClipAnnounce {
                kinds: vec![ClipKind::Text, ClipKind::Image],
            },
            ToWorker::ClipAnnounceFiles {
                paths: vec!["/tmp/a b.txt".into()],
            },
            ToWorker::ClipFetch {
                kind: ClipKind::Html,
            },
            ToWorker::ClipFetchFiles,
            ToWorker::ClipDownload {
                dir: "/tmp/x".into(),
            },
        ] {
            let json = serde_json::to_vec(&m).unwrap();
            assert_eq!(parse_json::<ToWorker>(&json).unwrap(), m);
        }
        for ev in [
            FromWorker::ClipRemote {
                kinds: vec![ClipKind::Html],
                files: true,
            },
            FromWorker::ClipRequest {
                kind: ClipKind::Text,
            },
            FromWorker::ClipFiles {
                files: vec![RemoteFile {
                    path: "a/b.txt".into(),
                    size: 5,
                    dir: false,
                }],
            },
            FromWorker::ClipFilesDone {
                paths: vec!["/tmp/x/a".into()],
            },
            FromWorker::Notice {
                message: "zażółć".into(),
            },
            FromWorker::Log {
                message: "clipboard: channel initialized".into(),
            },
            FromWorker::Hello { protocol: PROTOCOL },
        ] {
            assert_eq!(
                parse_json::<FromWorker>(&serde_json::to_vec(&ev).unwrap()).unwrap(),
                ev
            );
        }
        assert_eq!(
            serde_json::to_string(&ToWorker::ClipFetch {
                kind: ClipKind::Image
            })
            .unwrap(),
            r#"{"t":"clip_fetch","kind":"image"}"#
        );
    }

    #[test]
    fn clip_frame_round_trip_and_rejects_unknown_kind() {
        let mut buf = Vec::new();
        write_clip(&mut buf, ClipKind::Html, "<b>x</b>".as_bytes()).unwrap();
        write_clip(&mut buf, ClipKind::Image, &[]).unwrap();
        let mut r = buf.as_slice();
        assert_eq!(
            read_message(&mut r).unwrap(),
            Some(Message::Clip {
                kind: ClipKind::Html,
                data: b"<b>x</b>".to_vec()
            })
        );
        assert_eq!(
            read_message(&mut r).unwrap(),
            Some(Message::Clip {
                kind: ClipKind::Image,
                data: vec![]
            })
        );
        assert!(read_message(&mut [2u8, 0, 0, 0, 3, 99].as_slice()).is_err());
        assert!(read_message(&mut [1u8, 0, 0, 0, 3].as_slice()).is_err());
    }

    fn pointer(w: u16, h: u16) -> Pointer {
        Pointer {
            width: w,
            height: h,
            hot_x: 1,
            hot_y: 2,
            rgba: (0..usize::from(w) * usize::from(h) * 4)
                .map(|i| (i % 251) as u8)
                .collect(),
        }
    }

    #[test]
    fn pointer_frame_round_trip() {
        for (w, h) in [(1, 1), (32, 24), (MAX_POINTER_SIDE, MAX_POINTER_SIDE)] {
            let p = pointer(w, h);
            let mut buf = Vec::new();
            write_pointer(&mut buf, &p).unwrap();
            // Frame layout: the length, kind 4, four u16 LE fields, the data.
            assert_eq!(buf[4], 4);
            assert_eq!(
                &buf[5..13],
                &[w.to_le_bytes(), h.to_le_bytes(), [1, 0], [2, 0]].concat()
            );
            assert_eq!(
                read_message(&mut buf.as_slice()).unwrap(),
                Some(Message::Pointer(p))
            );
        }
    }

    /// Frame of kind 4 assembled by hand (bypassing the validation of the write).
    fn raw_pointer_frame(w: u16, h: u16, data_len: usize) -> Vec<u8> {
        let mut head = Vec::new();
        for v in [w, h, 0, 0] {
            head.extend_from_slice(&v.to_le_bytes());
        }
        let data = vec![0u8; data_len];
        let mut out = Vec::new();
        write_frame(&mut out, KIND_POINTER, &[&head, &data]).unwrap();
        out
    }

    #[test]
    fn pointer_frame_rejects_bad_sizes() {
        let side = usize::from(MAX_POINTER_SIDE);
        for (w, h, len) in [
            (0u16, 4u16, 0usize),
            (4, 0, 0),
            (0, 0, 0),
            // Matches the dimensions, but above the side limit.
            (MAX_POINTER_SIDE + 1, 1, (side + 1) * 4),
            (1, MAX_POINTER_SIDE + 1, (side + 1) * 4),
            // Data shorter or longer than the dimensions.
            (2, 2, 15),
            (2, 2, 17),
            (2, 2, 0),
        ] {
            let frame = raw_pointer_frame(w, h, len);
            assert!(
                read_message(&mut frame.as_slice()).is_err(),
                "{w}x{h} z {len} B"
            );
        }
        // A truncated header.
        assert!(read_message(&mut [4u8, 0, 0, 0, 4, 1, 0, 1, 0].as_slice()).is_err());
        // The write applies the same rules.
        let mut bad = pointer(2, 2);
        bad.rgba.pop();
        assert!(write_pointer(&mut Vec::new(), &bad).is_err());
        assert!(write_pointer(&mut Vec::new(), &pointer(0, 0)).is_err());
        let mut huge = pointer(1, 1);
        huge.width = MAX_POINTER_SIDE + 1;
        huge.rgba = vec![0; (side + 1) * 4];
        assert!(write_pointer(&mut Vec::new(), &huge).is_err());
    }

    #[test]
    fn pointer_events_and_link_profile_json() {
        assert_eq!(
            serde_json::to_string(&FromWorker::PointerDefault).unwrap(),
            r#"{"t":"pointer_default"}"#
        );
        assert_eq!(
            serde_json::to_string(&FromWorker::PointerHidden).unwrap(),
            r#"{"t":"pointer_hidden"}"#
        );
        assert_eq!(
            serde_json::to_string(&LinkProfile::Slow).unwrap(),
            r#""slow""#
        );
        // An older sender does not give the profile: `Fast` by default.
        let old = r#"{"host":"h","port":1,"username":"u","domain":null,"password":"p","kerberos":false,"kdc":null,"width":1,"height":2}"#;
        assert_eq!(
            parse_json::<ConnectParams>(old.as_bytes()).unwrap().profile,
            LinkProfile::Fast
        );
    }

    #[test]
    fn events_are_tagged_snake_case() {
        let json = serde_json::to_string(&FromWorker::Connected {
            width: 1,
            height: 2,
        })
        .unwrap();
        assert_eq!(json, r#"{"t":"connected","width":1,"height":2}"#);
    }

    /// Snapshot of the JSON serialization of every variant of `ToWorker` and `FromWorker`. The
    /// application and the RDP process are built separately (separate workspaces), and an old copy
    /// of the process skips unknown messages silently, so a change of the shape of any variant
    /// without bumping [`PROTOCOL`] breaks sessions without a trace. When this test stops passing:
    /// change the snapshot and BUMP `PROTOCOL`.
    #[test]
    fn wire_format_snapshot_requires_protocol_bump() {
        // The samples are made as a chain: an exhaustive match (without a default pattern) returns
        // for every variant a sample of the next one. A new variant will not compile until it gets
        // an arm; add it to the chain (the last variant so far is to return the new one), and then
        // its JSON must go into the snapshot below, otherwise the comparison will not agree.
        fn next_to(prev: Option<&ToWorker>) -> Option<ToWorker> {
            let Some(prev) = prev else {
                return Some(ToWorker::Connect(params()));
            };
            match prev {
                ToWorker::Connect(_) => Some(ToWorker::Trust { accept: true }),
                ToWorker::Trust { .. } => Some(ToWorker::MouseMove { x: 1, y: 2 }),
                ToWorker::MouseMove { .. } => Some(ToWorker::MouseButton {
                    button: 2,
                    down: true,
                }),
                ToWorker::MouseButton { .. } => Some(ToWorker::Wheel {
                    vertical: true,
                    delta: -120,
                }),
                ToWorker::Wheel { .. } => Some(ToWorker::Key {
                    scancode: 30,
                    extended: false,
                    down: true,
                }),
                ToWorker::Key { .. } => Some(ToWorker::CtrlAltDel),
                ToWorker::CtrlAltDel => Some(ToWorker::Resize {
                    width: 800,
                    height: 600,
                    scale: 125,
                }),
                ToWorker::Resize { .. } => Some(ToWorker::Visible { visible: false }),
                ToWorker::Visible { .. } => Some(ToWorker::Locks {
                    caps: true,
                    num: false,
                    scroll: true,
                }),
                ToWorker::Locks { .. } => Some(ToWorker::Refresh),
                ToWorker::Refresh => Some(ToWorker::Focus { focused: true }),
                ToWorker::Focus { .. } => Some(ToWorker::ClipAnnounce {
                    kinds: vec![ClipKind::Text, ClipKind::Html, ClipKind::Image],
                }),
                ToWorker::ClipAnnounce { .. } => Some(ToWorker::ClipAnnounceFiles {
                    paths: vec!["/a".into()],
                }),
                ToWorker::ClipAnnounceFiles { .. } => Some(ToWorker::ClipFetch {
                    kind: ClipKind::Image,
                }),
                ToWorker::ClipFetch { .. } => Some(ToWorker::ClipFetchFiles),
                ToWorker::ClipFetchFiles => Some(ToWorker::ClipDownload { dir: "/d".into() }),
                ToWorker::ClipDownload { .. } => Some(ToWorker::ClipData {
                    kind: ClipKind::Text,
                    data: vec![1],
                }),
                ToWorker::ClipData { .. } => Some(ToWorker::Close),
                ToWorker::Close => None,
            }
        }
        fn next_from(prev: Option<&FromWorker>) -> Option<FromWorker> {
            let Some(prev) = prev else {
                return Some(FromWorker::Cert {
                    fingerprint: "ab".into(),
                    subject: "s".into(),
                });
            };
            match prev {
                FromWorker::Cert { .. } => Some(FromWorker::Connected {
                    width: 1,
                    height: 2,
                }),
                FromWorker::Connected { .. } => Some(FromWorker::Resized {
                    width: 3,
                    height: 4,
                }),
                FromWorker::Resized { .. } => Some(FromWorker::ClipRemote {
                    kinds: vec![ClipKind::Text],
                    files: true,
                }),
                FromWorker::ClipRemote { .. } => Some(FromWorker::ClipRequest {
                    kind: ClipKind::Html,
                }),
                FromWorker::ClipRequest { .. } => Some(FromWorker::ClipFiles {
                    files: vec![RemoteFile {
                        path: "a/b".into(),
                        size: 5,
                        dir: false,
                    }],
                }),
                FromWorker::ClipFiles { .. } => Some(FromWorker::ClipFilesDone {
                    paths: vec!["/x".into()],
                }),
                FromWorker::ClipFilesDone { .. } => Some(FromWorker::Hello { protocol: 2 }),
                FromWorker::Hello { .. } => Some(FromWorker::Notice {
                    message: "n".into(),
                }),
                FromWorker::Notice { .. } => Some(FromWorker::Log {
                    message: "l".into(),
                }),
                FromWorker::Log { .. } => Some(FromWorker::Error {
                    message: "e".into(),
                }),
                FromWorker::Error { .. } => Some(FromWorker::Closed { reason: "r".into() }),
                FromWorker::Closed { .. } => Some(FromWorker::PointerDefault),
                FromWorker::PointerDefault => Some(FromWorker::PointerHidden),
                FromWorker::PointerHidden => Some(FromWorker::Video {
                    decoder: "vah264dec".into(),
                    hardware: true,
                }),
                FromWorker::Video { .. } => Some(FromWorker::Tls {
                    modern: false,
                    summary: "TLS 1.2".into(),
                }),
                FromWorker::Tls { .. } => Some(FromWorker::ClipFailed {
                    kind: ClipKind::Html,
                    too_large: true,
                }),
                FromWorker::ClipFailed { .. } => None,
            }
        }
        let mut to = Vec::new();
        let mut cur = next_to(None);
        while let Some(m) = cur {
            cur = next_to(Some(&m));
            to.push(m);
        }
        let mut from = Vec::new();
        let mut cur = next_from(None);
        while let Some(m) = cur {
            cur = next_from(Some(&m));
            from.push(m);
        }
        // `ClipData` travels in a binary frame and has no JSON form; a placeholder stands for it in
        // the snapshot.
        let to_json: Vec<String> = to
            .iter()
            .map(|m| serde_json::to_string(m).unwrap_or_else(|_| BINARY_FRAME.into()))
            .collect();
        let from_json: Vec<String> = from
            .iter()
            .map(|m| serde_json::to_string(m).unwrap())
            .collect();
        // The password from the test data is put in the place of the placeholder, so that the
        // snapshot does not contain a literal that looks like a stored password (secret scanners
        // report such a literal).
        let expected_to: Vec<String> = EXPECTED_TO
            .iter()
            .map(|s| s.replace(FIXTURE_PASSWORD, &params().password))
            .collect();
        assert_eq!(
            to_json, expected_to,
            "a change of the snapshot requires bumping PROTOCOL"
        );
        assert_eq!(
            from_json, EXPECTED_FROM,
            "a change of the snapshot requires bumping PROTOCOL"
        );
        // The snapshot is recorded for the current value of PROTOCOL; on a bump update both
        // constants and the number in the assertion below.
        assert_eq!(PROTOCOL, 10, "after bumping PROTOCOL update the snapshot");
    }

    /// Snapshot of the binary layout: a change of the frame kind numbers, of the `ClipKind` bytes,
    /// of the order of the fields of the image and pointer headers or of the limits requires
    /// bumping `PROTOCOL` (the round-trip tests use the same functions on both sides, so they will
    /// not detect such a change).
    #[test]
    fn binary_layout_snapshot_requires_protocol_bump() {
        const MSG: &str = "a change of the binary layout requires bumping PROTOCOL";
        assert_eq!(
            (KIND_JSON, KIND_IMAGE, KIND_CLIP, KIND_POINTER),
            (1, 2, 3, 4),
            "{MSG}"
        );
        assert_eq!(MAX_FRAME, 64 * 1024 * 1024, "{MSG}");
        assert_eq!(MAX_POINTER_SIDE, 384, "{MSG}");

        let mut buf = Vec::new();
        write_image(
            &mut buf,
            &[
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xa1, 0xa2, 0xa3, 0xa4,
            ],
            8,
            Area {
                x: 1,
                y: 2,
                width: 1,
                height: 1,
            },
        )
        .unwrap();
        assert_eq!(
            buf,
            [
                13, 0, 0, 0, 2, 1, 0, 2, 0, 1, 0, 1, 0, 0xa1, 0xa2, 0xa3, 0xa4
            ],
            "{MSG}"
        );

        buf.clear();
        write_pointer(
            &mut buf,
            &Pointer {
                width: 1,
                height: 1,
                hot_x: 3,
                hot_y: 5,
                rgba: vec![0xb1, 0xb2, 0xb3, 0xb4],
            },
        )
        .unwrap();
        assert_eq!(
            buf,
            [
                13, 0, 0, 0, 4, 1, 0, 1, 0, 3, 0, 5, 0, 0xb1, 0xb2, 0xb3, 0xb4
            ],
            "{MSG}"
        );

        for (kind, byte) in [
            (ClipKind::Text, 1u8),
            (ClipKind::Html, 2),
            (ClipKind::Image, 3),
        ] {
            buf.clear();
            write_clip(&mut buf, kind, b"ab").unwrap();
            assert_eq!(buf, [4, 0, 0, 0, 3, byte, b'a', b'b'], "{MSG}");
        }

        buf.clear();
        write_json(&mut buf, &ToWorker::CtrlAltDel).unwrap();
        assert_eq!(
            buf[..5],
            [(1 + br#"{"t":"ctrl_alt_del"}"#.len()) as u8, 0, 0, 0, 1],
            "{MSG}"
        );
    }

    /// Place of the `ClipData` variant in the snapshot: it has no JSON form.
    const BINARY_FRAME: &str = "(binary frame)";
    /// Placeholder in the snapshot replaced with the password from `params()`.
    const FIXTURE_PASSWORD: &str = "<FIXTURE>";
    const EXPECTED_TO: &[&str] = &[
        r#"{"t":"connect","host":"dc01","port":3389,"username":"u","domain":"D","password":"<FIXTURE>","kerberos":false,"kdc":null,"width":1280,"height":800,"profile":"fast","webauthn":false,"smartcard":"off","hardware_decoding":true,"tunnel_port":50001,"audio":true,"scale":150,"window":66,"modern_tls":true}"#,
        r#"{"t":"trust","accept":true}"#,
        r#"{"t":"mouse_move","x":1,"y":2}"#,
        r#"{"t":"mouse_button","button":2,"down":true}"#,
        r#"{"t":"wheel","vertical":true,"delta":-120}"#,
        r#"{"t":"key","scancode":30,"extended":false,"down":true}"#,
        r#"{"t":"ctrl_alt_del"}"#,
        r#"{"t":"resize","width":800,"height":600,"scale":125}"#,
        r#"{"t":"visible","visible":false}"#,
        r#"{"t":"locks","caps":true,"num":false,"scroll":true}"#,
        r#"{"t":"refresh"}"#,
        r#"{"t":"focus","focused":true}"#,
        r#"{"t":"clip_announce","kinds":["text","html","image"]}"#,
        r#"{"t":"clip_announce_files","paths":["/a"]}"#,
        r#"{"t":"clip_fetch","kind":"image"}"#,
        r#"{"t":"clip_fetch_files"}"#,
        r#"{"t":"clip_download","dir":"/d"}"#,
        BINARY_FRAME,
        r#"{"t":"close"}"#,
    ];
    const EXPECTED_FROM: &[&str] = &[
        r#"{"t":"cert","fingerprint":"ab","subject":"s"}"#,
        r#"{"t":"connected","width":1,"height":2}"#,
        r#"{"t":"resized","width":3,"height":4}"#,
        r#"{"t":"clip_remote","kinds":["text"],"files":true}"#,
        r#"{"t":"clip_request","kind":"html"}"#,
        r#"{"t":"clip_files","files":[{"path":"a/b","size":5,"dir":false}]}"#,
        r#"{"t":"clip_files_done","paths":["/x"]}"#,
        r#"{"t":"hello","protocol":2}"#,
        r#"{"t":"notice","message":"n"}"#,
        r#"{"t":"log","message":"l"}"#,
        r#"{"t":"error","message":"e"}"#,
        r#"{"t":"closed","reason":"r"}"#,
        r#"{"t":"pointer_default"}"#,
        r#"{"t":"pointer_hidden"}"#,
        r#"{"t":"video","decoder":"vah264dec","hardware":true}"#,
        r#"{"t":"tls","modern":false,"summary":"TLS 1.2"}"#,
        r#"{"t":"clip_failed","kind":"html","too_large":true}"#,
    ];
}
