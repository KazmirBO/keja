//! RDP helper process. The stdio protocol is described by the `rdp-proto` crate; stdout serves only
//! the protocol, diagnostics go to stderr and never contain the password.

// `unsafe` only where it cannot be avoided: the counting allocator (`memlimit`) and, on Windows,
// Media Foundation (`h264::mf`) and WebAuthn (`webauthn_win`) allow it for themselves.
#![deny(unsafe_code)]

use std::io::{self, Write as _};
use std::net::{TcpStream, ToSocketAddrs as _};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use anyhow::{Context as _, anyhow, bail};
use ironrdp_connector::connection_activation::{
    ConnectionActivationFactory, ConnectionActivationState,
};
use ironrdp_connector::credssp::{CredsspAuth, KerberosConfig};
use ironrdp_connector::{
    BitmapConfig, ConnectionOutcome, ConnectionResult, ConnectorErrorKind, Credentials,
    Sequence as _,
};
use ironrdp_core::WriteBuf;
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_displaycontrol::pdu::DeviceScaleFactor;
use ironrdp_dvc::DrdynvcClient;
use ironrdp_egfx::client::{
    BitmapUpdate, GraphicsPipelineClient, GraphicsPipelineHandler, Surface,
};
use ironrdp_egfx::pdu::{CapabilitySet, Codec1Type};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_graphics::pointer::{DecodedPointer, PointerError};
use ironrdp_input::{Database, MouseButton, MousePosition, Operation, Scancode, WheelRotations};
use ironrdp_pdu::Action;
use ironrdp_pdu::gcc::{ConnectionType, KeyboardType, RdpVersion};
use ironrdp_pdu::rdp::capability_sets::{
    BitmapCodecs, MajorPlatformType, RailSupportLevel, client_codecs_capabilities,
};
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp_pdu::rdp::headers::{ShareControlPdu, ShareDataPdu, decode_share_control};
use ironrdp_pdu::rdp::server_error_info::{ErrorInfo, ProtocolIndependentCode};
use ironrdp_session::fast_path;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{
    ActiveStage, ActiveStageBuilder, ActiveStageOutput, GracefulDisconnectReason, SessionError,
};
use ironrdp_svc::SvcProcessorMessages;
use rdp_proto::{
    Area, CardRedirect, ClipKind, ConnectParams, FromWorker, LinkProfile, Message, Pointer,
    ToWorker,
};
use sha2::{Digest as _, Sha256};
use sspi::credssp::NStatusCode;
use sspi::network_client::reqwest_network_client::ReqwestNetworkClient;
use tokio_rustls::rustls;

mod clip;
mod finalize;
#[cfg_attr(not(windows), allow(dead_code))]
mod focus;
mod h264;
mod link;
mod log_cap;
#[allow(unsafe_code)]
mod memlimit;
// Outside Windows there is no card service, so there these modules work only in tests.
#[cfg_attr(not(windows), allow(dead_code))]
mod otp_bridge;
#[cfg_attr(not(windows), allow(dead_code))]
mod otp_hid;
#[cfg_attr(not(windows), allow(dead_code))]
mod scard;
#[cfg(windows)]
mod scard_pcsc;
mod sock;
mod sound;
mod tls;
mod webauthn;
// Outside Windows there is no executor of the operations: only the summary for the log is used.
#[cfg_attr(not(windows), allow(dead_code))]
mod webauthn_hmac;
mod webauthn_system;
#[cfg(windows)]
#[allow(unsafe_code)]
mod webauthn_win;

use focus::Focus;
use link::Link;
use tls::Tls;

type Framed = ironrdp_blocking::Framed<Tls>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// After the end of stdin (the application closed the session or disappeared) the process has this
/// much time to end the session gracefully before it exits by itself.
const ORPHAN_EXIT: Duration = Duration::from_secs(5);
/// Silence on the network after which the main loop sends the image right away, without waiting for
/// `FLUSH_EVERY`. The image goes every `FLUSH_EVERY` with a continuous stream, and after a silence
/// longer than `POLL` right away (see the no-data branch in the loop). The clipboard time limits
/// and the wait for Display Control are counted by the clock (`Instant`), not by loop passes.
const POLL: Duration = Duration::from_millis(5);
/// Pause of the main loop when the socket (non-blocking, see `sock`) has no data: this is the
/// longest that data from the network and commands from the application (mouse, keys, clipboard)
/// wait in a session in use. Earlier the loop waited in a read with a 5 ms time limit (`SO_RCVTIMEO`), which broke the
/// connection on Windows.
const IDLE_WAIT: Duration = Duration::from_millis(1);
/// The same pause in a session where nothing has happened for `CALM_AFTER`: waking up a thousand
/// times a second in every idle session costs battery.
const CALM_WAIT: Duration = Duration::from_millis(5);
const CALM_AFTER: Duration = Duration::from_millis(100);
const FLUSH_EVERY: Duration = Duration::from_millis(16);
/// The Windows system code `WSA_IO_PENDING` ("overlapped I/O operation is in progress").
const WSA_IO_PENDING: i32 = 997;
/// This many consecutive reads may end with `WSA_IO_PENDING` before we consider the socket broken
/// (with a 1 ms pause after each that is at least 2 s without any successful read or an ordinary
/// timeout).
const MAX_PENDING_READS: u32 = 2000;
/// The first keepalive probe after this long a silence; then every `KEEPALIVE_INTERVAL`. Without it
/// a half-dead connection (e.g. after a network change or the server going to sleep) would hang
/// without end.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
/// How long sent data may wait for a confirmation (Linux). Keepalive does not work then, so with
/// the mouse moved after the network was lost the image would stand still until the system gives up,
/// about 15 minutes. As long as keepalive takes with its 9 probes, because on Linux this limit ends
/// the probes too.
#[cfg(target_os = "linux")]
const UNCONFIRMED_LIMIT: Duration = Duration::from_secs(120);
/// The longest time of one write to the socket; exceeding it ends the session like any write error.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Send buffer of the system: small enough that a key press behind a piece of the clipboard reaches
/// a slow link quickly (0.1 s at 20 Mb/s), large enough for the uploads of a fast one.
const SEND_BUFFER: usize = 256 * 1024;
/// How long the process waits at the end of a session for the last frames to leave.
const LAST_FRAMES: Duration = Duration::from_secs(1);
/// The longest reactivation: every packet renews the time limit of a read, so a server sending only
/// packets of other channels would keep it going without end.
const REACTIVATION_LIMIT: Duration = Duration::from_secs(60);
/// How long we wait for the server to open the Display Control channel and report its capabilities
/// before we decide that it does not support resolution changes during a session.
const RESIZE_WAIT: Duration = Duration::from_secs(5);

// In tests messages do not go to stdout but to a list read by the test.
#[cfg(test)]
thread_local! {
    pub(crate) static EMITTED: std::cell::RefCell<Vec<FromWorker>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// Clipboard data travels in its own frames.
    pub(crate) static EMITTED_CLIP: std::cell::RefCell<Vec<(ClipKind, Vec<u8>)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
pub(crate) fn emit(ev: &FromWorker) {
    EMITTED.with(|e| e.borrow_mut().push(ev.clone()));
}

#[cfg(not(test))]
pub(crate) fn emit(ev: &FromWorker) {
    let mut out = io::stdout().lock();
    let _ = rdp_proto::write_json(&mut out, ev);
}

/// An entry for the application's diagnostic log. Never with clipboard contents, the password or
/// file names.
pub(crate) fn log(message: impl Into<String>) {
    emit(&FromWorker::Log {
        message: clip_log(message.into()),
    });
}

/// Sends the place of a panic to the application's log: stderr of the process does not go there, and
/// the application sees only the exit code. Without the text of the panic, which may quote session
/// data.
fn log_panics() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let place = info
            .location()
            .map_or_else(|| "unknown place".to_owned(), ToString::to_string);
        let thread = std::thread::current();
        log(format!(
            "panic in the thread {} at {place}",
            thread.name().unwrap_or("without a name")
        ));
        default(info);
    }));
}

/// Longest log entry sent to the application, in bytes (the application cuts at the same length).
/// Entries quote texts from the server, so a long one is cut already here and does not travel
/// through the pipe in full.
const MAX_LOG_ENTRY: usize = 4096;

fn clip_log(mut message: String) -> String {
    if message.len() > MAX_LOG_ENTRY {
        let mut end = MAX_LOG_ENTRY;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
        message.push_str(" [...]");
    }
    message
}

#[cfg(test)]
pub(crate) fn emit_clip(kind: ClipKind, data: &[u8]) {
    EMITTED_CLIP.with(|e| e.borrow_mut().push((kind, data.to_vec())));
}

#[cfg(not(test))]
pub(crate) fn emit_clip(kind: ClipKind, data: &[u8]) {
    let mut out = io::stdout().lock();
    let _ = rdp_proto::write_clip(&mut out, kind, data);
}

/// Sends pieces of the RGBA image with rows of `stride` bytes. The buffer gathers the rows into
/// writes of a sensible size.
fn emit_image(data: &[u8], stride: usize, areas: &[Area]) {
    let mut out = io::BufWriter::with_capacity(PIPE_WRITE, io::stdout().lock());
    for area in areas {
        let _ = rdp_proto::write_image(&mut out, data, stride, *area);
    }
}

fn emit_pointer(p: &Pointer) {
    let mut out = io::stdout().lock();
    let _ = rdp_proto::write_pointer(&mut out, p);
}

/// Language of the messages from the `--lang=<code>` argument, which the application passes;
/// without it or with an unknown code it stays English.
fn language_from_args(args: impl IntoIterator<Item = String>) -> lang::Lang {
    args.into_iter()
        .find_map(|a| a.strip_prefix("--lang=").and_then(lang::Lang::from_code))
        .unwrap_or_default()
}

fn main() {
    // The language is fixed for the whole session: the application gives it when starting the
    // process.
    lang::set(language_from_args(std::env::args().skip(1)));
    log_panics();
    // The first message: the protocol version, by which the application recognizes an incompatible
    // (old) process.
    emit(&FromWorker::Hello {
        protocol: rdp_proto::PROTOCOL,
    });
    let (tx, rx) = mpsc::channel::<ToWorker>();
    let focus = Arc::new(Focus::default());
    let reported_focus = Arc::clone(&focus);
    std::thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        loop {
            match rdp_proto::read_message(&mut stdin) {
                Ok(Some(Message::Json(bytes))) => match rdp_proto::parse_json::<ToWorker>(&bytes) {
                    // Also valid before the session loop runs and reads the commands.
                    Ok(ToWorker::Focus { focused }) => reported_focus.set(focused),
                    Ok(cmd) => {
                        if tx.send(cmd).is_err() {
                            break;
                        }
                    }
                    Err(e) => eprintln!("rdp-worker: unreadable command: {e}"),
                },
                Ok(Some(Message::Clip { kind, data })) => {
                    if tx.send(ToWorker::ClipData { kind, data }).is_err() {
                        break;
                    }
                }
                Ok(Some(Message::Image(_) | Message::Pointer(_))) => {}
                // End of the stream or an error: the application disappeared, we end the session.
                // The connect and reactivation phases do not read commands, and a server sending a
                // byte every now and then would keep them going without end, so after `ORPHAN_EXIT`
                // the process exits by itself (the application may have exited without closing the
                // session and nobody else will kill it).
                Ok(None) | Err(_) => {
                    let _ = tx.send(ToWorker::Close);
                    std::thread::sleep(ORPHAN_EXIT);
                    std::process::exit(0);
                }
            }
        }
    });

    let params = loop {
        match rx.recv() {
            Ok(ToWorker::Connect(p)) => break p,
            Ok(ToWorker::Close) | Err(_) => return,
            Ok(_) => {}
        }
    };
    // H.264 decoders of the graphics pipeline report the decoder in use, log entries and the need
    // for a key frame through `video`; the main loop passes them on. It outlives the session, so
    // that the summary of the streams (logged when the decoders are dropped together with the
    // session) still reaches the log.
    let video = h264::Shared::default();
    let started = Instant::now();
    let result = run(params, &rx, &video, &focus);
    report_video(&video);
    if let Some(summary) = video.codec_summary() {
        log(summary);
    }
    match result {
        Ok(reason) => {
            log(format!(
                "session closed after {}: {}",
                elapsed(started),
                reason.log
            ));
            emit(&FromWorker::Closed {
                reason: reason.text,
            });
        }
        Err(e) => {
            // The message for the user no longer says which error of the system it was.
            let kind = e
                .chain()
                .find_map(|inner| inner.downcast_ref::<io::Error>())
                .map(|inner| format!(" ({:?})", inner.kind()))
                .unwrap_or_default();
            log(format!("session failed after {}{kind}", elapsed(started)));
            emit(&FromWorker::Error {
                message: format!("{e:#}"),
            });
        }
    }
}

/// Why the session ended: the text for the user, in the language of the session, and the same in
/// English for the log.
struct Ended {
    text: String,
    log: String,
}

impl Ended {
    fn new(text: impl Fn() -> String) -> Self {
        Self {
            text: text(),
            log: lang::with(lang::Lang::En, &text),
        }
    }
}

/// Time for the log: milliseconds below 10 s, whole seconds below 10 min, then minutes and
/// seconds.
fn elapsed(since: Instant) -> String {
    let d = since.elapsed();
    let secs = d.as_secs();
    if secs < 10 {
        format!("{} ms", d.as_millis())
    } else if secs < 600 {
        format!("{secs} s")
    } else {
        format!("{} min {} s", secs / 60, secs % 60)
    }
}

fn run(
    params: ConnectParams,
    rx: &Receiver<ToWorker>,
    video: &h264::Shared,
    focus: &Arc<Focus>,
) -> anyhow::Result<Ended> {
    focus.set_host(&params.host);
    let config = build_config(&params);
    let params_scale = u32::from(params.scale);
    let auth = credssp_auth(&params)?;
    let (clip_tx, clip_rx) = mpsc::channel::<clip::ClipEvent>();
    let mut clip = clip::ClipState::with_events(clip_tx.clone());
    // Security key redirection: the channel is created only for hosts with the setting enabled and
    // only where there is an executor of the operations (Windows). Without it the session works as
    // before.
    let (webauthn_tx, webauthn_rx) = mpsc::channel::<webauthn::Reply>();
    let webauthn_listener = if params.webauthn {
        let handlers = webauthn_handlers(params.window);
        if handlers.is_none() {
            emit(&FromWorker::Notice {
                message: lang::pick(
                    "Security key redirection works only in the application on Windows.",
                    "Przekierowanie kluczy bezpieczeństwa działa tylko w aplikacji na Windows.",
                )
                .into(),
            });
        }
        handlers.map(|handlers| webauthn::Listener::new(webauthn_tx, handlers, Arc::clone(focus)))
    } else {
        None
    };
    if webauthn_listener.is_some() {
        log("WebAuthn: security key redirection enabled for this session");
    }
    // Card reader redirection: the channels are created only for hosts with the setting enabled and
    // only where there is a card service (Windows). Without them the session works as before.
    let (scard_tx, scard_rx) = mpsc::channel::<scard::Answer>();
    let smartcard = match params.smartcard {
        CardRedirect::Off => None,
        mode => {
            let neutral = mode == CardRedirect::Neutral;
            let channels = smartcard_channels(neutral, scard_tx, Arc::clone(focus));
            if channels.is_some() {
                log(format!(
                    "cards: reader redirection enabled for this session ({})",
                    if neutral {
                        "names neutral, OTP bridge to the key's HID interface"
                    } else {
                        "names real"
                    }
                ));
            } else {
                emit(&FromWorker::Notice {
                    message: lang::pick(
                        "Smart card reader redirection works only in the application on Windows.",
                        "Przekierowanie czytników kart działa tylko w aplikacji na Windows.",
                    )
                    .into(),
                });
            }
            channels
        }
    };
    // The sound of the session: played on the default output device when the host has it on;
    // with card readers and the sound off the channel stays, reporting no format.
    let sound = if params.audio {
        log("sound: playback of the session sound enabled");
        Some(sound::Sound::playing())
    } else {
        smartcard.as_ref().map(|_| sound::Sound::silent())
    };
    let dynamic = dynamic_channels(&params, webauthn_listener, video);
    let devices = Devices {
        cards: smartcard,
        sound,
    };
    let (result, mut framed) = connect(&config, &params, auth, rx, clip_tx, dynamic, devices)
        .context(lang::pick("connecting", "połączenie"))?;
    set_polling(&mut framed)?;

    let factory =
        ConnectionActivationFactory::new(config, result.io_channel_id, result.user_channel_id);
    let (w, h) = validate_desktop_size(result.desktop_size.width, result.desktop_size.height)?;
    let mut image = DecodedImage::new(PixelFormat::RgbA32, w, h);
    let clipboard_channel = result
        .static_channels
        .get_channel_id_by_type::<clip::ClipChannel>();
    let message_channel = result.message_channel_id;
    let mut link = Link::new(framed, clipboard_channel);
    let mut stage = ActiveStageBuilder {
        static_channels: result.static_channels,
        user_channel_id: result.user_channel_id,
        io_channel_id: result.io_channel_id,
        message_channel_id: result.message_channel_id,
        share_id: result.share_id,
        compression_type: result.compression_type,
        enable_server_pointer: result.enable_server_pointer,
        pointer_software_rendering: result.pointer_software_rendering,
    }
    .build();
    emit(&FromWorker::Connected {
        width: w,
        height: h,
    });

    let mut input = Database::new();
    let mut dirty = Dirty::new(w, h);
    // The last pointer state waits here for the image flush (`flush_all`), and `PointerState` sends
    // it at most once per `POINTER_GAP`, so shapes need no flow control: the server cannot force
    // more than one pointer frame per this gap, even though `flush_all` runs as often as every
    // `POLL`.
    let mut pointer = PointerState::new();
    // Whether the library should decode pointer shapes. After the first shape decoding error we
    // turn them off until the end of the session (also after a reactivation), and the local cursor
    // stays the default one.
    let mut pointer_shapes = result.enable_server_pointer;
    let software_pointer = result.pointer_software_rendering;
    let mut share_id = result.share_id;
    let mut redraw = Redraw {
        refresh_rect: result.refresh_rect_support,
        suppress_output: result.suppress_output_support,
    };
    let mut last_flush = Instant::now();
    // Moment of the last received PDU: the image goes right away only after a silence longer than
    // `POLL`.
    let mut last_data = Instant::now();
    // Moment of the last event of any kind, for the pause of the loop (`CALM_AFTER`).
    let mut last_event = Instant::now();
    // Consecutive reads ended with `WSA_IO_PENDING` (see `is_pending_read`).
    let mut pending_reads = 0u32;
    let mut resize = PendingResize::default();
    let mut last_key_request: Option<Instant> = None;
    // The view is hidden: the server is asked to stop sending the image.
    let mut hidden = false;
    let mut scale = params_scale;
    video.set_desktop(u32::from(w), u32::from(h));
    loop {
        memlimit::check_soft()?;
        loop {
            let command = rx.try_recv();
            if command.is_ok() {
                last_event = Instant::now();
            }
            match command {
                Ok(ToWorker::Close) | Err(TryRecvError::Disconnected) => {
                    if let Ok(outs) = stage.graceful_shutdown() {
                        for o in outs {
                            if let ActiveStageOutput::ResponseFrame(f) = o {
                                let _ = link.send(&f);
                            }
                        }
                    }
                    link.drain(LAST_FRAMES);
                    return Ok(Ended::new(|| {
                        lang::pick("closed by the user", "zamknięto przez użytkownika").into()
                    }));
                }
                Ok(ToWorker::Resize {
                    width,
                    height,
                    scale: percent,
                }) => {
                    scale = u32::from(percent);
                    // The width must be even and fit in 200..=8192.
                    let (w, h) = (
                        u32::from(width.clamp(200, 8192) & !1),
                        u32::from(height.clamp(200, 8192)),
                    );
                    // It is sent below, when the channel is ready.
                    resize.request(w, h);
                }
                // The interface lost its image (a lost WebGL context): the process holds the whole
                // desktop, so it sends it again itself, without a request to the server (which may
                // not accept one).
                Ok(ToWorker::Refresh) => {
                    if image.width() > 0 && image.height() > 0 {
                        dirty.add(0, 0, image.width() - 1, image.height() - 1);
                    }
                    log("image: the interface lost its image, sending the whole desktop again");
                }
                Ok(ToWorker::Visible { visible }) => {
                    if hidden == visible {
                        hidden = !visible;
                        suppress_output(&stage, &image, redraw, hidden, &mut link)?;
                    }
                }
                Ok(ToWorker::Locks { caps, num, scroll }) => {
                    let event = ironrdp_input::synchronize_event(scroll, num, caps, false);
                    let outs = stage.process_fastpath_input(&mut image, &[event])?;
                    handle(outs, &mut link, &mut dirty, &mut pointer)?;
                }
                Ok(cmd) => {
                    if clip.on_command(&cmd, &mut stage, &mut |b| link.send(b))? {
                        continue;
                    }
                    let ops = operations_for(&cmd);
                    if !ops.is_empty() {
                        let events = input.apply(ops);
                        let outs = stage.process_fastpath_input(&mut image, &events)?;
                        handle(outs, &mut link, &mut dirty, &mut pointer)?;
                    }
                }
                Err(TryRecvError::Empty) => break,
            }
        }

        // WebAuthn responses ready after a while: the user answered in the system window.
        while let Ok(reply) = webauthn_rx.try_recv() {
            match webauthn::encode_reply(reply) {
                Ok(Some(messages)) => match stage.encode_dvc_messages(messages) {
                    Ok(frame) => link.send(&frame).context(lang::pick(
                        "sending the WebAuthn response",
                        "wysyłka odpowiedzi WebAuthn",
                    ))?,
                    Err(e) => log(format!("WebAuthn: could not encode the response: {e}")),
                },
                Ok(None) => {}
                Err(e) => log(format!("WebAuthn: could not encode the response: {e}")),
            }
        }

        // Card service responses ready after a while (the card answered or someone touched the
        // key). Each goes separately: an encoding error of one goes to the log and does not take
        // the others with it.
        while let Ok(answer) = scard_rx.try_recv() {
            let Some(message) = answer.into_message() else {
                continue;
            };
            let messages = SvcProcessorMessages::<scard::Channel>::new(vec![message]);
            match stage.process_svc_processor_messages(messages) {
                Ok(frame) => link.send(&frame).context(lang::pick(
                    "sending the smart card reader response",
                    "wysyłka odpowiedzi czytnika kart",
                ))?,
                Err(e) => log(format!("cards: could not encode the response: {e}")),
            }
        }

        if let Some((w, h)) = resize.ready(display_control_ready(&mut stage)) {
            match stage.encode_resize(w, h, Some(scale), None) {
                Some(Ok(frame)) => link.send(&frame).context(lang::pick(
                    "writing the resize request",
                    "zapis zmiany rozmiaru",
                ))?,
                _ => resize.refused = true,
            }
        }
        // We report the lack of support once per session, so that the window does not flood with
        // notifications on every resize.
        if resize.report_refusal() {
            emit(&FromWorker::Notice {
                message: lang::pick("The server does not support changing the resolution during a session. The desktop stays at the size from the moment of connecting.", "Serwer nie obsługuje zmiany rozdzielczości w trakcie sesji. Pulpit zostaje w rozmiarze z chwili połączenia.").into(),
            });
        }

        while !link.congested()
            && let Ok(ev) = clip_rx.try_recv()
        {
            clip.on_event(ev, &mut stage, &mut |b| link.send(b))?;
        }
        clip.tick(&mut stage, &mut |b| link.send(b))?;
        link.pump()
            .context(lang::pick("clipboard: write", "schowek: zapis"))?;

        // An H.264 decoder waits for a key frame (it was replaced, failed or started in the middle
        // of a stream): the server is asked for a new stream, at most once per `KEY_FRAME_GAP`. The
        // wish stays until the gap has passed, because on a still desktop no other picture repeats
        // it.
        if last_key_request.is_none_or(|t| t.elapsed() >= KEY_FRAME_GAP) && video.take_key_frame() {
            last_key_request = Some(Instant::now());
            request_key_frame(&mut stage, &image, redraw, hidden, &mut link)?;
        }

        match link.read_pdu() {
            Ok((action, payload, received_at)) => {
                pending_reads = 0;
                last_data = Instant::now();
                last_event = last_data;
                let size_before = (image.width(), image.height());
                let outs = match stage.process(&mut image, action, &payload, received_at) {
                    Ok(outs) => outs,
                    // A faulty pointer shape (e.g. 8 bpp, a mask that does not match the
                    // dimensions) must not end the session: we switch to the mode without shapes
                    // and retry the same PDU once. Recognized by the kind of the error source,
                    // other session errors go on.
                    Err(e) if pointer_shapes && is_pointer_decode_error(&e) => {
                        pointer_shapes = false;
                        stage.set_fastpath_processor(fast_path_processor(
                            factory.io_channel_id(),
                            factory.user_channel_id(),
                            share_id,
                            false,
                            software_pointer,
                        ));
                        stage.set_enable_server_pointer(false);
                        pointer.set(PointerShape::Default);
                        log(
                            "pointer: could not decode the shape, shapes turned off until the end of the session",
                        );
                        stage.process(&mut image, action, &payload, received_at)?
                    }
                    Err(e) => return Err(e.into()),
                };
                // The graphics pipeline changes the desktop size without a reactivation (Reset
                // Graphics, e.g. after a resize through Display Control): the library has already
                // resized the image.
                if (image.width(), image.height()) != size_before {
                    let (w, h) = validate_desktop_size(image.width(), image.height())?;
                    video.set_desktop(u32::from(w), u32::from(h));
                    dirty = Dirty::new(w, h);
                    dirty.add(0, 0, w - 1, h - 1);
                    emit(&FromWorker::Resized {
                        width: w,
                        height: h,
                    });
                }
                // The exact changed areas: `GraphicsUpdate` of the graphics pipeline is their union,
                // which for two small changes in opposite corners is the whole screen.
                for r in stage.take_damage_regions() {
                    dirty.add(r.left, r.top, r.right, r.bottom);
                }
                let mut reactivate_needed = false;
                for o in outs {
                    match o {
                        ActiveStageOutput::DeactivateAll => reactivate_needed = true,
                        ActiveStageOutput::GraphicsUpdate(_) => {}
                        ActiveStageOutput::Terminate(reason) => {
                            flush_all(&image, &mut dirty, &mut pointer);
                            return Ok(ended_by_server(&reason, stage.take_server_error_info()));
                        }
                        other => {
                            if let Some(reason) =
                                handle_one(other, &mut link, &mut dirty, &mut pointer)?
                            {
                                flush_all(&image, &mut dirty, &mut pointer);
                                return Ok(reason);
                            }
                        }
                    }
                }
                // The library rejects a faulty bitmap instead of ending the session and once per
                // activation reports that the image may be stale: we then ask the server to redraw
                // the desktop. On reactivation the request is unnecessary, because the image and
                // the processor are created from scratch.
                if stage.take_bitmap_recovery_request() && !reactivate_needed {
                    request_redraw(
                        &stage,
                        &image,
                        redraw,
                        hidden,
                        &mut link,
                        "rejected a faulty bitmap from the server",
                    )?;
                }
                report_video(video);
                if reactivate_needed {
                    let (w, h, new_share_id, new_redraw) = reactivate(
                        &mut link,
                        &factory,
                        message_channel,
                        &mut stage,
                        &mut image,
                        pointer_shapes,
                    )?;
                    share_id = new_share_id;
                    redraw = new_redraw;
                    log(format!("reactivation: desktop {w}x{h}"));
                    if hidden {
                        suppress_output(&stage, &image, redraw, true, &mut link)?;
                    }
                    // A new processor has an empty shape cache, so we do not know what cursor the
                    // server shows: until a new shape the local cursor is the default one.
                    pointer.set(PointerShape::Default);
                    video.set_desktop(u32::from(w), u32::from(h));
                    dirty = Dirty::new(w, h);
                    emit(&FromWorker::Resized {
                        width: w,
                        height: h,
                    });
                }
            }
            Err(e) if no_data_yet(&e, pending_reads) => {
                if is_pending_read(&e) {
                    pending_reads += 1;
                } else {
                    pending_reads = 0;
                }
                // The socket is non-blocking, so without a pause the loop would busy-wait. The
                // limit of `MAX_PENDING_READS` counts on the short one.
                let calm = pending_reads == 0
                    && last_event.elapsed() >= CALM_AFTER
                    && !link.waiting_to_send();
                std::thread::sleep(if calm { CALM_WAIT } else { IDLE_WAIT });
                if last_data.elapsed() >= POLL {
                    flush_all(&image, &mut dirty, &mut pointer);
                    last_flush = Instant::now();
                }
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                flush_all(&image, &mut dirty, &mut pointer);
                return Ok(Ended::new(|| {
                    lang::pick(
                        "the server closed the connection",
                        "serwer zamknął połączenie",
                    )
                    .into()
                }));
            }
            Err(e) if silent_server(&e) => {
                flush_all(&image, &mut dirty, &mut pointer);
                return Err(anyhow::Error::new(e).context(lang::pick(
                    "the connection was lost (the server does not answer)",
                    "połączenie zostało utracone (serwer nie odpowiada)",
                )));
            }
            Err(e) => {
                return Err(anyhow::Error::new(e)
                    .context(lang::pick("reading from the server", "odczyt z serwera")));
            }
        }
        if last_flush.elapsed() >= FLUSH_EVERY {
            flush_all(&image, &mut dirty, &mut pointer);
            last_flush = Instant::now();
        }
    }
}

/// Whether the server opened the Display Control channel and sent its capabilities. A resize
/// request sent earlier goes against MS-RDPEDISP (the client should wait for the server's
/// capabilities) and the server may ignore it, and the library does not check this itself.
fn display_control_ready(stage: &mut ActiveStage) -> bool {
    // `get_dvc` returns the channel only after the server opens it.
    stage
        .get_dvc::<DisplayControlClient>()
        .is_some_and(|dvc| dvc.processor().ready())
}

/// A resolution change request waiting for Display Control. The server opens the channel shortly
/// after connecting, and after `RESIZE_WAIT` the user hears that it does not support the change. A
/// slow server may still open it later (e.g. when the user signs in only then), so the request keeps
/// waiting and goes out at that moment.
#[derive(Default)]
struct PendingResize {
    /// The size and the moment of the request; a newer one replaces it.
    waiting: Option<(u32, u32, Instant)>,
    refused: bool,
    reported: bool,
}

impl PendingResize {
    fn request(&mut self, width: u32, height: u32) {
        self.waiting = Some((width, height, Instant::now()));
    }

    /// The size to send now, when the channel is `ready`.
    fn ready(&mut self, ready: bool) -> Option<(u32, u32)> {
        let (width, height, since) = self.waiting?;
        if !ready {
            self.refused |= since.elapsed() >= RESIZE_WAIT;
            return None;
        }
        self.waiting = None;
        Some((width, height))
    }

    /// Whether to tell the user now that the server does not change the resolution.
    fn report_refusal(&mut self) -> bool {
        self.refused && !std::mem::replace(&mut self.reported, true)
    }
}

/// The largest desktop side we accept from the server (an upper bound of sanity, not the Display
/// Control limit 200..8192 with which we limit the client's requests).
const MAX_DESKTOP_SIDE: u16 = 16384;
/// The largest desktop area in pixels (8192 x 8192, that is 256 MiB of RGBA image). During
/// reactivation and while sending strips the image is briefly in memory two or three times, and all
/// of it must stay under the soft threshold from `memlimit`.
const MAX_DESKTOP_PIXELS: u32 = 8192 * 8192;
const _: () = assert!(3 * (MAX_DESKTOP_PIXELS as usize) * 4 <= memlimit::SOFT_LIMIT);

/// The desktop size given by the server goes into the image buffer, so we reject zero and absurd
/// values before allocating.
fn validate_desktop_size(width: u16, height: u16) -> anyhow::Result<(u16, u16)> {
    let pixels = u32::from(width) * u32::from(height);
    if width == 0
        || height == 0
        || width > MAX_DESKTOP_SIDE
        || height > MAX_DESKTOP_SIDE
        || pixels > MAX_DESKTOP_PIXELS
    {
        bail!(
            "{}",
            lang::tr!(
                "the server gave an invalid desktop size: {width}x{height} (side at most {MAX_DESKTOP_SIDE}, area at most {MAX_DESKTOP_PIXELS} pixels)",
                "serwer podał nieprawidłowy rozmiar pulpitu: {width}x{height} (bok najwyżej {MAX_DESKTOP_SIDE}, pole najwyżej {MAX_DESKTOP_PIXELS} pikseli)"
            )
        );
    }
    Ok((width, height))
}

/// What to do with a packet of the I/O channel during a reactivation.
#[derive(Debug, PartialEq, Eq)]
enum IoPacket {
    /// A part of the sequence, or something only the sequence can judge.
    Step,
    /// The server deactivates the desktop again: the sequence starts from the beginning.
    Restart,
    /// Unrelated to the sequence; the session loop gets it afterwards.
    Keep,
    /// Drawing on the desktop that is just being replaced.
    Skip,
}

/// Sorts a packet of the I/O channel. `finalizing`: Demand Active has already come, so the packet
/// belongs to the new activation.
fn sort_io_packet(pdu: &[u8], finalizing: bool) -> IoPacket {
    let share = ironrdp_pdu::mcs::decode_send_data_indication(pdu).and_then(decode_share_control);
    match share.map(|share| share.pdu) {
        Ok(ShareControlPdu::ServerDeactivateAll(_)) => IoPacket::Restart,
        Ok(ShareControlPdu::Data(data)) => match data.share_data_pdu {
            ShareDataPdu::SaveSessionInfo(_)
            | ShareDataPdu::SetKeyboardIndicators(_)
            | ShareDataPdu::SetKeyboardImeStatus(_)
            | ShareDataPdu::PlaySound(_)
            | ShareDataPdu::ArcStatusPdu(_) => IoPacket::Keep,
            ShareDataPdu::Pointer(_) if finalizing => IoPacket::Keep,
            ShareDataPdu::Pointer(_) | ShareDataPdu::Update(_) => IoPacket::Skip,
            _ => IoPacket::Step,
        },
        _ => IoPacket::Step,
    }
}

/// The deactivation and reactivation sequence (MS-RDPBCGR 1.3.1.3): the server changes the desktop
/// parameters. The library takes every packet for a part of the sequence, but the server may still
/// send the data of other channels (sound) and measure the connection: a measurement is answered at
/// once, and the data waits in `link` until the new activation is complete. The I/O channel carries
/// packets from outside the sequence as well (`sort_io_packet`).
fn reactivate(
    link: &mut Link,
    factory: &ConnectionActivationFactory,
    message_channel: Option<u16>,
    stage: &mut ActiveStage,
    image: &mut DecodedImage,
    pointer_shapes: bool,
) -> anyhow::Result<(u16, u16, u32, Redraw)> {
    let started = Instant::now();
    set_blocking(&mut link.framed, CONNECT_TIMEOUT)?;
    let mut seq = factory.create();
    let mut buf = WriteBuf::new();
    let (desktop, share_id, server_pointer, software_pointer, chunk_size, redraw) = loop {
        let state = seq.connection_activation_state();
        if matches!(state, ConnectionActivationState::Redirected { .. }) {
            bail!(redirected());
        }
        let finalizing = matches!(
            state,
            ConnectionActivationState::ConnectionFinalization { .. }
        );
        if let ConnectionActivationState::Finalized {
            desktop_size,
            share_id,
            enable_server_pointer,
            pointer_software_rendering,
            static_channel_chunk_size,
            refresh_rect_support,
            suppress_output_support,
            ..
        } = state
        {
            break (
                desktop_size,
                share_id,
                enable_server_pointer,
                pointer_software_rendering,
                static_channel_chunk_size,
                Redraw {
                    refresh_rect: refresh_rect_support,
                    suppress_output: suppress_output_support,
                },
            );
        }
        buf.clear();
        let written = match seq.next_pdu_hint() {
            Some(hint) => {
                let pdu = link
                    .framed
                    .read_by_hint(hint)
                    .context(lang::pick("reactivation: read", "reaktywacja: odczyt"))?;
                let received_at = link.framed.last_read_at();
                let channel = link::received_channel(&pdu);
                let kept = if channel.is_none_or(|c| c == factory.io_channel_id()) {
                    match sort_io_packet(&pdu, finalizing) {
                        IoPacket::Step => None,
                        IoPacket::Restart => {
                            seq = factory.create();
                            Some(true)
                        }
                        IoPacket::Keep => Some(link.hold(&pdu)),
                        IoPacket::Skip => Some(true),
                    }
                } else if channel == message_channel {
                    let outs = stage.process(image, Action::X224, &pdu, received_at)?;
                    for out in outs {
                        if let ActiveStageOutput::ResponseFrame(frame) = out {
                            link.framed
                                .write_all(&frame)
                                .context(lang::pick("reactivation: write", "reaktywacja: zapis"))?;
                        }
                    }
                    Some(true)
                } else {
                    Some(link.hold(&pdu))
                };
                if let Some(kept) = kept {
                    if !kept || started.elapsed() > REACTIVATION_LIMIT {
                        bail!(lang::pick(
                            "reactivation: the server does not finish it",
                            "reaktywacja: serwer jej nie kończy",
                        ));
                    }
                    continue;
                }
                seq.step(&pdu, received_at, &mut buf).map_err(|e| {
                    anyhow!("{}", lang::tr!("reactivation: {e}", "reaktywacja: {e}"))
                })?
            }
            None => seq
                .step_no_input(&mut buf)
                .map_err(|e| anyhow!("{}", lang::tr!("reactivation: {e}", "reaktywacja: {e}")))?,
        };
        if let Some(n) = written.size() {
            link.framed
                .write_all(&buf[..n])
                .context(lang::pick("reactivation: write", "reaktywacja: zapis"))?;
        }
    };
    // `server_pointer` and `software_pointer` come from the configuration (`build_config`): the
    // pointer goes to the application, not into the image; a new processor starts with an empty
    // shape cache (the main loop then restores the default cursor). When the session has switched
    // to the mode without shapes (`pointer_shapes` false), a reactivation does not turn them back
    // on.
    let server_pointer = server_pointer && pointer_shapes;
    // A new fast-path processor, share identifier, pointer and static channel chunk size from the
    // new activation; `false` means a chunk size outside the allowed range.
    if !stage.reactivate(
        factory.io_channel_id(),
        factory.user_channel_id(),
        share_id,
        server_pointer,
        software_pointer,
        chunk_size,
    ) {
        bail!(
            "{}",
            lang::tr!(
                "reactivation: the server gave an invalid channel chunk size ({chunk_size})",
                "reaktywacja: serwer podał nieprawidłowy rozmiar porcji kanałów ({chunk_size})"
            )
        );
    }
    let (w, h) = validate_desktop_size(desktop.width, desktop.height)?;
    *image = DecodedImage::new(PixelFormat::RgbA32, w, h);
    set_polling(&mut link.framed)?;
    Ok((w, h, share_id, redraw))
}

/// Which desktop redraw requests the server accepts (capabilities from the current activation).
#[derive(Clone, Copy)]
struct Redraw {
    refresh_rect: bool,
    suppress_output: bool,
}

/// Tells the server that the view is hidden (`hidden`), so that it stops sending the image, or shown
/// again, after which it draws the whole desktop. A server without support for it keeps sending.
fn suppress_output(
    stage: &ActiveStage,
    image: &DecodedImage,
    redraw: Redraw,
    hidden: bool,
    link: &mut Link,
) -> anyhow::Result<()> {
    if !redraw.suppress_output {
        return Ok(());
    }
    let resume = (!hidden).then(|| (image.width(), image.height()));
    let frame = stage.encode_suppress_output(resume)?;
    link.send(&frame).context(lang::pick(
        "writing the image pause request",
        "zapis prośby o wstrzymanie obrazu",
    ))
}

/// Asks the server to redraw the whole desktop, after a faulty bitmap was rejected or after an
/// H.264 decoder was replaced (`reason` for the log). The library chooses a PDU the server allows
/// (suppressing and resuming the output, or Refresh Rect); when the server accepts none, a log
/// entry remains. In a hidden view (`hidden`) nothing is asked for: the request would resume the
/// image, and the server draws the whole desktop anyway when the view is shown.
fn request_redraw(
    stage: &ActiveStage,
    image: &DecodedImage,
    redraw: Redraw,
    hidden: bool,
    link: &mut Link,
    reason: &str,
) -> anyhow::Result<()> {
    if hidden && redraw.suppress_output {
        return Ok(());
    }
    let frames = stage.request_full_redraw(
        image.width(),
        image.height(),
        redraw.refresh_rect,
        redraw.suppress_output,
    )?;
    log(if frames.is_empty() {
        format!("image: {reason}; the server does not accept a refresh request")
    } else {
        format!("image: {reason}, asking the server to draw the desktop again")
    });
    for frame in frames {
        link.send(&frame).context(lang::pick(
            "writing the image refresh request",
            "zapis prośby o odświeżenie obrazu",
        ))?;
    }
    Ok(())
}

/// Shortest gap between two requests for an H.264 key frame.
const KEY_FRAME_GAP: Duration = Duration::from_secs(2);

/// Asks the server for a new H.264 stream, which starts with a key frame. The graphics pipeline
/// resets itself (a capability exchange again, allowed from version 10.3: the server then creates
/// the surfaces anew and every stream starts from scratch); an older version or a pipeline that is
/// not active gets an ordinary desktop redraw request.
fn request_key_frame(
    stage: &mut ActiveStage,
    image: &DecodedImage,
    redraw: Redraw,
    hidden: bool,
    link: &mut Link,
) -> anyhow::Result<()> {
    let reset = stage
        .get_dvc_mut::<GraphicsPipelineClient>()
        .and_then(|mut gfx| {
            let channel = gfx.channel_id();
            gfx.processor_mut()
                .request_protocol_reset()
                .map(|pdu| (channel, pdu))
        });
    let Some((channel, pdu)) = reset else {
        return request_redraw(
            stage,
            image,
            redraw,
            hidden,
            link,
            "an H.264 decoder waits for a key frame",
        );
    };
    let messages = ironrdp_dvc::encode_dvc_messages(
        channel,
        vec![Box::new(pdu)],
        ironrdp_svc::ChannelFlags::empty(),
    )
    .map_err(|e| anyhow!("{e}"))?;
    let frame = stage.encode_dvc_messages(messages)?;
    log("image: an H.264 decoder waits for a key frame, resetting the graphics pipeline");
    link.send(&frame).context(lang::pick(
        "writing the graphics pipeline reset",
        "zapis resetu potoku graficznego",
    ))
}

/// Dynamic channels of the session. Display Control allows changing the desktop size without
/// reconnecting. The graphics pipeline (EGFX) gets the H.264 decoders: hardware first, then
/// software; without any the pipeline advertises no H.264 and the server picks other codecs.
fn dynamic_channels(
    p: &ConnectParams,
    webauthn: Option<webauthn::Listener>,
    video: &h264::Shared,
) -> DrdynvcClient {
    let events = || {
        Box::new(GfxEvents {
            video: video.clone(),
        })
    };
    let gfx = match h264::pipeline_decoders(p.hardware_decoding, video) {
        Some((first, factory)) => {
            GraphicsPipelineClient::new(events(), Some(first)).with_h264_decoder_factory(factory)
        }
        None => GraphicsPipelineClient::new(events(), None),
    };
    let mut dynamic = DrdynvcClient::new()
        .with_dynamic_channel(DisplayControlClient::new(|_| Ok(Vec::new())))
        .with_dynamic_channel(gfx);
    if let Some(listener) = webauthn {
        dynamic = dynamic.with_listener(listener);
    }
    dynamic
}

/// Events of the graphics pipeline. The image is composited by `ActiveStage` itself (it drains the
/// pipeline after every PDU); the events only go to the diagnostic log. The entries go through
/// `video` like those of the H.264 decoders, so that both keep their order in the log.
struct GfxEvents {
    video: h264::Shared,
}

impl GraphicsPipelineHandler for GfxEvents {
    fn on_capabilities_confirmed(&mut self, caps: &CapabilitySet) {
        self.video
            .log(format!("graphics pipeline: the server confirmed {caps:?}"));
    }

    fn on_reset_graphics(&mut self, width: u32, height: u32) {
        self.video.log(format!(
            "graphics pipeline: Reset Graphics, output {width}x{height}"
        ));
        // The H.264 pictures that follow in the same PDU already have the new size, and the main
        // loop updates the limit only after the whole PDU. A size the main loop would reject ends
        // the session there, so here it only does not raise the limit.
        if let (Ok(w), Ok(h)) = (u16::try_from(width), u16::try_from(height))
            && validate_desktop_size(w, h).is_ok()
        {
            self.video.set_desktop(width, height);
        }
    }

    fn on_reset_graphics_rejected(&mut self, width: u32, height: u32) {
        self.video.log(format!(
            "graphics pipeline: rejected an output size of {width}x{height}"
        ));
    }

    fn on_surface_created(&mut self, surface: &Surface) {
        self.video.log(format!(
            "graphics pipeline: surface {} created ({}x{})",
            surface.id, surface.width, surface.height
        ));
    }

    fn on_surface_deleted(&mut self, surface_id: u16) {
        self.video
            .log(format!("graphics pipeline: surface {surface_id} deleted"));
    }

    // Called for every painted update (H.264 too), so it only counts; the first picture of each
    // codec goes to the log.
    fn on_bitmap_updated(&mut self, update: &BitmapUpdate) {
        self.video
            .codec_used(codec_name(update.codec_id), update.width, update.height);
    }
}

fn codec_name(codec: Codec1Type) -> &'static str {
    match codec {
        Codec1Type::Uncompressed => "uncompressed or RemoteFX Progressive",
        Codec1Type::RemoteFx => "RemoteFX",
        Codec1Type::ClearCodec => "ClearCodec",
        Codec1Type::Planar => "Planar",
        Codec1Type::Avc420 => "AVC420",
        Codec1Type::Alpha => "Alpha",
        Codec1Type::Avc444 => "AVC444",
        Codec1Type::Avc444v2 => "AVC444v2",
    }
}

/// Passes on what the H.264 decoders reported: log entries and the decoder in use (once per
/// change, for the session bar).
fn report_video(video: &h264::Shared) {
    for entry in video.take_log() {
        log(entry);
    }
    if let Some((decoder, hardware)) = video.take_report() {
        emit(&FromWorker::Video { decoder, hardware });
    }
}

/// Fast-path processor. The decompressor belongs to `ActiveStage`, not to the processor, so
/// rebuilding the processor during a session does not lose its state (we do not negotiate
/// compression anyway, see `performance_flags`). Besides ordinary bitmaps the server may send the
/// image with the RemoteFX codec (see `bitmap` in `build_config`), which the same processor
/// decodes.
fn fast_path_processor(
    io_channel_id: u16,
    user_channel_id: u16,
    share_id: u32,
    enable_server_pointer: bool,
    pointer_software_rendering: bool,
) -> fast_path::Processor {
    fast_path::ProcessorBuilder {
        io_channel_id,
        user_channel_id,
        share_id,
        enable_server_pointer,
        pointer_software_rendering,
    }
    .build()
}

fn handle(
    outs: Vec<ActiveStageOutput>,
    link: &mut Link,
    dirty: &mut Dirty,
    pointer: &mut PointerState,
) -> anyhow::Result<()> {
    for o in outs {
        handle_one(o, link, dirty, pointer)?;
    }
    Ok(())
}

/// Returns the reason the session ended, if the server closed it.
fn handle_one(
    out: ActiveStageOutput,
    link: &mut Link,
    dirty: &mut Dirty,
    pointer: &mut PointerState,
) -> anyhow::Result<Option<Ended>> {
    match out {
        ActiveStageOutput::ResponseFrame(frame) => link
            .send(&frame)
            .context(lang::pick("writing the response", "zapis odpowiedzi"))?,
        ActiveStageOutput::GraphicsUpdate(r) => dirty.add(r.left, r.top, r.right, r.bottom),
        // We only remember the pointer; the last state goes to the application with the image
        // flush.
        ActiveStageOutput::PointerBitmap(p) => pointer.set(PointerShape::Bitmap(p)),
        ActiveStageOutput::PointerDefault => pointer.set(PointerShape::Default),
        ActiveStageOutput::PointerHidden => pointer.set(PointerShape::Hidden),
        // We do not apply the pointer position from the server: the local cursor follows the user's
        // mouse, and the server sends the position back only as an echo of our moves (moving the
        // cursor at the server's request would give jumps and lag).
        ActiveStageOutput::PointerPosition { .. } => {}
        ActiveStageOutput::Terminate(reason) => return Ok(Some(ended_by_server(&reason, None))),
        // The server now waits for a disconnect and a new connection to another target; we do not
        // support that.
        ActiveStageOutput::ServerRedirection(_) => {
            return Ok(Some(Ended::new(|| redirected().into())));
        }
        _ => {}
    }
    Ok(None)
}

/// The server sends the session to another host; it may do so in a session, while connecting and
/// during a reactivation.
fn redirected() -> &'static str {
    lang::pick(
        "the server redirected the session to another host (redirections are not supported)",
        "serwer przekierował sesję na inny host (przekierowania nie są obsługiwane)",
    )
}

/// The end of the session by the server: the usual reasons in the language of the session, the
/// other ones as the library describes them. The log gets the description of the library.
fn ended_by_server(reason: &GracefulDisconnectReason, info: Option<ErrorInfo>) -> Ended {
    use ProtocolIndependentCode as Code;
    // "No error" only clears an earlier report.
    let info = info.filter(|info| *info != ErrorInfo::ProtocolIndependentCode(Code::None));
    let known = match (info, reason) {
        (Some(ErrorInfo::ProtocolIndependentCode(code)), _) => match code {
            Code::RpcInitiatedDisconnect => Some(lang::pick(
                "an administrator disconnected it",
                "rozłączył ją administrator",
            )),
            Code::RpcInitiatedLogoff => Some(lang::pick(
                "an administrator signed the user out",
                "administrator wylogował użytkownika",
            )),
            Code::IdleTimeout => Some(lang::pick(
                "the time limit of an idle session is up",
                "upłynął limit czasu bezczynności",
            )),
            Code::LogonTimeout => Some(lang::pick(
                "the time limit of a session is up",
                "upłynął limit czasu sesji",
            )),
            Code::DisconnectedByOtherconnection => Some(lang::pick(
                "another connection took it over",
                "przejęło ją inne połączenie",
            )),
            Code::ServerDeniedConnection => Some(lang::pick(
                "the server denied the connection",
                "serwer odmówił połączenia",
            )),
            Code::ServerInsufficientPrivileges => Some(lang::pick(
                "the user has no right to sign in remotely",
                "użytkownik nie ma prawa logować się zdalnie",
            )),
            Code::RpcInitiatedDisconnectByuser => Some(lang::pick(
                "the user disconnected it",
                "rozłączył ją użytkownik",
            )),
            Code::LogoffByUser => Some(lang::pick(
                "the user signed out",
                "użytkownik się wylogował",
            )),
            Code::ServerShutdown => Some(lang::pick(
                "the server is shutting down",
                "serwer jest wyłączany",
            )),
            Code::ServerReboot => Some(lang::pick(
                "the server is restarting",
                "serwer uruchamia się ponownie",
            )),
            Code::SessionLocked => Some(lang::pick("it was locked", "została zablokowana")),
            _ => None,
        },
        (_, GracefulDisconnectReason::ServerInitiated) => Some(""),
        (_, GracefulDisconnectReason::UserInitiated) => Some(lang::pick(
            "the user disconnected it",
            "rozłączył ją użytkownik",
        )),
        _ => None,
    };
    let described = reason.to_string();
    // The library puts the group of the code in front: "[Protocol independent error] ...".
    let what = known.unwrap_or_else(|| match described.split_once(']') {
        Some((group, rest)) if group.starts_with('[') => rest.trim_start_matches(':').trim(),
        _ => &described,
    });
    let ended = lang::pick("the server ended the session", "serwer zakończył sesję");
    Ended {
        text: if what.is_empty() {
            ended.to_owned()
        } else {
            format!("{ended}: {what}")
        },
        log: format!("the server ended the session: {described}"),
    }
}

/// Turns a pointer bitmap from the library into a protocol frame. The library does not check the
/// dimensions (see `MAX_POINTER_SIDE`), so the check is here; we clamp the hotspot to the bitmap.
fn pointer_frame(p: &DecodedPointer) -> Option<Pointer> {
    let frame = Pointer {
        width: p.width,
        height: p.height,
        hot_x: p.hotspot_x.min(p.width.saturating_sub(1)),
        hot_y: p.hotspot_y.min(p.height.saturating_sub(1)),
        rgba: p.bitmap_data.clone(),
    };
    frame.is_valid().then_some(frame)
}

/// Pointer state reported by the server. We compare shapes by `Arc` identity (a shape from the
/// library's cache is the same `Arc`), so the comparison is cheap.
#[derive(Clone)]
enum PointerShape {
    Default,
    Hidden,
    Bitmap(Arc<DecodedPointer>),
}

impl PartialEq for PointerShape {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Default, Self::Default) | (Self::Hidden, Self::Hidden) => true,
            (Self::Bitmap(a), Self::Bitmap(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

/// What to send to the application.
enum PointerOut {
    Default,
    Hidden,
    Frame(Pointer),
}

/// The shortest gap between sending pointer states to the application (at most 20 changes per
/// second).
const POINTER_GAP: Duration = Duration::from_millis(50);

/// Remembers only the last pointer state and the last one sent. A hostile server can force big
/// frames with PDUs of a few bytes (a shape from the cache, e.g. two indexes alternately), and the
/// pointer is not subject to flow control, so it is sent at most once per image flush and at most
/// once per `POINTER_GAP`: `flush_all` runs after every silence longer than `POLL`, so the image
/// flush condition alone would allow about 200 frames per second. A state changed within a shorter
/// gap waits for the next send, and the final state counts. This also skips the `PointerHidden`
/// that the library reports right before a shape from the cache (an intermediate step): the cursor
/// does not blink.
struct PointerState {
    wanted: Option<PointerShape>,
    sent: Option<PointerShape>,
    /// Moment of the last send.
    sent_at: Option<Instant>,
}

impl PointerState {
    fn new() -> Self {
        Self {
            wanted: None,
            sent: None,
            sent_at: None,
        }
    }

    fn set(&mut self, shape: PointerShape) {
        // A shape with a zero side is a hidden cursor (see `pointer_out`); reduced to `Hidden` it
        // is not sent again when the cursor is already hidden.
        self.wanted = Some(match shape {
            PointerShape::Bitmap(p) if p.width == 0 || p.height == 0 => PointerShape::Hidden,
            other => other,
        });
    }

    /// The state to send at the moment `now`, if it differs from the last one sent and at least
    /// `POINTER_GAP` has passed since the previous send (otherwise the state waits for the next
    /// call).
    fn take_due(&mut self, now: Instant) -> Option<PointerOut> {
        if self.sent.is_some() && self.sent == self.wanted {
            self.wanted = None;
            return None;
        }
        if self
            .sent_at
            .is_some_and(|at| now.saturating_duration_since(at) < POINTER_GAP)
        {
            return None;
        }
        let wanted = self.wanted.take()?;
        let out = match &wanted {
            PointerShape::Default => PointerOut::Default,
            PointerShape::Hidden => PointerOut::Hidden,
            PointerShape::Bitmap(p) => pointer_out(p),
        };
        self.sent = Some(wanted);
        self.sent_at = Some(now);
        Some(out)
    }
}

/// A shape with a zero side is an invisible cursor in IronRDP; a shape we cannot pass on safely
/// (over the limit, length not matching the dimensions) is replaced with the default cursor instead
/// of breaking the session.
fn pointer_out(p: &DecodedPointer) -> PointerOut {
    if p.width == 0 || p.height == 0 {
        return PointerOut::Hidden;
    }
    pointer_frame(p).map_or(PointerOut::Default, PointerOut::Frame)
}

/// Sends the last pointer state to the application if it changed.
fn flush_pointer(pointer: &mut PointerState) {
    match pointer.take_due(Instant::now()) {
        Some(PointerOut::Default) => emit(&FromWorker::PointerDefault),
        Some(PointerOut::Hidden) => emit(&FromWorker::PointerHidden),
        Some(PointerOut::Frame(frame)) => emit_pointer(&frame),
        None => {}
    }
}

fn flush_all(image: &DecodedImage, dirty: &mut Dirty, pointer: &mut PointerState) {
    flush(image, dirty);
    flush_pointer(pointer);
}

/// Whether a PDU processing error comes from decoding a pointer shape. The library then wraps
/// `PointerError` as the source of the session error (`SessionError::custom` in
/// `process_pointer_update`), so we recognize it by the type of the source, not by the message
/// text.
fn is_pointer_decode_error(e: &SessionError) -> bool {
    std::error::Error::source(e).is_some_and(|s| s.is::<PointerError>())
}

fn operations_for(cmd: &ToWorker) -> Vec<Operation> {
    let button = |b: u8| match b {
        0 => Some(MouseButton::Left),
        1 => Some(MouseButton::Middle),
        2 => Some(MouseButton::Right),
        3 => Some(MouseButton::X1),
        4 => Some(MouseButton::X2),
        _ => None,
    };
    match *cmd {
        ToWorker::MouseMove { x, y } => vec![Operation::MouseMove(MousePosition { x, y })],
        ToWorker::MouseButton { button: b, down } => button(b)
            .map(|b| {
                vec![if down {
                    Operation::MouseButtonPressed(b)
                } else {
                    Operation::MouseButtonReleased(b)
                }]
            })
            .unwrap_or_default(),
        ToWorker::Wheel { vertical, delta } => {
            vec![Operation::WheelRotations(WheelRotations {
                is_vertical: vertical,
                rotation_units: delta,
            })]
        }
        ToWorker::Key {
            scancode,
            extended,
            down,
        } => {
            let sc = Scancode::from_u8(extended, scancode);
            vec![if down {
                Operation::KeyPressed(sc)
            } else {
                Operation::KeyReleased(sc)
            }]
        }
        ToWorker::CtrlAltDel => {
            let (ctrl, alt, del) = (
                Scancode::from_u8(false, 0x1d),
                Scancode::from_u8(false, 0x38),
                Scancode::from_u8(true, 0x53),
            );
            vec![
                Operation::KeyPressed(ctrl),
                Operation::KeyPressed(alt),
                Operation::KeyPressed(del),
                Operation::KeyReleased(del),
                Operation::KeyReleased(alt),
                Operation::KeyReleased(ctrl),
            ]
        }
        _ => Vec::new(),
    }
}

/// A rectangle `(left, top, right, bottom)`, coordinates inclusive.
type Rect = (u16, u16, u16, u16);

/// The most separate change rectangles until the next image flush.
const MAX_DIRTY_RECTS: usize = 16;
/// Merging two rectangles pays off when it adds at most this many unneeded pixels...
const MERGE_FREE_WASTE: u64 = 64;
/// ...or when the unneeded pixels are at most 1/8 of the pixels actually changed in both.
const MERGE_WASTE_DIVISOR: u64 = 8;

fn rect_area((l, t, r, b): Rect) -> u64 {
    u64::from(r - l + 1) * u64::from(b - t + 1)
}

fn rect_union(a: Rect, b: Rect) -> Rect {
    (a.0.min(b.0), a.1.min(b.1), a.2.max(b.2), a.3.max(b.3))
}

fn rect_overlap_area(a: Rect, b: Rect) -> u64 {
    let (l, t, r, bt) = (a.0.max(b.0), a.1.max(b.1), a.2.min(b.2), a.3.min(b.3));
    if l > r || t > bt {
        0
    } else {
        rect_area((l, t, r, bt))
    }
}

/// The pixels a merge adds beyond the actually changed ones, and the number actually changed.
fn merge_cost(a: Rect, b: Rect) -> (u64, u64) {
    let covered = rect_area(a) + rect_area(b) - rect_overlap_area(a, b);
    (rect_area(rect_union(a, b)) - covered, covered)
}

/// A bounded list of the rectangles changed since the last image flush (coordinates inclusive,
/// clipped to the image). Two small changes in opposite corners stay two rectangles, not one
/// covering the whole screen; rectangles whose merge wastes almost nothing (touching, overlapping,
/// contained) are merged. Once `MAX_DIRTY_RECTS` is exceeded the pairs that waste the least are
/// merged until the list fits (in the last resort one covering rectangle remains).
struct Dirty {
    width: u16,
    height: u16,
    rects: Vec<Rect>,
}

impl Dirty {
    fn new(width: u16, height: u16) -> Self {
        Self {
            width,
            height,
            rects: Vec::new(),
        }
    }

    fn add(&mut self, l: u16, t: u16, r: u16, b: u16) {
        if self.width == 0 || self.height == 0 {
            return;
        }
        let (r, b) = (r.min(self.width - 1), b.min(self.height - 1));
        if l > r || t > b {
            return;
        }
        self.rects.push((l, t, r, b));
        // We merge until it settles: a merged rectangle is sometimes bigger and may now match
        // others.
        'again: loop {
            for i in 0..self.rects.len() {
                for j in i + 1..self.rects.len() {
                    let (waste, covered) = merge_cost(self.rects[i], self.rects[j]);
                    if waste <= MERGE_FREE_WASTE || waste * MERGE_WASTE_DIVISOR <= covered {
                        self.merge(i, j);
                        continue 'again;
                    }
                }
            }
            break;
        }
        while self.rects.len() > MAX_DIRTY_RECTS {
            let mut best = (u64::MAX, 0, 1);
            for i in 0..self.rects.len() {
                for j in i + 1..self.rects.len() {
                    let (waste, _) = merge_cost(self.rects[i], self.rects[j]);
                    if waste < best.0 {
                        best = (waste, i, j);
                    }
                }
            }
            self.merge(best.1, best.2);
        }
    }

    /// Merges rectangle `j` into `i` (it must be `i < j`).
    fn merge(&mut self, i: usize, j: usize) {
        let removed = self.rects.remove(j);
        self.rects[i] = rect_union(self.rects[i], removed);
    }

    /// Hands over the collected rectangles and starts from zero.
    fn take(&mut self) -> Vec<Rect> {
        std::mem::take(&mut self.rects)
    }
}

/// The biggest piece of the image in one frame. It must be below `MAX_FRAME`: bigger frames were
/// silently rejected and big desktops (from about 4K) stopped refreshing. Smaller strips also reach
/// the interface faster.
const STRIP_BYTES: usize = 16 * 1024 * 1024;
const _: () = assert!(STRIP_BYTES < rdp_proto::MAX_FRAME);

/// Size of the writes of the image to the pipe (the capacity of a pipe on Linux).
const PIPE_WRITE: usize = 64 * 1024;

fn flush(image: &DecodedImage, dirty: &mut Dirty) {
    let stride = usize::from(image.width()) * 4;
    for rect in dirty.take() {
        let areas = strips(image.width(), image.height(), rect, STRIP_BYTES);
        emit_image(image.data(), stride, &areas);
    }
}

/// Splits the rectangle `(l, t, r, b)` (inclusive) of an RGBA image into horizontal strips of at
/// most `max_bytes` bytes (always at least one row).
fn strips(iw: u16, ih: u16, (l, t, r, b): Rect, max_bytes: usize) -> Vec<Area> {
    if iw == 0 || ih == 0 {
        return Vec::new();
    }
    let (r, b) = (r.min(iw - 1), b.min(ih - 1));
    if l > r || t > b {
        return Vec::new();
    }
    let w = r - l + 1;
    let row_bytes = usize::from(w) * 4;
    let rows_per_strip = u16::try_from((max_bytes / row_bytes).max(1)).unwrap_or(u16::MAX);
    let mut out = Vec::new();
    let mut top = t;
    loop {
        let bottom = top.saturating_add(rows_per_strip - 1).min(b);
        out.push(Area {
            x: l,
            y: top,
            width: w,
            height: bottom - top + 1,
        });
        if bottom == b {
            break;
        }
        top = bottom + 1;
    }
    out
}

/// Windows: sockets of the standard library have the "overlapped" attribute, and a read with a time
/// limit (`SO_RCVTIMEO`, our polling every `POLL`) is sometimes interrupted on them at the moment
/// the system cancels the operation after the limit is up. Instead of a timeout `WSA_IO_PENDING`
/// comes back then. This is not a connection error: the next read works, and a session ended with
/// this code broke off "sometimes", unrelated to the server. Since the move to a non-blocking
/// socket (`sock`) the session loop no longer reads with a time limit, so this code should not
/// appear; the handling stays as a safeguard.
fn is_pending_read(e: &io::Error) -> bool {
    cfg!(windows) && e.raw_os_error() == Some(WSA_IO_PENDING)
}

/// Whether a read error only means that there is no data for now: a non-blocking read without data
/// or `WSA_IO_PENDING`, provided it does not repeat without end (`pending_reads` is the number of
/// consecutive occurrences). `TimedOut` is no such error: it is the end of a connection whose other
/// side stopped answering (`tune_socket`), and the system reports it only once.
fn no_data_yet(e: &io::Error, pending_reads: u32) -> bool {
    e.kind() == io::ErrorKind::WouldBlock
        || (is_pending_read(e) && pending_reads < MAX_PENDING_READS)
}

/// Whether the system gave up a connection whose other side stopped answering. Windows reports it
/// also as WSAENETRESET (the keepalive probes) and WSAECONNABORTED (data nobody acknowledged).
fn silent_server(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::TimedOut
        || (cfg!(windows) && matches!(e.raw_os_error(), Some(10052 | 10053)))
}

fn set_polling(framed: &mut Framed) -> io::Result<()> {
    framed.get_inner_mut().0.sock_mut().set_polling()
}

fn set_blocking(framed: &mut Framed, read_timeout: Duration) -> io::Result<()> {
    framed
        .get_inner_mut()
        .0
        .sock_mut()
        .set_blocking(read_timeout)
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .unwrap_or_else(|| "keja".to_owned())
}

/// Performance flags sent to the server depending on the link profile. `Fast` is the library's
/// settings so far. `Slow` turns off the wallpaper, dragging windows with contents, menu
/// animations, themes and the cursor shadow; it does not turn on font smoothing or desktop
/// composition and does not touch reserved bits. The server may ignore these flags or override them
/// with its own.
///
/// We deliberately do NOT turn on data compression (`compression_type`) or 16-bit color in any
/// profile. Up to `ironrdp-session` 0.11 the library decompressed only fast-path, and the announced
/// color depth was hard-coded. The newer stack (`ironrdp-session` 0.13, `ironrdp-connector` 0.12)
/// has decompression of both paths and the depth from the configuration, but turning them on is a
/// separate change that cannot be checked without a real server.
fn performance_flags(profile: LinkProfile) -> PerformanceFlags {
    match profile {
        LinkProfile::Fast => PerformanceFlags::default(),
        LinkProfile::Slow => {
            PerformanceFlags::DISABLE_WALLPAPER
                | PerformanceFlags::DISABLE_FULLWINDOWDRAG
                | PerformanceFlags::DISABLE_MENUANIMATIONS
                | PerformanceFlags::DISABLE_THEMING
                | PerformanceFlags::DISABLE_CURSOR_SHADOW
        }
    }
}

/// Sets up the socket of a long-lived session: without delaying small packets (mouse moves, keys),
/// with keepalive (the first probe after `KEEPALIVE_IDLE`, the next ones every
/// `KEEPALIVE_INTERVAL`), a write time limit and a limit of the wait for a confirmation. It tries all the settings and returns the first
/// error; the caller may ignore it (the session works without them too).
fn tune_socket(tcp: &TcpStream) -> io::Result<()> {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL);
    let results = [
        tcp.set_nodelay(true),
        tcp.set_write_timeout(Some(WRITE_TIMEOUT)),
        socket2::SockRef::from(tcp).set_tcp_keepalive(&keepalive),
        socket2::SockRef::from(tcp).set_send_buffer_size(SEND_BUFFER),
        #[cfg(target_os = "linux")]
        socket2::SockRef::from(tcp).set_tcp_user_timeout(Some(UNCONFIRMED_LIMIT)),
    ];
    results.into_iter().collect()
}

/// Scale of the device next to the scale of the desktop ([MS-RDPBCGR] 2.2.1.3.2 allows 100, 140 and
/// 180).
fn device_scale(desktop: u16) -> u32 {
    DeviceScaleFactor::from_desktop_scale_factor(u32::from(desktop)).value()
}

/// Way of signing in (NLA). With Kerberos chosen NTLM is never used, neither when the server asks for
/// it nor when no KDC is found: someone in the middle of the connection could otherwise ask for NTLM
/// and get a response that can be cracked offline.
fn credssp_auth(p: &ConnectParams) -> anyhow::Result<CredsspAuth> {
    if !p.kerberos {
        return Ok(CredsspAuth::Ntlm);
    }
    // Kerberos asks the KDC for a ticket for the name of the server, and an address has none.
    if server_name(&p.host).parse::<std::net::IpAddr>().is_ok() {
        bail!(lang::pick(
            "Kerberos needs the full name of the server, and this host has an IP address. Enter the name in the host editor, or turn Kerberos off there to sign in with NTLM",
            "Kerberos wymaga pełnej nazwy serwera, a ten host ma adres IP. Wpisz nazwę w edycji hosta albo wyłącz tam Kerberos, żeby zalogować się przez NTLM"
        ));
    }
    let config = KerberosConfig::new_with_kdc_url(p.kdc.clone(), hostname()).context(
        lang::pick("Kerberos configuration", "konfiguracja Kerberos"),
    )?;
    Ok(CredsspAuth::Kerberos(Some(config)))
}

#[expect(
    deprecated,
    reason = "`enable_audio_playback` has to be given anyway, and says all we need"
)]
fn build_config(p: &ConnectParams) -> ironrdp_connector::Config {
    ironrdp_connector::Config {
        credentials: Credentials::UsernamePassword {
            username: p.username.clone(),
            password: p.password.clone(),
        },
        domain: p.domain.clone().filter(|d| !d.is_empty()),
        enable_tls: false,
        enable_credssp: true,
        keyboard_type: KeyboardType::IBM_ENHANCED,
        // Fields added in ironrdp-connector 0.12 with the values that 0.10 sent hard-coded: one
        // monitor without a physical description, a LAN link, an ordinary desktop (no RemoteApp),
        // no microphone. The EGFX graphics pipeline is on (its channel is registered in `connect`):
        // through it the server sends H.264, decoded on the graphics card (the `h264` module);
        // a server without it uses the bitmaps and RemoteFX announced in `bitmap` below.
        monitor_layout: None,
        monitor_extended_layout: None,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: Some(device_scale(p.scale)),
        // Fields added in 0.13 and 0.14, with what 0.12 sent: the version of the protocol, no name
        // of the time zone and one audio device.
        rdp_version: RdpVersion::V5_PLUS,
        dynamic_time_zone: None,
        redirect_multiple_audio_devices: false,
        relative_mouse_input: false,
        enable_standard_rdp_security: false,
        connection_type: ConnectionType::Lan,
        remote_application_mode: false,
        rail_support_level: RailSupportLevel::empty(),
        enable_audio_capture: false,
        support_dyn_vc_gfx_protocol: true,
        keyboard_subtype: 0,
        keyboard_layout: 0,
        keyboard_functional_keys_count: 12,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: ironrdp_connector::DesktopSize {
            width: p.width,
            height: p.height,
        },
        // `ironrdp-connector` 0.10 with `bitmap: None` announced surface commands with the RemoteFX
        // codec and frame acknowledgment anyway; since 0.12 the absence of this configuration means
        // ordinary bitmaps only. We give it explicitly, so that the server sends the image the same
        // way as before.
        bitmap: Some(BitmapConfig {
            lossy_compression: false,
            color_depth: 32,
            drawing_orders: false,
            codecs: client_codecs_capabilities(&[]).unwrap_or_else(|_| BitmapCodecs(Vec::new())),
        }),
        client_build: 0,
        client_name: "keja".to_owned(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
        #[cfg(windows)]
        platform: MajorPlatformType::WINDOWS,
        #[cfg(not(windows))]
        platform: MajorPlatformType::UNIX,
        // The pointer shape goes to the application (the local cursor), not into the desktop image.
        enable_server_pointer: true,
        request_data: None,
        autologon: false,
        enable_audio_playback: p.audio,
        audio_playback_mode: None,
        compression_type: None,
        pointer_software_rendering: false,
        multitransport_flags: None,
        performance_flags: performance_flags(p.profile),
        desktop_scale_factor: u32::from(p.scale),
        hardware_id: None,
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        alternate_shell: String::new(),
        work_dir: String::new(),
    }
}

/// Executors of WebAuthn operations for the successive openings of the channel: the Windows system
/// API (the "Windows Security" window). The state of operations in progress is shared, because the
/// server opens the channel anew for every operation, and a cancellation may arrive through another
/// opening already. `window` is the window of the application: without it (0) the library takes the
/// foreground window, which may belong to another program.
#[cfg(windows)]
fn webauthn_handlers(window: Option<i64>) -> Option<webauthn::HandlerFactory> {
    use ironrdp_rdpewa::RdpewaClientHandler;

    let state = Arc::new(webauthn_win::State::default());
    let window = window.and_then(|w| isize::try_from(w).ok()).unwrap_or(0);
    Some(Box::new(move || {
        Box::new(webauthn_win::Backend::new(window, Arc::clone(&state)))
            as Box<dyn RdpewaClientHandler>
    }))
}

/// Outside Windows there is no executor of the operations, so the channel is not registered.
#[cfg(not(windows))]
fn webauthn_handlers(_window: Option<i64>) -> Option<webauthn::HandlerFactory> {
    None
}

/// Card reader redirection channel: `rdpdr` with the Windows card service (the sound channel
/// required next to it comes from `sound`). `neutral` shows the readers to the server under neutral names and turns on
/// the OTP bridge (KeePassXC with a YubiKey, `otp_bridge`).
#[cfg(windows)]
fn smartcard_channels(
    neutral: bool,
    replies: mpsc::Sender<scard::Answer>,
    focus: Arc<Focus>,
) -> Option<scard::Channel> {
    let mut engine = scard::Engine::new(scard_pcsc::System, replies, neutral);
    if neutral {
        engine = engine.with_otp_bridge(Arc::new(otp_bridge::Bridge::new(
            Box::new(otp_hid::HidKeys::new()),
            focus,
        )));
    }
    Some(scard::Channel::new(scard::Backend::new(engine), hostname()))
}

/// Outside Windows there is no card service, so the channels are not registered.
#[cfg(not(windows))]
fn smartcard_channels(
    _neutral: bool,
    _replies: mpsc::Sender<scard::Answer>,
    _focus: Arc<Focus>,
) -> Option<scard::Channel> {
    None
}

/// Static channels of the session that depend on its settings: card readers and sound.
struct Devices {
    cards: Option<scard::Channel>,
    sound: Option<sound::Sound>,
}

/// The name of the server for TLS and NLA. The scope of a link-local IPv6 address
/// (`fe80::1%eth0`) means something only on this computer, and no certificate or TLS library takes
/// it.
fn server_name(host: &str) -> &str {
    match host.split_once('%') {
        Some((address, _)) if address.parse::<std::net::Ipv6Addr>().is_ok() => address,
        _ => host,
    }
}

/// An error of a stage of connecting. When the server was silent, this says all: the error of the
/// library is only about the read that ended.
fn stage_error(e: anyhow::Error, stage: &'static str) -> anyhow::Error {
    let silent = e
        .chain()
        .filter_map(|cause| cause.downcast_ref::<io::Error>()?.get_ref())
        .find(|inner| inner.is::<sock::NoAnswer>())
        .map(ToString::to_string);
    match silent {
        Some(silent) => anyhow!(silent).context(stage),
        None => e.context(stage),
    }
}

/// The reason of a refused login in plain words. The status comes from the server (CredSSP); without
/// it the user saw "InvalidToken: ... STATUS_LOGON_FAILURE" after an ordinary wrong password. `None`
/// for a status that says nothing about the account: then the whole chain of causes is shown.
fn refused_login(status: NStatusCode) -> Option<&'static str> {
    Some(match status {
        NStatusCode::LOGON_FAILURE => lang::pick(
            "the server rejected the user name, the domain or the password",
            "serwer odrzucił nazwę użytkownika, domenę albo hasło",
        ),
        NStatusCode::PASSWORD_EXPIRED | NStatusCode::PASSWORD_MUST_CHANGE => lang::pick(
            "the password of this account has expired or has to be changed before signing in",
            "hasło tego konta wygasło albo trzeba je zmienić przed zalogowaniem",
        ),
        NStatusCode::ACCOUNT_LOCKED_OUT => lang::pick(
            "the account is locked out, usually after too many wrong passwords",
            "konto jest zablokowane, zwykle po zbyt wielu błędnych hasłach",
        ),
        NStatusCode::ACCOUNT_DISABLED => {
            lang::pick("the account is disabled", "konto jest wyłączone")
        }
        _ => return None,
    })
}

fn connect(
    config: &ironrdp_connector::Config,
    p: &ConnectParams,
    auth: CredsspAuth,
    rx: &Receiver<ToWorker>,
    clip_tx: mpsc::Sender<clip::ClipEvent>,
    dynamic: DrdynvcClient,
    devices: Devices,
) -> anyhow::Result<(ConnectionResult, Framed)> {
    let Devices { cards, sound } = devices;
    let name = server_name(&p.host);
    let started = Instant::now();
    let addrs = match p.tunnel_port {
        // The tunnel of the application through an SSH bastion: only the TCP connection goes to
        // the local port, the name of the server for TLS, NLA and the certificate stays `host`.
        Some(port) => {
            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
            log(format!(
                "connection: {}:{} through the SSH tunnel at {addr}",
                p.host, p.port
            ));
            vec![addr]
        }
        None => resolve(p, started)?,
    };
    let tcp = open_tcp(&addrs)?;
    let client_addr = tcp.local_addr()?;
    let mut connector = ironrdp_connector::ClientConnector::new(config.clone(), client_addr)
        .with_static_channel(dynamic)
        .with_static_channel(clip::ClipChannel::new(clip::ClipBackend { tx: clip_tx }));
    // A Windows server uses `rdpsnd` only next to `rdpdr`, and `rdpdr` with card readers requires
    // `rdpsnd` ([MS-RDPEA] and [MS-RDPEFS], appendix A): the sound channel goes first, then the
    // readers or, for the sound alone, `rdpdr` without devices.
    let with_sound = sound.is_some();
    if let Some(sound) = sound {
        connector = connector.with_static_channel(sound);
    }
    match cards {
        Some(cards) => connector = connector.with_static_channel(cards),
        None if with_sound => {
            // The name goes to the server, and without devices it needs none of this computer.
            connector = connector.with_static_channel(sound::NoDevices::new("keja".into()));
        }
        None => {}
    }
    // Usually one connection and rustls are enough. A server with no TLS version or cipher suite in
    // common with it (Windows Server 2012 R2 and older) breaks off the handshake; then we connect a
    // second time and do the TLS handshake with the system library (see the `tls` module). The
    // negotiation before TLS then starts anew on the new connection, and the channels registered in
    // `connector` stay.
    let mut tcp = Some(tcp);
    let mut first_failure = None;
    let (should_upgrade, tls, cert) = loop {
        let stream = match tcp.take() {
            Some(stream) => stream,
            None => open_tcp(&addrs)?,
        };
        let mut framed = ironrdp_blocking::Framed::new(sock::Sock::new(stream, WRITE_TIMEOUT));
        let should_upgrade = ironrdp_blocking::connect_begin(&mut framed, &mut connector)
            .map_err(|e| stage_error(e.into(), lang::pick("negotiation", "negocjacja")))?;
        let stream = framed.into_inner_no_leftover();
        let Some(rustls_error) = first_failure.take() else {
            let tls_started = Instant::now();
            match tls_handshake(stream, name) {
                Ok((tls, cert)) => {
                    log(format!("TLS: handshake done in {}", elapsed(tls_started)));
                    emit(&FromWorker::Tls {
                        modern: true,
                        summary: tls.summary(),
                    });
                    break (should_upgrade, tls, cert);
                }
                // Someone on the way can break a handshake on purpose, to get the older ciphers of
                // the system library: a server known to do without them does not get them.
                Err(e) if tls::wants_system_tls(&e) && p.modern_tls => {
                    return Err(handshake_error(e)
                        .context(lang::pick(
                            "the TLS handshake was broken off, although this server completed one with modern ciphers before. Keja does not fall back to older ciphers for it; try again, and if the server was replaced or reconfigured, restart Keja",
                            "uzgadnianie TLS zostało przerwane, choć ten serwer wcześniej przeszedł je z nowoczesnymi szyframi. Keja nie przechodzi dla niego na starsze szyfry; spróbuj ponownie, a jeśli serwer wymieniono lub przestawiono, uruchom Keję ponownie",
                        ))
                        .context("TLS"));
                }
                Err(e) if tls::wants_system_tls(&e) => {
                    log(format!(
                        "TLS: handshake failed ({e}); the server may lack modern ciphers, second attempt through {}",
                        tls::SYSTEM_NAME
                    ));
                    first_failure = Some(e);
                    connector.state =
                        ironrdp_connector::ClientConnectorState::ConnectionInitiationSendRequest;
                    continue;
                }
                Err(e) => return Err(handshake_error(e).context("TLS")),
            }
        };
        match tls::connect_system(stream, name) {
            Ok(system) => {
                log(format!(
                    "TLS: connected with the system library ({})",
                    system.summary
                ));
                emit(&FromWorker::Tls {
                    modern: false,
                    summary: system.summary,
                });
                break (
                    should_upgrade,
                    Tls::System(Box::new(system.stream)),
                    system.cert,
                );
            }
            Err(e) => {
                return Err(e
                    .context(lang::tr!(
                        "the server rejected the handshake through {} as well (first attempt: {rustls_error}); this usually means no common TLS version or cipher suite", "serwer odrzucił uzgadnianie także przez {} (pierwsza próba: {rustls_error}); zwykle oznacza to brak wspólnej wersji TLS albo zestawu szyfrów",
                        tls::SYSTEM_NAME
                    ))
                    .context("TLS"));
            }
        }
    };
    let server_public_key = confirm_certificate(&cert, rx).context("TLS")?;
    let upgraded = ironrdp_blocking::mark_as_upgraded(should_upgrade, &mut connector);
    let mut framed = ironrdp_blocking::Framed::new(tls);
    let mut network = ReqwestNetworkClient;
    let nla_started = Instant::now();
    // An error of this stage does not have to concern NLA: it also covers licensing and activation,
    // and the source of the error (e.g. which PDU element failed to decode) shows only in the chain
    // of causes.
    let outcome = finalize::connect_finalize(
        upgraded,
        connector,
        &mut framed,
        &mut network,
        name.to_owned().into(),
        server_public_key,
        auth,
    )
    .map_err(|e| {
        if p.kerberos && matches!(e.kind(), ConnectorErrorKind::Credssp(_)) {
            return anyhow::Error::new(e).context(lang::pick(
                "signing in with Kerberos failed (NTLM is not used when Kerberos is on). Check the name of the server, the user with the domain and the KDC, or turn Kerberos off in the host editor",
                "logowanie przez Kerberos nie powiodło się (przy włączonym Kerberosie NTLM nie jest używany). Sprawdź nazwę serwera, użytkownika z domeną i KDC albo wyłącz Kerberos w edycji hosta",
            ));
        }
        if let ConnectorErrorKind::Credssp(refusal) = e.kind()
            && let Some(status) = refusal.nstatus
            && let Some(reason) = refused_login(status)
        {
            return anyhow!("{reason} ({status})");
        }
        stage_error(
            e.into(),
            lang::pick(
                "authentication (NLA) and licensing",
                "uwierzytelnianie (NLA) i licencjonowanie",
            ),
        )
    })?;
    let result = match outcome {
        ConnectionOutcome::Connected(result) => result,
        ConnectionOutcome::Redirected(_) => bail!(redirected()),
    };
    log(format!(
        "connection: authentication (NLA), licensing and activation done in {}; connected {} after the start, desktop {}x{}",
        elapsed(nla_started),
        elapsed(started),
        result.desktop_size.width,
        result.desktop_size.height
    ));
    Ok((result, framed))
}

/// TLS configuration of the RDP client.
fn tls_client_config() -> rustls::ClientConfig {
    // The same crypto provider that `ClientConfig::builder()` uses.
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let verifier = PinnedCert {
        algorithms: provider.signature_verification_algorithms,
    };
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("default TLS versions are supported by the provider")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    // CredSSP does not support TLS session resumption.
    config.resumption = rustls::client::Resumption::disabled();
    config
}

/// TLS handshake error. A rejected signature gets its own description, because this is a case in
/// which the user should know that the connection may have been intercepted.
fn handshake_error(e: io::Error) -> anyhow::Error {
    let bad_signature = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|r| {
            matches!(
                r,
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature)
            )
        });
    if bad_signature {
        anyhow!(
            "{}",
            lang::tr!(
                "the server did not prove that it has the private key of the presented certificate. The connection was aborted: this may be an eavesdropping attempt or a server misconfiguration",
                "serwer nie dowiódł, że ma klucz prywatny z przedstawionego certyfikatu. Połączenie przerwano: to może być próba podsłuchu albo błędna konfiguracja serwera"
            )
        )
    } else {
        anyhow::Error::new(e)
    }
}

/// Addresses of the server from DNS, logged with the time it took.
fn resolve(p: &ConnectParams, started: Instant) -> anyhow::Result<Vec<std::net::SocketAddr>> {
    let addrs: Vec<_> = (p.host.as_str(), p.port)
        .to_socket_addrs()
        .with_context(|| {
            lang::tr!(
                "cannot resolve the address {}",
                "nie można rozwiązać adresu {}",
                p.host
            )
        })?
        .collect();
    log(format!(
        "connection: {} resolved to {} in {}",
        p.host,
        addrs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
        elapsed(started)
    ));
    Ok(addrs)
}

/// Opens a TCP connection to the server and sets the socket options.
fn open_tcp(addrs: &[std::net::SocketAddr]) -> anyhow::Result<TcpStream> {
    // Successive addresses from DNS: e.g. with a broken IPv6 route we still try IPv4.
    let mut last_err = None;
    let mut tcp = None;
    for addr in addrs {
        let started = Instant::now();
        match TcpStream::connect_timeout(addr, Duration::from_secs(10)) {
            Ok(s) => {
                log(format!("TCP: connected to {addr} in {}", elapsed(started)));
                tcp = Some(s);
                break;
            }
            Err(e) => {
                log(format!("TCP: {addr}: {e} (after {})", elapsed(started)));
                last_err = Some(e);
            }
        }
    }
    let tcp = match (tcp, last_err) {
        (Some(t), _) => t,
        (None, Some(e)) => {
            return Err(
                anyhow::Error::new(e).context(lang::pick("TCP connection", "połączenie TCP"))
            );
        }
        (None, None) => anyhow::bail!("{}", lang::tr!("no host address", "brak adresu hosta")),
    };
    tcp.set_read_timeout(Some(CONNECT_TIMEOUT))?;
    if let Err(e) = tune_socket(&tcp) {
        log(format!("socket: could not set options: {e}"));
    }
    Ok(tcp)
}

/// Does the TLS handshake through rustls. Returns the connection and the server certificate (DER).
fn tls_handshake(stream: sock::Sock, host: &str) -> io::Result<(Tls, Vec<u8>)> {
    let name = host
        .to_owned()
        .try_into()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let client = rustls::ClientConnection::new(Arc::new(tls_client_config()), name)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut tls = rustls::StreamOwned::new(client, stream);
    tls.flush()?;
    let cert = tls
        .conn
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                lang::pick("no server certificate", "brak certyfikatu serwera"),
            )
        })?
        .as_ref()
        .to_vec();
    Ok((Tls::Rustls(Box::new(tls)), cert))
}

/// Asks the application for a decision about the certificate before the process sends any
/// credentials. Returns the server's public key (for CredSSP).
fn confirm_certificate(cert: &[u8], rx: &Receiver<ToWorker>) -> anyhow::Result<Vec<u8>> {
    let fingerprint = Sha256::digest(cert)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let (key, subject) = parse_cert(cert)?;
    emit(&FromWorker::Cert {
        fingerprint,
        subject,
    });
    loop {
        match rx.recv() {
            Ok(ToWorker::Trust { accept: true }) => break,
            Ok(ToWorker::Trust { accept: false }) => bail!(
                "{}",
                lang::tr!(
                    "the server certificate was rejected",
                    "certyfikat serwera został odrzucony"
                )
            ),
            Ok(ToWorker::Close) | Err(_) => bail!(
                "{}",
                lang::tr!(
                    "interrupted before the certificate was confirmed",
                    "przerwano przed potwierdzeniem certyfikatu"
                )
            ),
            Ok(_) => {}
        }
    }
    Ok(key)
}

fn parse_cert(cert: &[u8]) -> anyhow::Result<(Vec<u8>, String)> {
    use x509_cert::der::Decode as _;
    let cert = x509_cert::Certificate::from_der(cert)?;
    let key = cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .context(lang::pick(
            "the public key is not byte-aligned",
            "klucz publiczny nie jest wyrównany do bajtów",
        ))?
        .to_owned();
    Ok((key, cert.tbs_certificate().subject().to_string()))
}

/// Verifier of the RDP server certificate. It does not judge the certificate itself: RDP servers
/// usually have self-signed certificates, and trust is decided by the fingerprint confirmed by the
/// user and remembered by the application (see `tls_upgrade`). It always checks the signature of
/// the TLS handshake, though. Without that the fingerprint would not prove that the peer has the
/// private key of the certificate: a man in the middle could present someone else's, publicly known
/// certificate, and the remembered fingerprint would let it through without asking.
#[derive(Debug)]
struct PinnedCert {
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for PinnedCert {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// PDU of the server on the MCS channel `channel_id`.
    fn from_server(channel_id: u16, pdu: &impl ironrdp_core::Encode) -> Vec<u8> {
        use ironrdp_pdu::mcs::{McsMessage, SendDataIndication};
        ironrdp_core::encode_vec(&ironrdp_pdu::x224::X224(McsMessage::SendDataIndication(
            SendDataIndication {
                initiator_id: 1002,
                channel_id,
                user_data: ironrdp_core::encode_vec(pdu).unwrap().into(),
            },
        )))
        .unwrap()
    }

    /// What the user can act on is said in words, in the language of the process; other statuses
    /// keep the technical message.
    #[test]
    fn a_refused_login_is_explained() {
        for status in [
            NStatusCode::LOGON_FAILURE,
            NStatusCode::PASSWORD_EXPIRED,
            NStatusCode::PASSWORD_MUST_CHANGE,
            NStatusCode::ACCOUNT_LOCKED_OUT,
            NStatusCode::ACCOUNT_DISABLED,
        ] {
            let english = refused_login(status).unwrap();
            let polish = lang::with(lang::Lang::Pl, || refused_login(status)).unwrap();
            assert_ne!(english, polish);
        }
        assert!(
            refused_login(NStatusCode::LOGON_FAILURE)
                .unwrap()
                .contains("password")
        );
        assert_eq!(refused_login(NStatusCode::SUCCESS), None);
    }

    /// The server side of a reactivation (`reactivate`).
    mod reactivation {
        use ironrdp_pdu::rdp::autodetect::{AutoDetectReqPdu, AutoDetectRequest};
        use ironrdp_pdu::rdp::capability_sets::{
            Bitmap, BitmapDrawingFlags, CapabilitySet, DemandActive, General, ServerDemandActive,
        };
        use ironrdp_pdu::rdp::client_info::CompressionType;
        use ironrdp_pdu::rdp::finalization_messages::FontPdu;
        use ironrdp_pdu::rdp::headers::{
            CompressionFlags, ServerDeactivateAll, ShareControlHeader, ShareDataHeader,
            StreamPriority,
        };
        use ironrdp_pdu::rdp::session_info::{InfoData, InfoType, SaveSessionInfoPdu};

        use super::super::*;
        use super::{connect_params, from_server};

        const IO: u16 = 1003;
        const SOUND: u16 = 1005;
        const MESSAGES: u16 = 1008;

        fn share(share_control_pdu: ShareControlPdu) -> Vec<u8> {
            let header = ShareControlHeader {
                share_control_pdu,
                pdu_source: 1002,
                share_id: 0x1_03ea,
            };
            from_server(IO, &header)
        }

        fn data(share_data_pdu: ShareDataPdu) -> Vec<u8> {
            share(ShareControlPdu::Data(ShareDataHeader {
                share_data_pdu,
                stream_priority: StreamPriority::Medium,
                compression_flags: CompressionFlags::empty(),
                compression_type: CompressionType::K8,
            }))
        }

        fn demand() -> Vec<u8> {
            share(ShareControlPdu::ServerDemandActive(ServerDemandActive {
                pdu: DemandActive {
                    source_descriptor: String::new(),
                    capability_sets: vec![
                        CapabilitySet::General(General {
                            suppress_output_support: true,
                            ..General::default()
                        }),
                        CapabilitySet::Bitmap(Bitmap {
                            pref_bits_per_pix: 32,
                            desktop_width: 1024,
                            desktop_height: 768,
                            desktop_resize_flag: true,
                            drawing_flags: BitmapDrawingFlags::empty(),
                        }),
                    ],
                },
            }))
        }

        fn font_map() -> Vec<u8> {
            data(ShareDataPdu::FontMap(FontPdu::default()))
        }

        type Outcome = anyhow::Result<(u16, u16, u32, Redraw)>;

        /// Runs a reactivation with a server that sends these packets.
        fn run(sent: &[&[u8]]) -> (Outcome, Link, TcpStream) {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut server, _) = listener.accept().unwrap();
            server.write_all(&sent.concat()).unwrap();
            let sock = sock::Sock::new(tcp, WRITE_TIMEOUT);
            let mut link = Link::new(ironrdp_blocking::Framed::new(Tls::Plain(sock)), None);
            let config = build_config(&connect_params());
            let factory = ConnectionActivationFactory::new(config, IO, 1007);
            let mut stage = ActiveStageBuilder {
                static_channels: ironrdp_svc::StaticChannelSet::new(),
                user_channel_id: 1007,
                io_channel_id: IO,
                message_channel_id: Some(MESSAGES),
                share_id: 0,
                compression_type: None,
                enable_server_pointer: true,
                pointer_software_rendering: false,
            }
            .build();
            let mut image = DecodedImage::new(PixelFormat::RgbA32, 800, 600);
            let result = reactivate(
                &mut link,
                &factory,
                Some(MESSAGES),
                &mut stage,
                &mut image,
                true,
            );
            (result, link, server)
        }

        /// The packets that wait for the session loop.
        fn kept(link: &mut Link) -> Vec<Vec<u8>> {
            let mut kept = Vec::new();
            loop {
                match link.read_pdu() {
                    Ok((_, packet, _)) => kept.push(packet),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return kept,
                    Err(e) => panic!("{e}"),
                }
            }
        }

        /// Sound and a measurement of the connection between Demand Active and Font Map used to
        /// end the session: the library decodes every packet as a part of the sequence.
        #[test]
        fn other_channels_do_not_break_it() {
            let sound = from_server(
                SOUND,
                &AutoDetectReqPdu::new(AutoDetectRequest::rtt_connect_time(1)),
            );
            let rtt = from_server(
                MESSAGES,
                &AutoDetectReqPdu::new(AutoDetectRequest::rtt_continuous(7)),
            );
            let (result, mut link, mut server) =
                run(&[&sound, &demand(), &sound, &rtt, &font_map()]);
            let (w, h, share_id, redraw) = result.unwrap();
            assert_eq!((w, h, share_id), (1024, 768, 0x1_03ea));
            assert!(redraw.suppress_output);
            // The sound waits for the session loop, in order.
            assert_eq!(kept(&mut link), [sound.clone(), sound]);
            // The measurement was answered during the reactivation.
            drop(link);
            let mut answers = Vec::new();
            io::Read::read_to_end(&mut server, &mut answers).unwrap();
            let mut rest = &answers[..];
            let mut on_messages = 0;
            while !rest.is_empty() {
                let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
                on_messages += usize::from(link::sent_channel(&rest[..len]) == Some(MESSAGES));
                rest = &rest[len..];
            }
            assert_eq!(on_messages, 1);
        }

        #[test]
        fn packets_from_outside_the_sequence_do_not_break_it() {
            let session_info = data(ShareDataPdu::SaveSessionInfo(SaveSessionInfoPdu {
                info_type: InfoType::PlainNotify,
                info_data: InfoData::PlainNotify,
            }));
            let keyboard = data(ShareDataPdu::SetKeyboardIndicators(vec![0, 0, 2, 0]));
            let beep = data(ShareDataPdu::PlaySound(vec![0; 8]));
            let pointer = data(ShareDataPdu::Pointer(vec![1, 0, 0, 0, 0, 0x7f, 0, 0]));
            let update = data(ShareDataPdu::Update(vec![0; 8]));
            for packet in [&session_info, &keyboard, &beep] {
                for sent in [
                    [packet, &demand(), &font_map()],
                    [&demand(), packet, &font_map()],
                ] {
                    let (result, mut link, _server) = run(&sent.map(Vec::as_slice));
                    let (w, h, ..) = result.unwrap();
                    assert_eq!((w, h), (1024, 768));
                    assert_eq!(kept(&mut link), std::slice::from_ref(packet));
                }
            }
            // Drawing on the old desktop is dropped; a pointer of the new one is not.
            let (result, mut link, _server) =
                run(&[&pointer, &update, &demand(), &update, &pointer, &font_map()]);
            result.unwrap();
            assert_eq!(kept(&mut link), [pointer]);
        }

        #[test]
        fn a_redirection_is_named() {
            let redirect = share(ShareControlPdu::ServerRedirect(Box::default()));
            for sent in [&[&redirect[..]][..], &[&demand(), &redirect]] {
                let (result, _link, _server) = run(sent);
                let Err(e) = result else {
                    panic!("the session went on");
                };
                assert!(format!("{e:#}").contains("redirected the session"), "{e:#}");
            }
        }

        #[test]
        fn another_deactivation_starts_it_again() {
            let again = share(ShareControlPdu::ServerDeactivateAll(ServerDeactivateAll));
            let (result, _link, _server) = run(&[&demand(), &again, &demand(), &font_map()]);
            let (w, h, ..) = result.unwrap();
            assert_eq!((w, h), (1024, 768));
        }
    }

    #[test]
    fn the_end_by_the_server_is_described_in_words() {
        let other = |text: &str| GracefulDisconnectReason::Other(text.to_owned());
        let code = |code| ErrorInfo::ProtocolIndependentCode(code);
        let signed_out = code(ProtocolIndependentCode::LogoffByUser);
        let ended = ended_by_server(&other(&signed_out.description()), Some(signed_out));
        assert_eq!(
            ended.text,
            "the server ended the session: the user signed out"
        );
        assert!(
            ended.log.contains(&signed_out.description()),
            "{}",
            ended.log
        );
        lang::with(lang::Lang::Pl, || {
            let ended = ended_by_server(&other("x"), Some(signed_out));
            assert_eq!(
                ended.text,
                "serwer zakończył sesję: użytkownik się wylogował"
            );
        });
        // A code without a text of its own, and descriptions without a code.
        let memory = code(ProtocolIndependentCode::OutOfMemory);
        for (reason, info, text) in [
            (
                other(&memory.description()),
                Some(memory),
                "the server ended the session: The server ran out of available memory resources",
            ),
            (
                other("[RDP specific code]: bad order"),
                None,
                "the server ended the session: bad order",
            ),
            (other("bye"), None, "the server ended the session: bye"),
            (
                GracefulDisconnectReason::ServerInitiated,
                Some(code(ProtocolIndependentCode::None)),
                "the server ended the session",
            ),
        ] {
            assert_eq!(ended_by_server(&reason, info).text, text);
        }
    }

    #[test]
    fn the_scope_of_an_address_is_not_a_part_of_the_server_name() {
        for (host, name) in [
            ("fe80::1%eth0", "fe80::1"),
            ("fe80::1%12", "fe80::1"),
            ("::1", "::1"),
            ("server.example", "server.example"),
            ("50%off", "50%off"),
        ] {
            assert_eq!(server_name(host), name);
        }
        assert!(rustls::pki_types::ServerName::try_from(server_name("fe80::1%eth0")).is_ok());
        let params = ConnectParams {
            host: "fe80::1%eth0".into(),
            kerberos: true,
            ..connect_params()
        };
        assert!(credssp_auth(&params).is_err(), "an address has no ticket");
    }

    #[test]
    fn a_silent_server_is_described_without_the_error_of_the_system() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        tcp.set_read_timeout(Some(Duration::from_millis(10)))
            .unwrap();
        let addr = tcp.local_addr().unwrap();
        let mut connector =
            ironrdp_connector::ClientConnector::new(build_config(&connect_params()), addr);
        let mut framed = ironrdp_blocking::Framed::new(sock::Sock::new(tcp, WRITE_TIMEOUT));
        let Err(e) = ironrdp_blocking::connect_begin(&mut framed, &mut connector) else {
            panic!("the server said nothing");
        };
        assert_eq!(
            format!("{:#}", stage_error(e.into(), "negotiation")),
            "negotiation: the server did not answer within 0 s"
        );
        let other = anyhow!("something else");
        assert_eq!(
            format!("{:#}", stage_error(other, "negotiation")),
            "negotiation: something else"
        );
    }

    #[test]
    fn long_log_entries_are_cut_on_a_character_boundary() {
        assert_eq!(clip_log("short".into()), "short");
        let long = "ż".repeat(MAX_LOG_ENTRY);
        let cut = clip_log(long);
        assert!(cut.ends_with(" [...]"));
        assert!(cut.len() <= MAX_LOG_ENTRY + " [...]".len());
    }

    #[test]
    fn language_comes_from_the_argument_and_defaults_to_english() {
        let args = |list: &[&str]| list.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>();
        assert_eq!(language_from_args(args(&["--lang=pl"])), lang::Lang::Pl);
        assert_eq!(language_from_args(args(&["--lang=en"])), lang::Lang::En);
        assert_eq!(language_from_args(args(&[])), lang::Lang::En);
        assert_eq!(language_from_args(args(&["--lang=xx"])), lang::Lang::En);
    }

    #[test]
    fn reads_without_data_mean_no_data_yet_and_a_lost_connection_does_not() {
        assert!(no_data_yet(&io::Error::from(io::ErrorKind::WouldBlock), 0));
        // `TimedOut` is a connection the system gave up after the keepalive probes.
        for kind in [io::ErrorKind::TimedOut, io::ErrorKind::ConnectionReset] {
            assert!(!no_data_yet(&io::Error::from(kind), 0));
        }
        // Code 997 means "no data" only on Windows and only as long as it does not repeat without
        // end.
        let pending = io::Error::from_raw_os_error(WSA_IO_PENDING);
        assert_eq!(is_pending_read(&pending), cfg!(windows));
        assert_eq!(no_data_yet(&pending, 0), cfg!(windows));
        assert_eq!(no_data_yet(&pending, MAX_PENDING_READS - 1), cfg!(windows));
        assert!(!no_data_yet(&pending, MAX_PENDING_READS));
    }

    #[test]
    fn desktop_size_is_validated() {
        assert_eq!(validate_desktop_size(1, 1).unwrap(), (1, 1));
        assert_eq!(validate_desktop_size(1920, 1080).unwrap(), (1920, 1080));
        assert_eq!(validate_desktop_size(8192, 8192).unwrap(), (8192, 8192));
        assert_eq!(validate_desktop_size(16384, 4096).unwrap(), (16384, 4096));
        for (w, h) in [
            (16384, 16384),
            (8193, 8192),
            (0, 0),
            (0, 600),
            (800, 0),
            (16385, 600),
            (800, 16385),
            (65535, 65535),
        ] {
            let e = validate_desktop_size(w, h).unwrap_err().to_string();
            assert!(e.contains("invalid desktop size"), "{e}");
        }
    }

    #[test]
    fn a_resize_waits_for_display_control_also_after_the_notice() {
        let mut resize = PendingResize::default();
        assert_eq!(resize.ready(true), None);
        resize.request(800, 600);
        assert_eq!(resize.ready(false), None);
        assert!(!resize.report_refusal());
        // A newer request replaces the waiting one.
        resize.request(1024, 768);
        resize.waiting = resize.waiting.map(|(w, h, since)| {
            let long_ago = since.checked_sub(RESIZE_WAIT).expect("the clock");
            (w, h, long_ago)
        });
        assert_eq!(resize.ready(false), None);
        assert!(resize.report_refusal());
        assert_eq!(resize.ready(false), None);
        assert!(!resize.report_refusal(), "the user is told once");
        // The channel opened late: the size still goes to the server, once.
        assert_eq!(resize.ready(true), Some((1024, 768)));
        assert_eq!(resize.ready(true), None);
    }

    #[test]
    fn dirty_rectangles_are_merged() {
        let mut d = Dirty::new(200, 200);
        assert!(d.rects.is_empty());
        d.add(10, 20, 30, 40);
        d.add(5, 25, 28, 90);
        // Overlapping rectangles with little waste: one common rectangle.
        assert_eq!(d.take(), vec![(5, 20, 30, 90)]);
        assert!(d.take().is_empty());
    }

    #[test]
    fn dirty_keeps_distant_changes_apart_and_merges_neighbours() {
        let mut d = Dirty::new(1000, 800);
        d.add(0, 0, 9, 9);
        d.add(990, 790, 999, 799);
        assert_eq!(d.rects, vec![(0, 0, 9, 9), (990, 790, 999, 799)]);
        // One touching the first (no waste) merges with it.
        d.add(10, 0, 19, 9);
        assert_eq!(d.rects, vec![(0, 0, 19, 9), (990, 790, 999, 799)]);
        // One contained in what is already collected changes nothing.
        d.add(2, 2, 3, 3);
        assert_eq!(d.rects.len(), 2);
        // The library's empty rectangle (0,0,0,0) lies inside the first one.
        d.add(0, 0, 0, 0);
        assert_eq!(d.rects.len(), 2);
    }

    #[test]
    fn dirty_library_empty_rectangle_does_not_inflate_the_area() {
        let mut d = Dirty::new(200, 200);
        d.add(0, 0, 0, 0);
        d.add(100, 100, 199, 199);
        let total: u64 = d.rects.iter().map(|&r| rect_area(r)).sum();
        assert_eq!(d.rects.len(), 2);
        assert_eq!(total, 1 + 100 * 100);
    }

    #[test]
    fn dirty_clips_to_image_and_ignores_empty_ranges() {
        let mut d = Dirty::new(100, 50);
        d.add(90, 40, 5000, 5000);
        assert_eq!(d.rects, vec![(90, 40, 99, 49)]);
        d.add(100, 0, 200, 10);
        d.add(0, 50, 10, 60);
        d.add(20, 0, 10, 10);
        assert_eq!(d.rects.len(), 1);
        let mut empty = Dirty::new(0, 0);
        empty.add(0, 0, 1, 1);
        assert!(empty.rects.is_empty());
    }

    /// Invariant: every pixel of every added (clipped) rectangle is covered by the list, the list
    /// fits in the limit, and its rectangles lie within the image.
    #[test]
    fn dirty_list_covers_every_added_pixel_within_the_limit() {
        let (w, h) = (96u16, 64u16);
        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        let mut next = move |m: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % m
        };
        for round in 0..200 {
            let mut d = Dirty::new(w, h);
            let mut added: Vec<Rect> = Vec::new();
            for _ in 0..(1 + next(60)) {
                // Some of the rectangles stick out of the image or are a single pixel.
                let l = next(u64::from(w) + 20) as u16;
                let t = next(u64::from(h) + 20) as u16;
                let span = if next(3) == 0 { 0 } else { next(30) as u16 };
                let (r, b) = (l + span, t + (next(20) as u16));
                d.add(l, t, r, b);
                let (cr, cb) = (r.min(w - 1), b.min(h - 1));
                if l <= cr && t <= cb {
                    added.push((l, t, cr, cb));
                }
                assert!(d.rects.len() <= MAX_DIRTY_RECTS, "round {round}");
            }
            for &(l, t, r, b) in &d.rects {
                assert!(l <= r && t <= b && r < w && b < h, "{:?}", d.rects);
            }
            for &(l, t, r, b) in &added {
                for y in t..=b {
                    for x in l..=r {
                        assert!(
                            d.rects
                                .iter()
                                .any(|&(a, c, e, f)| a <= x && x <= e && c <= y && y <= f),
                            "pixel {x},{y} not covered, round {round}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn dirty_over_the_limit_degrades_to_fewer_rectangles() {
        let mut d = Dirty::new(2000, 2000);
        // 40 distant dots: the list should stay within the limit, and the first dot covered.
        for i in 0..40u16 {
            d.add(i * 50, i * 50, i * 50, i * 50);
            assert!(d.rects.len() <= MAX_DIRTY_RECTS);
        }
        assert!(d.rects.iter().any(|&(l, t, _, _)| l == 0 && t == 0));
        assert!(d.rects.len() > 1);
    }

    fn decoded(w: u16, h: u16, len: usize, hot: (u16, u16)) -> DecodedPointer {
        DecodedPointer {
            width: w,
            height: h,
            hotspot_x: hot.0,
            hotspot_y: hot.1,
            bitmap_data: vec![7; len],
        }
    }

    #[test]
    fn pointer_frame_accepts_valid_and_rejects_bad_shapes() {
        let ok = pointer_frame(&decoded(32, 32, 32 * 32 * 4, (3, 4))).unwrap();
        assert_eq!((ok.width, ok.height, ok.hot_x, ok.hot_y), (32, 32, 3, 4));
        assert_eq!(ok.rgba.len(), 32 * 32 * 4);
        // A hotspot outside the bitmap is clamped.
        let clamped = pointer_frame(&decoded(8, 8, 8 * 8 * 4, (500, 9))).unwrap();
        assert_eq!((clamped.hot_x, clamped.hot_y), (7, 7));
        assert!(pointer_frame(&decoded(384, 384, 384 * 384 * 4, (0, 0))).is_some());
        for bad in [
            decoded(0, 0, 0, (0, 0)),
            decoded(0, 8, 0, (0, 0)),
            decoded(385, 1, 385 * 4, (0, 0)),
            decoded(1, 385, 385 * 4, (0, 0)),
            decoded(8, 8, 8 * 8 * 4 - 1, (0, 0)),
            decoded(8, 8, 8 * 8 * 4 + 4, (0, 0)),
        ] {
            assert!(pointer_frame(&bad).is_none());
        }
    }

    fn shape(w: u16, h: u16) -> PointerShape {
        PointerShape::Bitmap(Arc::new(decoded(
            w,
            h,
            usize::from(w) * usize::from(h) * 4,
            (0, 0),
        )))
    }

    fn kind(o: &Option<PointerOut>) -> &'static str {
        match o {
            None => "nic",
            Some(PointerOut::Default) => "default",
            Some(PointerOut::Hidden) => "hidden",
            Some(PointerOut::Frame(_)) => "shape",
        }
    }

    /// A send at the earliest moment that `POINTER_GAP` allows.
    fn due(st: &mut PointerState) -> Option<PointerOut> {
        let at = st.sent_at.map_or_else(Instant::now, |t| t + POINTER_GAP);
        st.take_due(at)
    }

    #[test]
    fn alternating_cached_shapes_send_at_most_one_frame_per_gap() {
        // The server alternates two shapes from the cache (different `Arc`s) more often than
        // `POINTER_GAP`, and the loop calls the send every `POLL`: one frame goes out per gap.
        let (a, b) = (shape(128, 128), shape(128, 128));
        let mut st = PointerState::new();
        let start = Instant::now();
        let (mut frames, mut i, mut t) = (0, 0, start);
        while t < start + POINTER_GAP * 10 {
            st.set(if i % 2 == 0 { a.clone() } else { b.clone() });
            i += 1;
            if matches!(st.take_due(t), Some(PointerOut::Frame(_))) {
                frames += 1;
            }
            t += POLL;
        }
        assert!(frames <= 10, "{frames}");
        assert!(frames >= 5, "{frames}");
        // A state changed within the gap waits and goes out after it is up (the final state
        // counts).
        let mut st = PointerState::new();
        st.set(a.clone());
        assert_eq!(kind(&st.take_due(start)), "shape");
        st.set(b.clone());
        assert_eq!(kind(&st.take_due(start + POLL)), "nic");
        st.set(PointerShape::Hidden);
        assert_eq!(kind(&st.take_due(start + POLL * 2)), "nic");
        assert_eq!(kind(&st.take_due(start + POINTER_GAP)), "hidden");
        // A return to the sent state within the gap sends nothing.
        st.set(b);
        st.set(PointerShape::Hidden);
        assert_eq!(kind(&st.take_due(start + POINTER_GAP + POLL)), "nic");
        assert_eq!(kind(&st.take_due(start + POINTER_GAP * 3)), "nic");
    }

    #[test]
    fn pointer_series_between_flushes_sends_only_the_last_state() {
        let mut st = PointerState::new();
        assert_eq!(kind(&due(&mut st)), "nic");
        st.set(PointerShape::Hidden);
        st.set(shape(2, 2));
        st.set(PointerShape::Default);
        st.set(PointerShape::Hidden);
        assert_eq!(kind(&due(&mut st)), "hidden");
        assert_eq!(kind(&due(&mut st)), "nic");
        // Hiding right before a shape from the cache gives the shape alone.
        st.set(PointerShape::Hidden);
        st.set(shape(2, 2));
        assert_eq!(kind(&due(&mut st)), "shape");
    }

    #[test]
    fn repeated_same_shape_is_not_sent_again() {
        let mut st = PointerState::new();
        let a = shape(4, 4);
        st.set(a.clone());
        assert_eq!(kind(&due(&mut st)), "shape");
        st.set(a.clone());
        assert_eq!(kind(&due(&mut st)), "nic");
        // Hiding right before the same shape (a shape from the cache) sends nothing either.
        st.set(PointerShape::Hidden);
        st.set(a.clone());
        assert_eq!(kind(&due(&mut st)), "nic");
        // Another shape with the same content is a separate `Arc` and is sent.
        st.set(shape(4, 4));
        assert_eq!(kind(&due(&mut st)), "shape");
    }

    #[test]
    fn shape_hidden_same_shape_is_sent_across_flushes() {
        let mut st = PointerState::new();
        let a = shape(4, 4);
        st.set(a.clone());
        assert_eq!(kind(&due(&mut st)), "shape");
        st.set(PointerShape::Hidden);
        assert_eq!(kind(&due(&mut st)), "hidden");
        st.set(a);
        assert_eq!(kind(&due(&mut st)), "shape");
    }

    #[test]
    fn reactivation_default_overrides_hidden_or_shape() {
        let mut st = PointerState::new();
        st.set(PointerShape::Hidden);
        assert_eq!(kind(&due(&mut st)), "hidden");
        st.set(PointerShape::Default);
        assert_eq!(kind(&due(&mut st)), "default");
        st.set(shape(4, 4));
        assert_eq!(kind(&due(&mut st)), "shape");
        st.set(PointerShape::Default);
        assert_eq!(kind(&due(&mut st)), "default");
    }

    #[test]
    fn zero_sized_shape_hides_and_bad_shape_falls_back_to_default() {
        let mut st = PointerState::new();
        st.set(PointerShape::Bitmap(Arc::new(decoded(0, 0, 0, (0, 0)))));
        assert_eq!(kind(&due(&mut st)), "hidden");
        st.set(PointerShape::Bitmap(Arc::new(decoded(0, 8, 0, (0, 0)))));
        assert_eq!(kind(&due(&mut st)), "nic");
        st.set(PointerShape::Bitmap(Arc::new(decoded(8, 8, 3, (0, 0)))));
        assert_eq!(kind(&due(&mut st)), "default");
    }

    #[test]
    fn only_pointer_decode_errors_are_recognised() {
        use ironrdp_session::SessionErrorExt as _;
        let pointer = SessionError::custom(
            "failed to decode pointer attribute",
            PointerError::NotSupportedBpp { bpp: 8 },
        );
        assert!(is_pointer_decode_error(&pointer));
        assert!(!is_pointer_decode_error(&SessionError::general("other")));
        assert!(!is_pointer_decode_error(&SessionError::reason(
            "other", "reason"
        )));
        let io = SessionError::custom("other", io::Error::other("x"));
        assert!(!is_pointer_decode_error(&io));
    }

    pub(crate) fn connect_params() -> ConnectParams {
        ConnectParams {
            host: "h".into(),
            port: 3389,
            username: "u".into(),
            domain: None,
            password: String::new(),
            kerberos: false,
            kdc: None,
            width: 800,
            height: 600,
            profile: LinkProfile::Slow,
            webauthn: false,
            smartcard: rdp_proto::CardRedirect::Off,
            hardware_decoding: true,
            tunnel_port: None,
            audio: false,
            scale: 150,
            window: None,
            modern_tls: false,
        }
    }

    #[test]
    fn config_uses_local_cursor_and_link_profile() {
        let c = build_config(&connect_params());
        assert!(c.enable_server_pointer);
        assert!(!c.pointer_software_rendering);
        assert_eq!(c.desktop_scale_factor, 150);
        assert_eq!(c.device_scale_factor, Some(140));
        // The graphics pipeline (EGFX) is on, so the server can send H.264.
        assert!(c.support_dyn_vc_gfx_protocol);
        assert!(c.compression_type.is_none());
        assert_eq!(c.performance_flags, performance_flags(LinkProfile::Slow));
    }

    #[test]
    fn kerberos_needs_a_name_and_excludes_ntlm() {
        let auth = |host: &str, kerberos| {
            credssp_auth(&ConnectParams {
                host: host.into(),
                kerberos,
                ..connect_params()
            })
        };
        assert!(matches!(
            auth("srv.example.com", true),
            Ok(CredsspAuth::Kerberos(Some(_)))
        ));
        assert!(matches!(auth("10.0.0.5", false), Ok(CredsspAuth::Ntlm)));
        for address in ["10.0.0.5", "fd00::5"] {
            let error = auth(address, true).unwrap_err().to_string();
            assert!(error.contains("full name of the server"), "{error}");
        }
    }

    #[test]
    fn link_profiles_map_to_performance_flags() {
        assert_eq!(
            performance_flags(LinkProfile::Fast),
            PerformanceFlags::default()
        );
        let slow = performance_flags(LinkProfile::Slow);
        assert_eq!(
            slow,
            PerformanceFlags::DISABLE_WALLPAPER
                | PerformanceFlags::DISABLE_FULLWINDOWDRAG
                | PerformanceFlags::DISABLE_MENUANIMATIONS
                | PerformanceFlags::DISABLE_THEMING
                | PerformanceFlags::DISABLE_CURSOR_SHADOW
        );
        for off in [
            PerformanceFlags::ENABLE_FONT_SMOOTHING,
            PerformanceFlags::ENABLE_DESKTOP_COMPOSITION,
            PerformanceFlags::RESERVED1,
            PerformanceFlags::RESERVED2,
        ] {
            assert!(!slow.intersects(off));
        }
    }

    #[test]
    fn tune_socket_sets_nodelay_keepalive_and_time_limits() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        tune_socket(&tcp).unwrap();
        assert!(tcp.nodelay().unwrap());
        assert_eq!(tcp.write_timeout().unwrap(), Some(WRITE_TIMEOUT));
        let sock = socket2::SockRef::from(&tcp);
        assert!(sock.keepalive().unwrap());
        #[cfg(target_os = "linux")]
        {
            assert_eq!(sock.tcp_keepalive_time().unwrap(), KEEPALIVE_IDLE);
            assert_eq!(sock.tcp_keepalive_interval().unwrap(), KEEPALIVE_INTERVAL);
            assert_eq!(sock.tcp_user_timeout().unwrap(), Some(UNCONFIRMED_LIMIT));
        }
    }

    #[test]
    fn mouse_buttons_map_and_unknown_are_ignored() {
        assert_eq!(
            operations_for(&ToWorker::MouseButton {
                button: 0,
                down: true
            })
            .len(),
            1
        );
        assert_eq!(
            operations_for(&ToWorker::MouseButton {
                button: 9,
                down: true
            })
            .len(),
            0
        );
        assert_eq!(operations_for(&ToWorker::MouseMove { x: 1, y: 2 }).len(), 1);
    }

    #[test]
    fn ctrl_alt_del_presses_and_releases_in_order() {
        let ops = operations_for(&ToWorker::CtrlAltDel);
        assert_eq!(ops.len(), 6);
        assert!(matches!(ops[0], Operation::KeyPressed(_)));
        assert!(matches!(ops[5], Operation::KeyReleased(_)));
    }

    #[test]
    fn control_commands_produce_no_input() {
        assert!(operations_for(&ToWorker::Close).is_empty());
        assert!(operations_for(&ToWorker::ClipFetchFiles).is_empty());
    }

    #[test]
    fn large_dirty_area_is_split_into_strips_under_the_limit() {
        let (iw, ih) = (10u16, 7u16);
        // A 4x7 rectangle from column 2; the limit allows 2 rows (32 B) per strip.
        let parts = strips(iw, ih, (2, 0, 5, 6), 40);
        assert_eq!(parts.len(), 4);
        assert!(parts.iter().all(|p| p.x == 2 && p.width == 4));
        assert_eq!(
            parts.iter().map(|p| (p.y, p.height)).collect::<Vec<_>>(),
            [(0, 2), (2, 2), (4, 2), (6, 1)]
        );
        let whole = strips(iw, ih, (2, 0, 5, 6), usize::MAX);
        assert_eq!(
            whole,
            [Area {
                x: 2,
                y: 0,
                width: 4,
                height: 7
            }]
        );
        // Beyond the image: clipped to it, or nothing.
        assert_eq!(strips(iw, ih, (8, 5, 20, 20), usize::MAX)[0].height, 2);
        assert!(strips(iw, ih, (10, 0, 12, 3), usize::MAX).is_empty());
    }

    /// A certificate and RSA key pair generated on the fly by `openssl` (DER).
    fn openssl_pair(
        dir: &std::path::Path,
        name: &str,
    ) -> Option<(
        rustls::pki_types::CertificateDer<'static>,
        rustls::pki_types::PrivateKeyDer<'static>,
    )> {
        let run = |args: &[&str]| {
            std::process::Command::new("openssl")
                .args(args)
                .current_dir(dir)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };
        let (key, cert) = (format!("{name}.key.pem"), format!("{name}.crt.pem"));
        let (key_der, cert_der) = (format!("{name}.key.der"), format!("{name}.crt.der"));
        let made = run(&[
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=test",
            "-keyout", &key, "-out", &cert,
        ]) && run(&["x509", "-in", &cert, "-outform", "DER", "-out", &cert_der])
            && run(&[
                "pkcs8", "-topk8", "-nocrypt", "-in", &key, "-outform", "DER", "-out", &key_der,
            ]);
        if !made {
            return None;
        }
        let cert = std::fs::read(dir.join(cert_der)).ok()?;
        let key = std::fs::read(dir.join(key_der)).ok()?;
        Some((
            rustls::pki_types::CertificateDer::from(cert),
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                key,
            )),
        ))
    }

    #[derive(Debug)]
    struct FixedCert(Arc<rustls::sign::CertifiedKey>);

    impl rustls::server::ResolvesServerCert for FixedCert {
        fn resolve(
            &self,
            _: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    /// A local TLS server that presents `cert` and signs with the key `key`. Accepts one
    /// connection.
    fn tls_server(
        version: &'static rustls::SupportedProtocolVersion,
        cert: rustls::pki_types::CertificateDer<'static>,
        key: &rustls::pki_types::PrivateKeyDer<'static>,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(key).unwrap();
        let certified = Arc::new(rustls::sign::CertifiedKey::new(vec![cert], signing));
        let server_config = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[version])
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(FixedCert(certified))),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut conn = rustls::ServerConnection::new(server_config).unwrap();
            while conn.is_handshaking() {
                if conn.complete_io(&mut stream).is_err() {
                    break;
                }
            }
        });
        (addr, server)
    }

    fn tls_client_stream(addr: std::net::SocketAddr) -> TcpStream {
        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
    }

    /// TLS handshake of the RDP client (rustls) with a local server that presents `cert` and signs
    /// with the key `key`. Returns the result on the client side.
    fn handshake_with(
        version: &'static rustls::SupportedProtocolVersion,
        cert: rustls::pki_types::CertificateDer<'static>,
        key: &rustls::pki_types::PrivateKeyDer<'static>,
    ) -> io::Result<()> {
        let (addr, server) = tls_server(version, cert, key);
        let client = rustls::ClientConnection::new(
            Arc::new(tls_client_config()),
            "localhost".try_into().unwrap(),
        )
        .unwrap();
        let mut tls = rustls::StreamOwned::new(client, tls_client_stream(addr));
        let result = tls.flush();
        drop(tls);
        server.join().unwrap();
        result
    }

    /// The same handshake the fallback way, that is with the system library.
    #[cfg(not(windows))]
    fn system_handshake_with(
        version: &'static rustls::SupportedProtocolVersion,
        cert: rustls::pki_types::CertificateDer<'static>,
        key: &rustls::pki_types::PrivateKeyDer<'static>,
    ) -> anyhow::Result<Vec<u8>> {
        let (addr, server) = tls_server(version, cert, key);
        let sock = sock::Sock::new(tls_client_stream(addr), Duration::from_secs(5));
        let result = tls::connect_system(sock, "localhost").map(|system| system.cert);
        server.join().unwrap();
        result
    }

    /// The certificate fingerprint makes sense only when the server proves that it has the private
    /// key of this certificate. A man in the middle knows someone else's certificate (it is public)
    /// but signs with its own key: such a handshake must fail, otherwise the remembered fingerprint
    /// lets it through silently.
    #[test]
    fn tls_handshake_requires_key_matching_the_certificate() {
        let dir = std::env::temp_dir().join(format!("mrm-tls-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pairs = (
            openssl_pair(&dir, "server"),
            openssl_pair(&dir, "intermediate"),
        );
        let _ = std::fs::remove_dir_all(&dir);
        let (Some((server_cert, server_key)), Some((_, intruder_key))) = pairs else {
            eprintln!("skipped: no openssl command");
            return;
        };
        for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
            handshake_with(version, server_cert.clone(), &server_key)
                .unwrap_or_else(|e| panic!("{version:?}: the right server was rejected: {e}"));
            let forged = handshake_with(version, server_cert.clone(), &intruder_key);
            let Err(e) = forged else {
                panic!(
                    "{version:?}: a server without the private key of the certificate was accepted"
                );
            };
            let shown = handshake_error(e).to_string();
            assert!(shown.contains("private key"), "{version:?}: {shown}");
        }
    }

    /// The fallback way (the system library) does not judge the certificate chain, so the same rule
    /// must hold there too: a server without the private key of the certificate does not pass. On
    /// Windows we skip the test: Schannel as a client depends on system settings, and the test
    /// server is the same.
    #[cfg(not(windows))]
    #[test]
    fn system_tls_handshake_requires_key_matching_the_certificate() {
        let dir = std::env::temp_dir().join(format!("mrm-tls-sys-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pairs = (
            openssl_pair(&dir, "server"),
            openssl_pair(&dir, "intermediate"),
        );
        let _ = std::fs::remove_dir_all(&dir);
        let (Some((server_cert, server_key)), Some((_, intruder_key))) = pairs else {
            eprintln!("skipped: no openssl command");
            return;
        };
        for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
            let seen = system_handshake_with(version, server_cert.clone(), &server_key)
                .unwrap_or_else(|e| panic!("{version:?}: the right server was rejected: {e:#}"));
            assert_eq!(seen, server_cert.as_ref(), "{version:?}");
            assert!(
                system_handshake_with(version, server_cert.clone(), &intruder_key).is_err(),
                "{version:?}: a server without the private key of the certificate was accepted"
            );
        }
    }
}
