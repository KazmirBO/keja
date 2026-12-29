//! H.264 decoders for the graphics pipeline (EGFX, [MS-RDPEGFX] AVC420 and AVC444).
//!
//! The order is fixed: a hardware decoder of the graphics card first, then a software decoder of
//! the system, and when neither starts, the pipeline advertises no AVC capability set, so the
//! server sends the image in codecs that IronRDP decodes itself (RemoteFX, ClearCodec, planar).
//! Backends:
//!
//! - Linux: GStreamer (`gst` module). It is already a dependency of WebKitGTK, so the process adds
//!   no new library to the system. Hardware decoders are the elements of the "Hardware" class
//!   (VA-API `vah264dec` for AMD and Intel, NVDEC `nvh264dec` for NVIDIA, `v4l2slh264dec` on ARM
//!   boards); the software one is `avdec_h264` (gst-libav). Which of them exist
//!   depends on the installed plugins and on the driver, so the choice happens at run time.
//! - Windows: Media Foundation (`mf` module), with a D3D11 device (DXVA, any vendor) or without it
//!   (the software decoder of the system).
//! - macOS: no decoder yet (VideoToolbox would be the counterpart), so the pipeline advertises no
//!   AVC and the server sends the other codecs.
//!
//! A hardware decoder that fails during a session is replaced by the next one in the order. The new
//! decoder starts without reference pictures, so it waits for a key frame (an IDR picture) and the
//! process asks the server for a new stream.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ironrdp_egfx::decode::{
    DecodedFrame, DecoderError, DecoderFactory, DecoderResult, H264Decoder, Yuv420Frame,
};

#[cfg(target_os = "linux")]
mod gst;
#[cfg(windows)]
#[allow(unsafe_code)]
mod mf;
mod sps;
#[cfg(test)]
mod testdata;

/// Environment variable that forces one decoder (a GStreamer element name on Linux, `mf-hw` or
/// `mf-sw` on Windows) or turns H.264 off (`none`). For diagnosis; the user does not need it.
pub const ENV_DECODER: &str = "KEJA_H264_DECODER";

/// Consecutive decoding errors after which a decoder is replaced by the next one. A single error
/// can be a damaged picture from the server; a hardware decoder that lost its device fails on every
/// picture.
const FAILURES_BEFORE_SWITCH: u32 = 3;

/// Shortest time between two starts of the last decoder left: opening one takes a while and fills
/// the log, and a stream that is damaged itself fails in every decoder.
const REOPEN_PAUSE: Duration = Duration::from_secs(30);

/// One decoder implementation: decodes one access unit (Annex B) into the planes of exactly that
/// picture.
pub(crate) trait Backend: Send {
    fn decode(&mut self, access_unit: &[u8]) -> Result<Yuv420Frame, String>;
}

/// A decoder that can be started: its name for the log and the session bar, and whether it runs on
/// the graphics card.
#[derive(Clone)]
pub(crate) struct Candidate {
    pub name: String,
    pub hardware: bool,
    open: fn(&str) -> Result<Box<dyn Backend>, String>,
}

impl Candidate {
    // Only the platform modules and the tests make candidates; macOS has none yet.
    #[cfg_attr(not(any(target_os = "linux", windows, test)), allow(dead_code))]
    pub(crate) fn new(
        name: impl Into<String>,
        hardware: bool,
        open: fn(&str) -> Result<Box<dyn Backend>, String>,
    ) -> Self {
        Self {
            name: name.into(),
            hardware,
            open,
        }
    }

    fn open(&self) -> Result<Box<dyn Backend>, String> {
        (self.open)(&self.name)
    }
}

/// Most decoders alive at once in a session (one per surface with H.264). Windows maps one surface
/// per monitor; every decoder keeps reference pictures outside the memory limit of the process, so
/// a server must not be able to open dozens of them.
const MAX_CHAINS: usize = 4;

/// Most memory for the pictures kept by all the decoders of a session: it lies in the decoding
/// library or in the driver, where the memory limit of the process does not reach. Four 4K
/// surfaces with the most references the standard allows fit in it.
const MAX_PICTURE_BYTES: u64 = 1024 * 1024 * 1024;
/// Pictures of a decoder besides those kept for the stream: the one being decoded and the one
/// being shown.
const WORKING_PICTURES: u64 = 2;

/// Memory for the pictures of a stream (4:2:0, 12 bits per pixel).
fn picture_bytes(sps: &sps::Sps) -> u64 {
    let area = u64::from(sps.coded_width) * u64::from(sps.coded_height);
    (area * 3 / 2).saturating_mul(u64::from(sps.kept_pictures) + WORKING_PICTURES)
}

/// What the decoders report to the main loop of the session.
#[derive(Default)]
pub struct Status {
    /// The decoder of every live stream that has decoded a picture: (name, hardware).
    decoders: BTreeMap<u32, (String, bool)>,
    /// The decoder of the session (see [`Shared::decoded_by`]), when it changed since the last
    /// [`Shared::take_report`].
    report: Option<(String, bool)>,
    /// The last reported decoder, so that the same one is not reported again.
    reported: Option<(String, bool)>,
    /// Entries for the diagnostic log.
    log: Vec<String>,
    /// A decoder waits for a key frame: the main loop should ask the server for a new stream.
    key_frame: bool,
    /// Decoders that failed in this session: chains for further surfaces skip them.
    failed: Vec<String>,
    /// Decoders alive now ([`MAX_CHAINS`]).
    chains: usize,
    /// The largest coded picture area accepted, from the desktop size (0 = not known yet).
    max_area: u64,
    /// A picture larger than `max_area` was already logged.
    too_large_logged: bool,
    /// An SPS that cannot be read was already logged.
    unreadable_logged: bool,
    /// Memory for the pictures of every live stream ([`MAX_PICTURE_BYTES`]).
    picture_bytes: HashMap<u32, u64>,
    /// A stream over the limit was already logged.
    memory_logged: bool,
    /// Number of the last H.264 stream (one per chain, for the log).
    streams: u32,
    /// Pictures of the graphics pipeline by codec: the codec, pictures and pixels.
    codecs: Vec<(String, u64, u64)>,
}

/// State shared by the decoders of a session (one per surface) and the main loop.
#[derive(Clone, Default)]
pub struct Shared(Arc<Mutex<Status>>);

impl Shared {
    fn with<R>(&self, f: impl FnOnce(&mut Status) -> R) -> R {
        // A decoder that panicked under the lock left consistent data (only fields are set).
        let mut guard = self.0.lock().unwrap_or_else(|p| p.into_inner());
        f(&mut guard)
    }

    pub(crate) fn log(&self, message: String) {
        self.with(|s| s.log.push(message));
    }

    /// A stream decoded a picture. The session has one decoder to show: the first one that works on
    /// the processor, when any stream has such, otherwise the one of the first stream. Two streams
    /// with different decoders would otherwise replace each other in the report at every picture.
    fn decoded_by(&self, stream: u32, name: &str, hardware: bool) {
        self.with(|s| {
            if s.decoders
                .get(&stream)
                .is_none_or(|(n, h)| n != name || *h != hardware)
            {
                s.decoders.insert(stream, (name.to_owned(), hardware));
            }
            let shown = s
                .decoders
                .values()
                .find(|(_, hardware)| !hardware)
                .or_else(|| s.decoders.values().next());
            if shown != s.reported.as_ref() {
                s.reported = shown.cloned();
                s.report.clone_from(&s.reported);
            }
        });
    }

    /// Logs the first SPS that cannot be read.
    fn unreadable_sps(&self, stream: u32) {
        self.with(|s| {
            if !std::mem::replace(&mut s.unreadable_logged, true) {
                s.log.push(format!(
                    "H.264 stream {stream}: the parameters from the server are unreadable; such pictures are skipped"
                ));
            }
        });
    }

    fn want_key_frame(&self) {
        self.with(|s| s.key_frame = true);
    }

    fn mark_failed(&self, name: &str) {
        self.with(|s| {
            if !s.failed.iter().any(|n| n == name) {
                s.failed.push(name.to_owned());
            }
        });
    }

    fn failed(&self) -> Vec<String> {
        self.with(|s| s.failed.clone())
    }

    /// Whether a coded picture of this size may go to a decoder. Logs the first refusal.
    fn size_allowed(&self, width: u32, height: u32) -> bool {
        self.with(|s| {
            let limit = if s.max_area == 0 {
                u64::from(crate::MAX_DESKTOP_PIXELS)
            } else {
                s.max_area
            };
            let ok = u64::from(width) * u64::from(height) <= limit;
            if !ok && !s.too_large_logged {
                s.too_large_logged = true;
                s.log.push(format!(
                    "H.264: the server sent a {width} x {height} stream, larger than the desktop; such pictures are skipped"
                ));
            }
            ok
        })
    }

    /// Reserves the memory for the pictures of a stream in place of its previous reservation; false
    /// when the streams of the session together would take too much. Logs the first refusal.
    fn reserve(&self, stream: u32, bytes: u64) -> bool {
        self.with(|s| {
            let others: u64 = s
                .picture_bytes
                .iter()
                .filter(|(id, _)| **id != stream)
                .map(|(_, b)| b)
                .sum();
            let ok = others.saturating_add(bytes) <= MAX_PICTURE_BYTES;
            if ok {
                s.picture_bytes.insert(stream, bytes);
            } else if !s.memory_logged {
                s.memory_logged = true;
                s.log.push(format!(
                    "H.264 stream {stream}: its pictures would take {} MiB, over the limit of the session; they are skipped",
                    bytes / (1024 * 1024)
                ));
            }
            ok
        })
    }

    fn next_stream(&self) -> u32 {
        self.with(|s| {
            s.streams += 1;
            s.streams
        })
    }

    /// A picture of the graphics pipeline painted with `codec`. The first picture of every codec
    /// goes to the log, so the log shows which codecs the server really sends (a negotiated AVC
    /// does not mean that the server uses it).
    pub fn codec_used(&self, codec: &str, width: u16, height: u16) {
        let pixels = u64::from(width) * u64::from(height);
        self.with(|s| {
            if let Some(entry) = s.codecs.iter_mut().find(|(c, ..)| c == codec) {
                entry.1 += 1;
                entry.2 += pixels;
            } else {
                s.codecs.push((codec.to_owned(), 1, pixels));
                s.log.push(format!(
                    "graphics pipeline: first picture in {codec} ({width}x{height})"
                ));
            }
        });
    }

    /// Pictures of the graphics pipeline by codec, for the end of the session; `None` when the
    /// pipeline painted nothing (a server without it uses bitmaps and RemoteFX).
    pub fn codec_summary(&self) -> Option<String> {
        self.with(|s| {
            if s.codecs.is_empty() {
                return None;
            }
            let parts: Vec<String> = s
                .codecs
                .iter()
                .map(|(codec, pictures, pixels)| {
                    format!("{codec} {pictures} ({} kpx)", pixels / 1000)
                })
                .collect();
            Some(format!(
                "graphics pipeline: pictures by codec: {}",
                parts.join(", ")
            ))
        })
    }

    /// The desktop size: the coded pictures may be at most this large (rounded up to whole
    /// macroblocks).
    pub fn set_desktop(&self, width: u32, height: u32) {
        let area = u64::from(width.div_ceil(16) * 16) * u64::from(height.div_ceil(16) * 16);
        self.with(|s| s.max_area = area);
    }

    /// The decoder of the session, when it changed: (name, hardware).
    pub fn take_report(&self) -> Option<(String, bool)> {
        self.with(|s| s.report.take())
    }

    pub fn take_log(&self) -> Vec<String> {
        self.with(|s| std::mem::take(&mut s.log))
    }

    /// Whether a decoder waits for a key frame (once per request).
    pub fn take_key_frame(&self) -> bool {
        self.with(|s| std::mem::replace(&mut s.key_frame, false))
    }
}

/// The candidates left after the forced choice ([`ENV_DECODER`]) and the acceleration setting.
fn select(all: Vec<Candidate>, forced: Option<&str>, hardware: bool) -> Vec<Candidate> {
    let list: Vec<Candidate> = match forced {
        Some("none") => Vec::new(),
        Some(name) => all.into_iter().filter(|c| c.name == name).collect(),
        None => all,
    };
    list.into_iter()
        .filter(|c| hardware || !c.hardware)
        .collect()
}

#[cfg(target_os = "linux")]
fn platform_candidates() -> Vec<Candidate> {
    gst::candidates()
}

#[cfg(windows)]
fn platform_candidates() -> Vec<Candidate> {
    mf::candidates()
}

#[cfg(not(any(target_os = "linux", windows)))]
fn platform_candidates() -> Vec<Candidate> {
    Vec::new()
}

/// Decoder for the pipeline: the first candidate that starts, replaced by the next one after
/// repeated errors.
///
/// A decoder that starts in the middle of a stream has no reference pictures, so until the first
/// picture it gets only access units with an IDR picture; the others are skipped without counting
/// as its errors, and the main loop asks the server for a new stream ([`Shared::take_key_frame`]).
/// The last parameter sets of the stream are kept and put before an IDR that comes without them.
pub struct Chain {
    current: Option<(Candidate, Box<dyn Backend>)>,
    rest: VecDeque<Candidate>,
    /// All candidates, for a new start after a reset when none was left.
    all: Vec<Candidate>,
    failures: u32,
    /// The current decoder has not decoded a picture yet, or a picture was skipped, so an IDR is
    /// needed.
    need_key: bool,
    /// When the last decoder left was started again after errors ([`REOPEN_PAUSE`]).
    reopened: Option<Instant>,
    sps: Option<Vec<u8>>,
    pps: Option<Vec<u8>>,
    /// Coded size from the last SPS.
    coded: Option<(u32, u32)>,
    /// Every SPS the decoder got, by its identifier: a later access unit may refer to any of them,
    /// so all of them are checked against the desktop and the memory for the pictures.
    sps_by_id: HashMap<u32, sps::Sps>,
    shared: Shared,
    /// The planes of the last picture: `decode` (RGBA) is not used by the pipeline, because the
    /// chain returns planes (`supports_yuv420`), but the trait requires it.
    scratch: Option<Yuv420Frame>,
    /// Number of the stream in the session, for the log.
    stream: u32,
    /// The current decoder already decoded a picture (its first one goes to the log).
    first_logged: bool,
    /// Counters of the current stream, logged when it ends.
    stats: StreamStats,
}

/// What happened to the access units of one stream.
#[derive(Default)]
struct StreamStats {
    decoded: u64,
    /// Skipped while a decoder waited for a key frame.
    skipped: u64,
    errors: u64,
}

impl Chain {
    pub fn new(candidates: Vec<Candidate>, shared: Shared) -> Self {
        let failed = shared.failed();
        let all: Vec<Candidate> = candidates
            .into_iter()
            .filter(|c| !failed.contains(&c.name))
            .collect();
        shared.with(|s| s.chains += 1);
        let stream = shared.next_stream();
        Self {
            current: None,
            rest: all.clone().into(),
            all,
            failures: 0,
            need_key: true,
            reopened: None,
            sps: None,
            pps: None,
            coded: None,
            sps_by_id: HashMap::new(),
            shared,
            scratch: None,
            stream,
            first_logged: false,
            stats: StreamStats::default(),
        }
    }

    /// Starts the next candidate in the order; false when none is left. `why` says in the log what
    /// the decoder starts for.
    fn start_next(&mut self, why: &str) -> bool {
        while let Some(candidate) = self.rest.pop_front() {
            match candidate.open() {
                Ok(backend) => {
                    self.shared.log(format!(
                        "H.264 stream {}: decoder {} ({}) started {why}",
                        self.stream,
                        candidate.name,
                        if candidate.hardware {
                            "graphics card"
                        } else {
                            "processor"
                        }
                    ));
                    self.current = Some((candidate, backend));
                    self.failures = 0;
                    self.need_key = true;
                    self.first_logged = false;
                    return true;
                }
                Err(e) => self.shared.log(format!(
                    "H.264 stream {}: decoder {} did not start: {e}",
                    self.stream, candidate.name
                )),
            }
        }
        self.current = None;
        false
    }

    /// Logs the counters of the stream that ends (when anything came in it) and zeroes them.
    fn log_stats(&mut self) {
        let stats = std::mem::take(&mut self.stats);
        if stats.decoded + stats.skipped + stats.errors == 0 {
            return;
        }
        self.shared.log(format!(
            "H.264 stream {}: ended: pictures decoded {}, skipped while waiting for a key frame {}, decoding errors {}",
            self.stream, stats.decoded, stats.skipped, stats.errors
        ));
    }

    /// Remembers the parameter sets of the access unit and checks the coded size; false when the
    /// picture is too large to decode.
    fn note_parameter_sets(&mut self, access_unit: &[u8]) -> bool {
        // Every SPS of the access unit goes to the decoder, not only the last one, and one that
        // cannot be read could hide any size: such an access unit is not decoded.
        for nal in sps::nal_units(access_unit).filter(|n| sps::nal_type(n) == sps::NAL_SPS) {
            let Some(parsed) = sps::parse(nal) else {
                self.shared.unreadable_sps(self.stream);
                return false;
            };
            let size = (parsed.coded_width, parsed.coded_height);
            if !self.shared.size_allowed(size.0, size.1) {
                return false;
            }
            let bytes = self
                .sps_by_id
                .values()
                .filter(|s| s.id != parsed.id)
                .chain([&parsed])
                .map(picture_bytes)
                .max()
                .unwrap_or(0);
            if !self.shared.reserve(self.stream, bytes) {
                return false;
            }
            self.sps_by_id.insert(parsed.id, parsed);
            self.coded = Some(size);
            self.sps = Some(nal.to_vec());
        }
        let (_, pps) = sps::parameter_sets(access_unit);
        if let Some(pps) = pps {
            self.pps = Some(pps.to_vec());
        }
        // The desktop may have shrunk since an SPS was accepted.
        self.sps_by_id
            .values()
            .all(|s| self.shared.size_allowed(s.coded_width, s.coded_height))
    }

    /// The access unit for a decoder that waits for a key frame: `None` without an IDR picture,
    /// otherwise with the remembered parameter sets when it has none of its own.
    fn key_unit<'a>(&self, access_unit: &'a [u8]) -> Option<Cow<'a, [u8]>> {
        if !sps::has_idr(access_unit) {
            return None;
        }
        let (sps, pps) = sps::parameter_sets(access_unit);
        if sps.is_some() && pps.is_some() {
            return Some(Cow::Borrowed(access_unit));
        }
        let mut out = Vec::with_capacity(access_unit.len() + 64);
        for unit in [
            sps.is_none().then_some(self.sps.as_deref()).flatten(),
            pps.is_none().then_some(self.pps.as_deref()).flatten(),
        ]
        .into_iter()
        .flatten()
        {
            out.extend_from_slice(&[0, 0, 0, 1]);
            out.extend_from_slice(unit);
        }
        out.extend_from_slice(access_unit);
        Some(Cow::Owned(out))
    }

    /// A picture that must not go to the decoder. The next pictures build on it, so the stream has
    /// to start again.
    fn refused(&mut self) -> DecoderError {
        self.stats.errors += 1;
        self.need_key = true;
        self.shared.want_key_frame();
        DecoderError::msg("the H.264 parameters are unreadable or the pictures are too large")
    }

    fn decode_planes(&mut self, data: &[u8]) -> DecoderResult<Yuv420Frame> {
        if self.current.is_none() && !self.start_first() {
            return Err(DecoderError::msg("no H.264 decoder is available"));
        }
        let access_unit = annex_b(data);
        if !self.note_parameter_sets(&access_unit) {
            return Err(self.refused());
        }
        // The key unit borrows the access unit when it already has its parameter sets, so it is
        // copied only when they are put in front.
        let keyed;
        let access_unit: &[u8] = if self.need_key {
            match self.key_unit(&access_unit) {
                Some(unit) => {
                    // The remembered parameter sets may come from before a reset, when the desktop
                    // was larger.
                    if matches!(unit, Cow::Owned(_)) && !self.note_parameter_sets(&unit) {
                        return Err(self.refused());
                    }
                    keyed = unit;
                    &keyed
                }
                None => {
                    self.stats.skipped += 1;
                    self.shared.want_key_frame();
                    return Err(DecoderError::msg("the H.264 decoder waits for a key frame"));
                }
            }
        } else {
            &access_unit
        };
        // Every picture comes out at once also from decoders that would hold one back (see
        // `sps`); the pictures stay the same.
        let access_unit = sps::low_delay(access_unit);
        let Some((candidate, backend)) = self.current.as_mut() else {
            return Err(DecoderError::msg("no H.264 decoder is available"));
        };
        match backend.decode(&access_unit) {
            Ok(picture) => {
                self.failures = 0;
                self.need_key = false;
                self.stats.decoded += 1;
                self.shared
                    .decoded_by(self.stream, &candidate.name, candidate.hardware);
                if !self.first_logged {
                    self.first_logged = true;
                    let size = self
                        .coded
                        .map_or_else(|| "size unknown".to_owned(), |(w, h)| format!("{w}x{h}"));
                    self.shared.log(format!(
                        "H.264 stream {}: first picture ({size}) decoded by {}",
                        self.stream, candidate.name
                    ));
                }
                Ok(picture)
            }
            Err(e) => {
                self.failures += 1;
                self.stats.errors += 1;
                // The skipped picture leaves the old content of the screen behind, and the next ones
                // build on it: also a single error needs a new stream.
                self.shared.want_key_frame();
                let name = candidate.name.clone();
                if self.failures >= FAILURES_BEFORE_SWITCH {
                    self.switch(&name, &e);
                }
                Err(DecoderError::msg(format!("{name}: {e}")))
            }
        }
    }

    /// Starts a decoder for a stream that has none. The last decoder left that did not start again
    /// is tried again only after [`REOPEN_PAUSE`].
    fn start_first(&mut self) -> bool {
        let Some(at) = self.reopened else {
            return self.start_next("for the first picture of the stream");
        };
        at.elapsed() >= REOPEN_PAUSE && self.reopen()
    }

    /// Starts the last decoder left from scratch: one that lost its device (or a GStreamer pipeline
    /// that failed) refuses every further picture. The candidate stays in the order, so that a
    /// start that failed can be repeated.
    fn reopen(&mut self) -> bool {
        if let Some((candidate, backend)) = self.current.take() {
            discard(backend);
            self.rest.push_front(candidate);
        }
        self.reopened = Some(Instant::now());
        let last = self.rest.front().cloned();
        let started = self.start_next("again after repeated errors");
        if !started {
            self.rest.extend(last);
        }
        started
    }

    /// The current decoder failed too many times: the next one starts and waits for a key frame.
    /// When no other one starts, it is kept and started again (a software decoder that fails is
    /// almost always a damaged stream, not a broken decoder), so the chain never ends up without a
    /// decoder while AVC is negotiated.
    fn switch(&mut self, name: &str, error: &str) {
        let last = self.rest.is_empty();
        self.shared.log(format!(
            "H.264 stream {}: decoder {name} failed {} times in a row ({error}), {}",
            self.stream,
            self.failures,
            if last {
                "no other decoder, waiting for a key frame"
            } else {
                "switching to the next one"
            }
        ));
        self.shared.want_key_frame();
        if !last && let Some((candidate, backend)) = self.current.take() {
            discard(backend);
            if self.start_next(&format!("in place of {name}")) {
                self.shared.mark_failed(name);
                return;
            }
            self.rest.push_front(candidate);
        }
        self.failures = 0;
        self.need_key = true;
        if self.reopened.is_none_or(|at| at.elapsed() >= REOPEN_PAUSE) {
            self.reopen();
        }
    }
}

/// Ends a decoder without waiting for it: stopping a decoder stuck in a driver call could block the
/// session for good. On Windows the decoder is released on the session thread, because its COM objects
/// may belong to the apartment of that thread.
fn discard(backend: Box<dyn Backend>) {
    if cfg!(windows) {
        drop(backend);
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("h264-discard".into())
        .spawn(move || drop(backend));
    // Without a thread the decoder is dropped here (the closure is dropped with the error).
    drop(spawned);
}

impl Drop for Chain {
    fn drop(&mut self) {
        self.log_stats();
        self.shared.with(|s| {
            s.chains = s.chains.saturating_sub(1);
            s.picture_bytes.remove(&self.stream);
            s.decoders.remove(&self.stream);
        });
        if let Some((_, backend)) = self.current.take() {
            discard(backend);
        }
    }
}

impl H264Decoder for Chain {
    fn decode(&mut self, data: &[u8]) -> DecoderResult<DecodedFrame> {
        let picture = self.decode_planes(data)?;
        let frame = picture.to_rgba();
        self.scratch = Some(picture);
        Ok(frame)
    }

    fn decode_yuv420(&mut self, data: &[u8]) -> DecoderResult<Yuv420Frame> {
        self.decode_planes(data)
    }

    fn supports_yuv420(&self) -> bool {
        true
    }

    // The pipeline asks when its channel opens (the first decoder: whether to advertise AVC) and
    // for every further surface that sends H.264 (a decoder from the factory).
    fn wait_until_ready(&mut self) -> bool {
        self.current.is_some() || self.start_next("when the stream was opened")
    }

    // The pipeline resets the decoder of a surface that was deleted or created anew, and all
    // decoders at a reset of the protocol (`request_protocol_reset`). Reset Graphics (a change of
    // the desktop size) does not reset them: the surfaces and their streams go on.
    fn reset(&mut self) {
        self.log_stats();
        // The new decoder does not know the parameter sets of the previous stream, so their size and
        // memory do not count any more. The last SPS and PPS stay for a server that starts with an
        // IDR alone; they are checked again when they are used.
        self.sps_by_id.clear();
        self.coded = None;
        self.shared.with(|s| s.picture_bytes.remove(&self.stream));
        // A new stream starts with a key frame: the same decoder is started again from scratch,
        // without the reference pictures of the previous stream. When none was left, the order
        // starts over (minus the decoders that failed in this session).
        match self.current.take() {
            Some((candidate, backend)) => {
                discard(backend);
                self.rest.push_front(candidate);
            }
            None if self.rest.is_empty() => {
                let failed = self.shared.failed();
                self.rest = self
                    .all
                    .iter()
                    .filter(|c| !failed.contains(&c.name))
                    .cloned()
                    .collect();
            }
            None => {}
        }
        self.reopened = None;
        self.start_next("after a reset of the stream (a surface deleted or created anew, or a reset of the graphics pipeline)");
    }
}

/// Factory of decoders for the surfaces of a session (one stream per surface) and the decoder for
/// the first surface. `None` when there is no candidate at all.
pub fn pipeline_decoders(
    hardware: bool,
    shared: &Shared,
) -> Option<(Box<dyn H264Decoder>, DecoderFactory)> {
    let forced = std::env::var(ENV_DECODER).ok().filter(|v| !v.is_empty());
    let list = select(platform_candidates(), forced.as_deref(), hardware);
    if list.is_empty() {
        shared.log(match (forced, hardware) {
            (Some(value), _) => format!(
                "H.264: {ENV_DECODER}={value} leaves no decoder, the server sends the image without H.264"
            ),
            (None, true) => {
                "H.264: no decoder in the system, the server sends the image without H.264".into()
            }
            (None, false) => "H.264: hardware acceleration is off and there is no software decoder, the server sends the image without H.264".into(),
        });
        return None;
    }
    let first: Box<dyn H264Decoder> = Box::new(Chain::new(list.clone(), shared.clone()));
    let shared = shared.clone();
    let factory: DecoderFactory = Box::new(move || {
        if shared.with(|s| s.chains) >= MAX_CHAINS {
            shared.log(format!(
                "H.264: the server opened more than {MAX_CHAINS} H.264 surfaces, the others are skipped"
            ));
            return None;
        }
        Some(Box::new(Chain::new(list.clone(), shared.clone())) as Box<dyn H264Decoder>)
    });
    Some((first, factory))
}

/// The access unit as an Annex B stream. The specification requires Annex B, but some servers send
/// NAL units with a 4-byte length prefix (AVC format); those are rewritten with start codes.
pub(crate) fn annex_b(data: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if data.starts_with(&[0, 0, 1]) || data.starts_with(&[0, 0, 0, 1]) {
        return std::borrow::Cow::Borrowed(data);
    }
    let mut out = Vec::with_capacity(data.len() + 16);
    let mut rest = data;
    while rest.len() >= 4 {
        let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        let Some(nal) = rest.get(4..4 + len) else {
            // Neither a start code nor a valid length: we pass the data on unchanged and the
            // decoder reports the error.
            return std::borrow::Cow::Borrowed(data);
        };
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(nal);
        rest = &rest[4 + len..];
    }
    if !rest.is_empty() {
        return std::borrow::Cow::Borrowed(data);
    }
    std::borrow::Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame() -> Yuv420Frame {
        Yuv420Frame::new(2, 2, vec![16; 4], 2, vec![128], vec![128], 1).unwrap()
    }

    struct Fake {
        fail: bool,
    }

    impl Backend for Fake {
        fn decode(&mut self, _au: &[u8]) -> Result<Yuv420Frame, String> {
            if self.fail {
                Err("device lost".into())
            } else {
                Ok(frame())
            }
        }
    }

    fn open_failing(_: &str) -> Result<Box<dyn Backend>, String> {
        Ok(Box::new(Fake { fail: true }))
    }

    fn open_working(_: &str) -> Result<Box<dyn Backend>, String> {
        Ok(Box::new(Fake { fail: false }))
    }

    fn open_missing(_: &str) -> Result<Box<dyn Backend>, String> {
        Err("no device".into())
    }

    const IDR: &[u8] = &[0, 0, 0, 1, 0x65, 0x88];

    #[test]
    fn annex_b_is_passed_through() {
        assert!(matches!(annex_b(IDR), std::borrow::Cow::Borrowed(_)));
        assert!(matches!(
            annex_b(&[0, 0, 1, 0x65]),
            std::borrow::Cow::Borrowed(_)
        ));
    }

    #[test]
    fn length_prefixed_units_get_start_codes() {
        let avc = [0, 0, 0, 2, 0x67, 0x42, 0, 0, 0, 1, 0x68];
        assert_eq!(
            annex_b(&avc).as_ref(),
            &[0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x68]
        );
    }

    #[test]
    fn broken_length_is_left_to_the_decoder() {
        let bad = [0, 0, 0, 9, 0x67];
        assert_eq!(annex_b(&bad).as_ref(), &bad);
        let trailing = [0, 0, 0, 1, 0x67, 0xff];
        assert_eq!(annex_b(&trailing).as_ref(), &trailing);
    }

    #[test]
    fn missing_hardware_falls_back_to_software() {
        let shared = Shared::default();
        let mut chain = Chain::new(
            vec![
                Candidate::new("gpu", true, open_missing),
                Candidate::new("cpu", false, open_working),
            ],
            shared.clone(),
        );
        assert!(chain.wait_until_ready());
        assert!(chain.decode_yuv420(IDR).is_ok());
        assert_eq!(shared.take_report(), Some(("cpu".into(), false)));
        // A decoder that got an IDR first needs no new stream.
        assert!(!shared.take_key_frame());
        let log = shared.take_log().join("\n");
        assert!(log.contains("gpu did not start: no device"), "{log}");
    }

    #[test]
    fn failing_hardware_is_replaced_after_repeated_errors() {
        let shared = Shared::default();
        let mut chain = Chain::new(
            vec![
                Candidate::new("gpu", true, open_failing),
                Candidate::new("cpu", false, open_working),
            ],
            shared.clone(),
        );
        assert!(chain.wait_until_ready());
        for _ in 0..FAILURES_BEFORE_SWITCH {
            assert!(chain.decode_yuv420(IDR).is_err());
        }
        assert!(shared.take_key_frame(), "the new decoder needs a key frame");
        assert!(chain.decode_yuv420(IDR).is_ok());
        assert_eq!(shared.take_report(), Some(("cpu".into(), false)));
    }

    #[test]
    fn single_error_keeps_the_decoder() {
        let shared = Shared::default();
        let mut chain = Chain::new(
            vec![
                Candidate::new("gpu", true, open_failing),
                Candidate::new("cpu", false, open_working),
            ],
            shared.clone(),
        );
        assert!(chain.decode_yuv420(IDR).is_err());
        assert!(
            shared.take_key_frame(),
            "the skipped picture leaves old content behind"
        );
        assert_eq!(
            chain.current.as_ref().map(|(c, _)| c.name.as_str()),
            Some("gpu")
        );
    }

    #[test]
    fn nothing_starts_means_no_avc() {
        let shared = Shared::default();
        let mut chain = Chain::new(vec![Candidate::new("gpu", true, open_missing)], shared);
        assert!(!chain.wait_until_ready());
        assert!(chain.decode_yuv420(IDR).is_err());
    }

    #[test]
    fn the_same_decoder_is_reported_once() {
        let shared = Shared::default();
        let mut chain = Chain::new(
            vec![Candidate::new("cpu", false, open_working)],
            shared.clone(),
        );
        chain.decode_yuv420(IDR).unwrap();
        assert!(shared.take_report().is_some());
        chain.decode_yuv420(IDR).unwrap();
        assert!(shared.take_report().is_none());
    }

    #[test]
    fn reset_starts_the_same_decoder_again() {
        let shared = Shared::default();
        let mut chain = Chain::new(
            vec![
                Candidate::new("gpu", true, open_working),
                Candidate::new("cpu", false, open_working),
            ],
            shared,
        );
        assert!(chain.wait_until_ready());
        chain.reset();
        assert_eq!(
            chain.current.as_ref().map(|(c, _)| c.name.as_str()),
            Some("gpu")
        );
        assert_eq!(chain.rest.len(), 1);
    }

    const P: &[u8] = &[0, 0, 0, 1, 0x41, 0x9a];

    #[test]
    fn a_new_decoder_waits_for_an_idr_without_counting_errors() {
        let shared = Shared::default();
        let mut chain = Chain::new(
            vec![
                Candidate::new("gpu", true, open_working),
                Candidate::new("cpu", false, open_working),
            ],
            shared.clone(),
        );
        for _ in 0..FAILURES_BEFORE_SWITCH + 2 {
            assert!(chain.decode_yuv420(P).is_err());
        }
        assert!(
            shared.take_key_frame(),
            "the main loop asks for a new stream"
        );
        assert_eq!(chain.failures, 0);
        assert!(chain.decode_yuv420(IDR).is_ok());
        assert!(
            chain.decode_yuv420(P).is_ok(),
            "after the IDR P pictures go through"
        );
        assert_eq!(shared.take_report(), Some(("gpu".into(), true)));
    }

    #[test]
    fn the_log_tells_why_a_decoder_starts_and_what_a_stream_did() {
        let shared = Shared::default();
        let mut chain = Chain::new(
            vec![Candidate::new("gpu", true, open_working)],
            shared.clone(),
        );
        assert!(chain.wait_until_ready());
        assert!(chain.decode_yuv420(P).is_err());
        assert!(chain.decode_yuv420(IDR).is_ok());
        chain.reset();
        drop(chain);
        let log = shared.take_log();
        assert_eq!(
            log,
            [
                "H.264 stream 1: decoder gpu (graphics card) started when the stream was opened",
                "H.264 stream 1: first picture (size unknown) decoded by gpu",
                "H.264 stream 1: ended: pictures decoded 1, skipped while waiting for a key frame 1, decoding errors 0",
                "H.264 stream 1: decoder gpu (graphics card) started after a reset of the stream (a surface deleted or created anew, or a reset of the graphics pipeline)",
            ]
        );
    }

    #[test]
    fn codecs_are_logged_once_and_summed_for_the_end_of_the_session() {
        let shared = Shared::default();
        assert_eq!(shared.codec_summary(), None);
        shared.codec_used("AVC420", 1920, 1080);
        shared.codec_used("AVC420", 64, 64);
        shared.codec_used("Planar", 100, 10);
        assert_eq!(
            shared.take_log(),
            [
                "graphics pipeline: first picture in AVC420 (1920x1080)",
                "graphics pipeline: first picture in Planar (100x10)",
            ]
        );
        assert_eq!(
            shared.codec_summary().as_deref(),
            Some("graphics pipeline: pictures by codec: AVC420 2 (2077 kpx), Planar 1 (1 kpx)")
        );
    }

    #[test]
    fn the_last_decoder_is_kept_and_waits_for_a_key_frame() {
        let shared = Shared::default();
        let mut chain = Chain::new(
            vec![Candidate::new("cpu", false, open_failing)],
            shared.clone(),
        );
        for _ in 0..FAILURES_BEFORE_SWITCH {
            assert!(chain.decode_yuv420(IDR).is_err());
        }
        assert!(shared.take_key_frame());
        assert!(chain.current.is_some(), "never left without a decoder");
        let log = shared.take_log().join("\n");
        assert!(
            log.contains("no other decoder, waiting for a key frame"),
            "{log}"
        );
        assert!(log.contains("started again after repeated errors"), "{log}");
        // A decoder that keeps failing is not opened over and over.
        for _ in 0..10 * FAILURES_BEFORE_SWITCH {
            assert!(chain.decode_yuv420(IDR).is_err());
        }
        let log = shared.take_log().join("\n");
        assert!(!log.contains("started"), "{log}");
    }

    thread_local! {
        /// How many times the decoders of a test were opened.
        static OPENED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    #[test]
    fn the_last_decoder_that_died_is_opened_again() {
        // The first instance is dead for good, like a GStreamer pipeline after an error; the second
        // does not start, the third works.
        fn open(_: &str) -> Result<Box<dyn Backend>, String> {
            let n = OPENED.get() + 1;
            OPENED.set(n);
            match n {
                1 => open_failing(""),
                2 => Err("busy".into()),
                _ => open_working(""),
            }
        }
        OPENED.set(0);
        let mut chain = Chain::new(vec![Candidate::new("hw", true, open)], Shared::default());
        for _ in 0..FAILURES_BEFORE_SWITCH + 20 {
            assert!(chain.decode_yuv420(IDR).is_err());
        }
        assert_eq!(OPENED.get(), 2, "the next try only after a pause");
        chain.reopened = None;
        assert!(chain.decode_yuv420(IDR).is_ok());
        assert_eq!(OPENED.get(), 3);
    }

    #[test]
    fn a_failed_decoder_stays_when_no_other_one_starts() {
        // The first instance is dead for good, the next one works; the software decoder is
        // registered in the system, but does not start.
        fn open(_: &str) -> Result<Box<dyn Backend>, String> {
            OPENED.set(OPENED.get() + 1);
            if OPENED.get() == 1 {
                open_failing("")
            } else {
                open_working("")
            }
        }
        OPENED.set(0);
        let shared = Shared::default();
        let list = vec![
            Candidate::new("gpu", true, open),
            Candidate::new("cpu", false, open_missing),
        ];
        let mut chain = Chain::new(list.clone(), shared.clone());
        for _ in 0..FAILURES_BEFORE_SWITCH {
            assert!(chain.decode_yuv420(IDR).is_err());
        }
        assert!(shared.take_key_frame());
        assert!(chain.decode_yuv420(IDR).is_ok());
        // The next surfaces do not lose the only decoder that starts.
        assert!(Chain::new(list, shared).wait_until_ready());
    }

    #[test]
    fn a_reset_forgets_the_sizes_of_the_previous_stream() {
        let shared = Shared::default();
        let mut chain = Chain::new(
            vec![Candidate::new("cpu", false, open_working)],
            shared.clone(),
        );
        shared.set_desktop(3840, 2160);
        let old = sps::Sps {
            id: 1,
            coded_width: 3840,
            coded_height: 2160,
            kept_pictures: 4,
        };
        assert!(shared.reserve(chain.stream, picture_bytes(&old)));
        chain.sps_by_id.insert(1, old);
        // The desktop shrinks, and the server starts a new stream with another SPS identifier.
        shared.set_desktop(80, 64);
        chain.reset();
        assert!(shared.with(|s| s.picture_bytes.is_empty()));
        assert!(chain.decode_yuv420(testdata::STREAM[0]).is_ok());
        assert!(!shared.take_log().join("\n").contains("larger than"));
    }

    #[test]
    fn remembered_parameter_sets_are_checked_against_the_new_desktop() {
        let shared = Shared::default();
        let mut chain = Chain::new(
            vec![Candidate::new("cpu", false, open_working)],
            shared.clone(),
        );
        assert!(chain.decode_yuv420(testdata::STREAM[0]).is_ok());
        shared.set_desktop(64, 48);
        chain.reset();
        // An IDR alone would get the remembered SPS, which is too large now.
        assert!(chain.decode_yuv420(IDR).is_err());
        assert!(shared.take_log().join("\n").contains("larger than"));
    }

    #[test]
    fn streams_on_different_decoders_give_one_report() {
        let shared = Shared::default();
        let stream = |name: &str, hardware| {
            Chain::new(
                vec![Candidate::new(name, hardware, open_working)],
                shared.clone(),
            )
        };
        let (mut a, mut b) = (stream("hw", true), stream("sw", false));
        a.decode_yuv420(IDR).unwrap();
        assert_eq!(shared.take_report(), Some(("hw".into(), true)));
        b.decode_yuv420(IDR).unwrap();
        assert_eq!(shared.take_report(), Some(("sw".into(), false)));
        for _ in 0..50 {
            a.decode_yuv420(IDR).unwrap();
            assert_eq!(shared.take_report(), None);
            b.decode_yuv420(IDR).unwrap();
            assert_eq!(shared.take_report(), None);
        }
        // Without the stream on the processor the session is on the graphics card again.
        drop(b);
        a.decode_yuv420(IDR).unwrap();
        assert_eq!(shared.take_report(), Some(("hw".into(), true)));
    }

    #[test]
    fn parameter_sets_are_put_before_a_bare_idr() {
        let shared = Shared::default();
        let mut chain = Chain::new(vec![Candidate::new("cpu", false, open_working)], shared);
        let stream = testdata::STREAM[0];
        assert!(chain.decode_yuv420(stream).is_ok());
        // The decoder starts again (a new surface stream), and the server sends an IDR without
        // SPS and PPS.
        chain.reset();
        let bare = sps::nal_units(stream)
            .find(|n| sps::nal_type(n) == 5)
            .map(|n| [&[0, 0, 0, 1][..], n].concat())
            .unwrap();
        let unit = chain.key_unit(&bare).unwrap();
        let units: Vec<&[u8]> = sps::nal_units(&unit).collect();
        let original: Vec<&[u8]> = sps::nal_units(stream).collect();
        assert_eq!(units, original);
    }

    #[test]
    fn a_picture_larger_than_the_desktop_is_skipped() {
        let shared = Shared::default();
        shared.set_desktop(64, 48);
        let mut chain = Chain::new(
            vec![Candidate::new("cpu", false, open_working)],
            shared.clone(),
        );
        // The test stream is coded as 80 x 64.
        assert!(chain.decode_yuv420(testdata::STREAM[0]).is_err());
        assert_eq!(chain.failures, 0, "not an error of the decoder");
        assert!(
            shared
                .take_log()
                .join("\n")
                .contains("larger than the desktop")
        );
        shared.set_desktop(66, 50);
        assert!(chain.decode_yuv420(testdata::STREAM[0]).is_ok());
    }

    #[test]
    fn an_unreadable_sps_does_not_reach_the_decoder() {
        let shared = Shared::default();
        let mut chain = Chain::new(
            vec![Candidate::new("cpu", false, open_working)],
            shared.clone(),
        );
        // An SPS cut after its first byte, before an IDR slice.
        let unit = [0, 0, 0, 1, 0x67, 0x64, 0, 0, 0, 1, 0x65, 0x88];
        assert!(chain.decode_yuv420(&unit).is_err());
        assert_eq!(chain.failures, 0, "not an error of the decoder");
        assert_eq!((chain.stats.decoded, chain.stats.errors), (0, 1));
        assert!(shared.take_key_frame(), "the skipped picture is missing");
        assert!(chain.decode_yuv420(&unit).is_err());
        let log = shared.take_log().join("\n");
        assert_eq!(log.matches("unreadable").count(), 1, "{log}");
        // A readable stream still works.
        assert!(chain.decode_yuv420(testdata::STREAM[0]).is_ok());
    }

    #[test]
    fn a_failed_decoder_is_skipped_by_new_chains_and_chains_are_limited() {
        let shared = Shared::default();
        let list = vec![
            Candidate::new("gpu", true, open_failing),
            Candidate::new("cpu", false, open_working),
        ];
        let mut chain = Chain::new(list.clone(), shared.clone());
        for _ in 0..FAILURES_BEFORE_SWITCH {
            let _ = chain.decode_yuv420(IDR);
        }
        let mut other = Chain::new(list.clone(), shared.clone());
        assert!(other.wait_until_ready());
        assert_eq!(
            other.current.as_ref().map(|(c, _)| c.name.as_str()),
            Some("cpu")
        );
        let more: Vec<Chain> = (0..MAX_CHAINS)
            .map(|_| Chain::new(list.clone(), shared.clone()))
            .collect();
        assert_eq!(shared.with(|s| s.chains), MAX_CHAINS + 2);
        drop(more);
        drop(other);
        assert_eq!(shared.with(|s| s.chains), 1);
    }

    #[test]
    fn the_streams_of_a_session_share_one_memory_limit() {
        let sps = |side: u32, kept_pictures| sps::Sps {
            id: 0,
            coded_width: side,
            coded_height: side,
            kept_pictures,
        };
        let shared = Shared::default();
        // The largest desktop with an ordinary stream fits, with the most references it does not.
        assert!(shared.reserve(1, picture_bytes(&sps(8192, 4))));
        assert!(!shared.reserve(1, picture_bytes(&sps(8192, 16))));
        // The first stream keeps its reservation, so a second one like it does not fit either.
        assert!(!shared.reserve(2, picture_bytes(&sps(8192, 4))));
        assert_eq!(shared.take_log().len(), 1, "logged once");
        // A smaller picture of the same stream takes the place of the previous one.
        assert!(shared.reserve(1, picture_bytes(&sps(1920, 4))));
        assert!(shared.reserve(2, picture_bytes(&sps(8192, 4))));
        // A stream that ends gives its share back.
        let mut chain = Chain::new(
            vec![Candidate::new("cpu", false, open_working)],
            Shared::default(),
        );
        let shared = chain.shared.clone();
        assert!(chain.decode_yuv420(testdata::STREAM[0]).is_ok());
        assert_eq!(shared.with(|s| s.picture_bytes.len()), 1);
        drop(chain);
        assert!(shared.with(|s| s.picture_bytes.is_empty()));
    }

    fn names(list: Vec<Candidate>) -> Vec<String> {
        list.into_iter().map(|c| c.name).collect()
    }

    fn platform() -> Vec<Candidate> {
        vec![
            Candidate::new("gpu", true, open_working),
            Candidate::new("cpu", false, open_working),
        ]
    }

    #[test]
    fn hardware_off_keeps_only_software() {
        assert_eq!(names(select(platform(), None, false)), ["cpu"]);
        assert_eq!(names(select(platform(), None, true)), ["gpu", "cpu"]);
    }

    #[test]
    fn forced_decoder_and_none() {
        assert_eq!(names(select(platform(), Some("cpu"), true)), ["cpu"]);
        assert!(select(platform(), Some("none"), true).is_empty());
        assert!(select(platform(), Some("missing"), true).is_empty());
        // Turning acceleration off wins over forcing a hardware decoder.
        assert!(select(platform(), Some("gpu"), false).is_empty());
    }
}
