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
//!   boards); software ones are `avdec_h264` (gst-libav) and `openh264dec`. Which of them exist
//!   depends on the installed plugins and on the driver, so the choice happens at run time.
//! - Windows: Media Foundation (`mf` module), with a D3D11 device (DXVA, any vendor) or without it
//!   (the software decoder of the system).
//!
//! A hardware decoder that fails during a session is replaced by the next one in the order, and the
//! process asks the server to draw the desktop again, because the new decoder starts without the
//! reference pictures and needs a key frame.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use ironrdp_egfx::decode::{
    DecodedFrame, DecoderError, DecoderFactory, DecoderResult, H264Decoder, Yuv420Frame,
};

#[cfg(target_os = "linux")]
mod gst;
#[cfg(windows)]
mod mf;
#[cfg(test)]
mod testdata;

/// Environment variable that forces one decoder (a GStreamer element name on Linux, `mf-hw` or
/// `mf-sw` on Windows) or turns H.264 off (`none`). For diagnosis; the user does not need it.
pub const ENV_DECODER: &str = "KEJA_H264_DECODER";

/// Consecutive decoding errors after which a decoder is replaced by the next one. A single error
/// can be a damaged picture from the server; a hardware decoder that lost its device fails on every
/// picture.
const FAILURES_BEFORE_SWITCH: u32 = 3;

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

/// What the decoders report to the main loop of the session.
#[derive(Default)]
pub struct Status {
    /// The decoder that decoded the last picture, when it changed since the last
    /// [`Shared::take_report`].
    report: Option<(String, bool)>,
    /// The last reported decoder, so that the same one is not reported again.
    reported: Option<(String, bool)>,
    /// Entries for the diagnostic log.
    log: Vec<String>,
    /// A decoder was replaced: the server should send the whole desktop again (a key frame).
    redraw: bool,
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

    fn log(&self, message: String) {
        self.with(|s| s.log.push(message));
    }

    fn decoded_by(&self, name: &str, hardware: bool) {
        self.with(|s| {
            let now = Some((name.to_owned(), hardware));
            if s.reported != now {
                s.reported.clone_from(&now);
                s.report = now;
            }
        });
    }

    fn want_redraw(&self) {
        self.with(|s| s.redraw = true);
    }

    /// The decoder of the last picture, when it changed: (name, hardware).
    pub fn take_report(&self) -> Option<(String, bool)> {
        self.with(|s| s.report.take())
    }

    pub fn take_log(&self) -> Vec<String> {
        self.with(|s| std::mem::take(&mut s.log))
    }

    pub fn take_redraw(&self) -> bool {
        self.with(|s| std::mem::replace(&mut s.redraw, false))
    }
}

/// Decoders available on this computer, in the order of preference. With `hardware` false only
/// software ones (the user turned hardware acceleration off).
pub(crate) fn candidates(hardware: bool) -> Vec<Candidate> {
    let forced = std::env::var(ENV_DECODER).ok().filter(|v| !v.is_empty());
    select(platform_candidates(), forced.as_deref(), hardware)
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
pub struct Chain {
    current: Option<(Candidate, Box<dyn Backend>)>,
    rest: VecDeque<Candidate>,
    failures: u32,
    shared: Shared,
    /// The planes of the last picture: `decode` (RGBA) is not used by the pipeline, because the
    /// chain returns planes (`supports_yuv420`), but the trait requires it.
    scratch: Option<Yuv420Frame>,
}

impl Chain {
    pub fn new(candidates: Vec<Candidate>, shared: Shared) -> Self {
        Self {
            current: None,
            rest: candidates.into(),
            failures: 0,
            shared,
            scratch: None,
        }
    }

    /// Starts the next candidate in the order; false when none is left.
    fn start_next(&mut self) -> bool {
        while let Some(candidate) = self.rest.pop_front() {
            match candidate.open() {
                Ok(backend) => {
                    self.shared.log(format!(
                        "H.264: decoder {} ({})",
                        candidate.name,
                        if candidate.hardware {
                            "graphics card"
                        } else {
                            "processor"
                        }
                    ));
                    self.current = Some((candidate, backend));
                    self.failures = 0;
                    return true;
                }
                Err(e) => self.shared.log(format!(
                    "H.264: decoder {} did not start: {e}",
                    candidate.name
                )),
            }
        }
        self.current = None;
        false
    }

    fn decode_planes(&mut self, data: &[u8]) -> DecoderResult<Yuv420Frame> {
        if self.current.is_none() && !self.start_next() {
            return Err(DecoderError::msg("no H.264 decoder is available"));
        }
        let Some((candidate, backend)) = self.current.as_mut() else {
            return Err(DecoderError::msg("no H.264 decoder is available"));
        };
        let access_unit = annex_b(data);
        match backend.decode(&access_unit) {
            Ok(picture) => {
                self.failures = 0;
                self.shared.decoded_by(&candidate.name, candidate.hardware);
                Ok(picture)
            }
            Err(e) => {
                self.failures += 1;
                let name = candidate.name.clone();
                if self.failures >= FAILURES_BEFORE_SWITCH {
                    self.shared.log(format!(
                        "H.264: decoder {name} failed {} times in a row ({e}), switching to the next one",
                        self.failures
                    ));
                    self.current = None;
                    if self.start_next() {
                        self.shared.want_redraw();
                    } else {
                        self.shared
                            .log("H.264: no decoder left, H.264 pictures are skipped".into());
                    }
                }
                Err(DecoderError::msg(format!("{name}: {e}")))
            }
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

    fn wait_until_ready(&mut self) -> bool {
        self.current.is_some() || self.start_next()
    }

    fn reset(&mut self) {
        // A new stream starts with a key frame: the same decoder is started again from scratch,
        // without the reference pictures of the previous stream.
        if let Some((candidate, _)) = self.current.take() {
            self.rest.push_front(candidate);
            self.start_next();
        }
    }
}

/// Factory of decoders for the surfaces of a session (one stream per surface) and the decoder for
/// the first surface. `None` when there is no candidate at all.
pub fn pipeline_decoders(
    hardware: bool,
    shared: &Shared,
) -> Option<(Box<dyn H264Decoder>, DecoderFactory)> {
    let list = candidates(hardware);
    if list.is_empty() {
        shared.log(if hardware {
            "H.264: no decoder in the system, the server sends the image without H.264".into()
        } else {
            "H.264: hardware acceleration is off and there is no software decoder, the server sends the image without H.264".into()
        });
        return None;
    }
    let first: Box<dyn H264Decoder> = Box::new(Chain::new(list.clone(), shared.clone()));
    let shared = shared.clone();
    let factory: DecoderFactory = Box::new(move || {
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
        // A decoder that started from the beginning needs no redraw.
        assert!(!shared.take_redraw());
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
        assert!(shared.take_redraw(), "the new decoder needs a key frame");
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
        assert!(!shared.take_redraw());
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
