//! H.264 decoding with GStreamer (Linux): `appsrc ! h264parse ! <decoder> ! videoconvert ! appsink`.
//!
//! The decoder is chosen from the registry at run time, so the same binary uses VA-API on AMD and
//! Intel cards (`vah264dec`, one element per render node), NVDEC on NVIDIA (`nvh264dec`, needs
//! CUDA from the proprietary driver), the stateless V4L2 decoders of ARM boards, and the software
//! `avdec_h264` or `openh264dec` when no hardware decoder is registered or the user turned
//! hardware acceleration off. An element registers only when its device and driver can decode
//! H.264, so the list already reflects the graphics card. `openh264dec` is left out: it returns
//! Main and High profile pictures one access unit late, which the graphics pipeline cannot use.
//!
//! Every access unit gets its own timestamp and the decoded picture is matched by it: the graphics
//! pipeline requires exactly the picture of the access unit just passed, never an earlier one.
//! Decoders run in the low latency mode (the source is live, and `compliance=flexible` for the
//! decoders built on `GstH264Decoder`), because RDP streams have no B-frames and a picture held back
//! in the decoder would only arrive with the next one. Up to GStreamer 1.26 that mode still holds a
//! picture back when the stream declares a picture buffer exactly as large as its reference
//! pictures; the chain rewrites every SPS before it reaches a decoder (`sps::low_delay`).

use std::sync::OnceLock;
use std::time::Duration;

use gstreamer as gst;
use gstreamer::prelude::*;
use gstreamer_app as gst_app;
use gstreamer_video as gst_video;
use gstreamer_video::prelude::*;
use ironrdp_egfx::decode::Yuv420Frame;

use super::{Backend, Candidate};

/// Wait for the first picture of a decoder: a hardware decoder opens its device then.
const FIRST_PICTURE_WAIT: Duration = Duration::from_secs(3);
/// Wait for every next picture.
const PICTURE_WAIT: Duration = Duration::from_millis(500);
/// Largest side and area of a decoded picture accepted from the decoder (the same limits as the
/// desktop in `validate_desktop_size`).
const MAX_SIDE: u32 = 16384;
const MAX_PIXELS: u64 = 8192 * 8192;

const INPUT_CAPS: &str = "video/x-h264,stream-format=byte-stream,alignment=au";

fn init() -> Result<(), String> {
    static INIT: OnceLock<Result<(), String>> = OnceLock::new();
    INIT.get_or_init(|| gst::init().map_err(|e| format!("GStreamer did not start: {e}")))
        .clone()
}

/// Whether a factory with this class string is a hardware decoder.
fn is_hardware(klass: &str) -> bool {
    klass.split('/').any(|part| part == "Hardware")
}

/// Whether a registered decoder is a candidate. The `va` plugin of GStreamer 1.22 (Debian 12,
/// Ubuntu 22.04) registers its decoders with rank none, so those count whatever their rank; other
/// elements need at least the marginal rank (a rank of none means "do not pick automatically", e.g.
/// the Vulkan decoders). `openh264dec` holds pictures back (see the module documentation).
fn wanted(name: &str, hardware: bool, rank: i32) -> bool {
    let va = hardware && name.starts_with("va") && !name.starts_with("vaapi");
    name != "openh264dec" && (va || rank >= i32::from(gst::Rank::MARGINAL))
}

/// Order of the candidates: hardware before software, the older `vaapi` plugin after the other
/// hardware decoders whatever its rank (the `va` plugin replaces it and GStreamer 1.28 removed it),
/// then by rank and by name, so that the order does not depend on the registry.
fn order(list: &mut [(String, bool, i32)]) {
    list.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then(a.0.starts_with("vaapi").cmp(&b.0.starts_with("vaapi")))
            .then(b.2.cmp(&a.2))
            .then(a.0.cmp(&b.0))
    });
}

pub(crate) fn candidates() -> Vec<Candidate> {
    if init().is_err() {
        return Vec::new();
    }
    let Ok(input) = INPUT_CAPS.parse::<gst::Caps>() else {
        return Vec::new();
    };
    let mut list: Vec<(String, bool, i32)> = gst::ElementFactory::factories_with_type(
        gst::ElementFactoryType::DECODER | gst::ElementFactoryType::MEDIA_VIDEO,
        gst::Rank::NONE,
    )
    .into_iter()
    .filter(|f| f.can_sink_any_caps(&input))
    .map(|f| {
        let klass = f.metadata(gst::ELEMENT_METADATA_KLASS).unwrap_or_default();
        (
            f.name().to_string(),
            is_hardware(klass),
            i32::from(f.rank()),
        )
    })
    .filter(|(name, hardware, rank)| wanted(name, *hardware, *rank))
    .collect();
    order(&mut list);
    list.into_iter()
        .map(|(name, hardware, _)| Candidate::new(name, hardware, open))
        .collect()
}

fn open(name: &str) -> Result<Box<dyn Backend>, String> {
    init()?;
    Ok(Box::new(GstDecoder::new(name)?))
}

struct GstDecoder {
    pipeline: gst::Pipeline,
    src: gst_app::AppSrc,
    sink: gst_app::AppSink,
    /// Timestamp of the next access unit (in milliseconds of the stream).
    next: u64,
    /// A picture that came out ahead of the one awaited (its decoder dropped a picture).
    early: Option<gst::Sample>,
    /// The pipeline reported an error and does not decode any more.
    failed: Option<String>,
}

impl GstDecoder {
    fn new(decoder: &str) -> Result<Self, String> {
        let make = |name: &str| {
            gst::ElementFactory::make(name)
                .build()
                .map_err(|e| format!("element {name}: {e}"))
        };
        let dec = make(decoder)?;
        // Low latency: output every picture as soon as it is decoded (decoders based on
        // `GstH264Decoder` and the older `vaapi` plugin). Absent properties are skipped.
        if dec.find_property("compliance").is_some() {
            dec.set_property_from_str("compliance", "flexible");
        }
        if dec.find_property("low-latency").is_some() {
            dec.set_property("low-latency", true);
        }
        // libav: threads by slices, not by frames (frame threads hold pictures back).
        if dec.find_property("thread-type").is_some() {
            dec.set_property_from_str("thread-type", "slice");
        }
        let input: gst::Caps = INPUT_CAPS.parse().map_err(|e| format!("input caps: {e}"))?;
        let src = gst_app::AppSrc::builder()
            .caps(&input)
            .is_live(true)
            .format(gst::Format::Time)
            .build();
        let output: gst::Caps = "video/x-raw,format=I420"
            .parse()
            .map_err(|e| format!("output caps: {e}"))?;
        let sink = gst_app::AppSink::builder()
            .caps(&output)
            .sync(false)
            .build();
        let convert = make("videoconvert")?;
        let pipeline = gst::Pipeline::new();
        // The parser is optional (gst-plugins-bad); without it the access units go straight to the
        // decoder, which accepts the same caps.
        let parse = make("h264parse").ok();
        let mut chain: Vec<&gst::Element> = vec![src.upcast_ref()];
        if let Some(parse) = &parse {
            chain.push(parse);
        }
        chain.extend([&dec, &convert, sink.upcast_ref()]);
        pipeline
            .add_many(chain.iter().copied())
            .map_err(|e| format!("pipeline: {e}"))?;
        gst::Element::link_many(chain.iter().copied()).map_err(|e| format!("linking: {e}"))?;
        let decoder = Self {
            pipeline,
            src,
            sink,
            next: 0,
            early: None,
            failed: None,
        };
        decoder
            .pipeline
            .set_state(gst::State::Playing)
            .map_err(|e| format!("start: {e}"))?;
        if let Some(e) = decoder.bus_error() {
            return Err(e);
        }
        Ok(decoder)
    }

    fn bus_error(&self) -> Option<String> {
        let bus = self.pipeline.bus()?;
        while let Some(msg) = bus.pop_filtered(&[gst::MessageType::Error]) {
            if let gst::MessageView::Error(err) = msg.view() {
                let source = err
                    .src()
                    .map(|s| s.name().to_string())
                    .unwrap_or_else(|| "pipeline".into());
                return Some(format!("{source}: {}", err.error()));
            }
        }
        None
    }

    fn picture(&self, sample: &gst::Sample) -> Result<Yuv420Frame, String> {
        let caps = sample.caps().ok_or("a picture without caps")?;
        let info = gst_video::VideoInfo::from_caps(caps).map_err(|e| format!("caps: {e}"))?;
        let (w, h) = (info.width(), info.height());
        if w == 0
            || h == 0
            || w > MAX_SIDE
            || h > MAX_SIDE
            || u64::from(w) * u64::from(h) > MAX_PIXELS
        {
            return Err(format!("picture size out of range: {w}x{h}"));
        }
        let buffer = sample.buffer().ok_or("a picture without data")?;
        let frame = gst_video::VideoFrameRef::from_buffer_ref_readable(buffer, &info)
            .map_err(|_| "could not map the picture".to_string())?;
        let width = u16::try_from(w).map_err(|_| "picture too wide".to_string())?;
        let height = u16::try_from(h).map_err(|_| "picture too tall".to_string())?;
        let strides = frame.plane_stride();
        let plane = |i: u32| -> Result<(Vec<u8>, usize), String> {
            let data = frame.plane_data(i).map_err(|e| format!("plane {i}: {e}"))?;
            let stride = usize::try_from(*strides.get(i as usize).ok_or("missing stride")?)
                .map_err(|_| format!("negative stride of plane {i}"))?;
            Ok((data.to_vec(), stride))
        };
        let (y, luma_stride) = plane(0)?;
        let (u, chroma_stride) = plane(1)?;
        let (v, v_stride) = plane(2)?;
        if v_stride != chroma_stride {
            return Err("chroma planes with different strides".into());
        }
        Yuv420Frame::new(width, height, y, luma_stride, u, v, chroma_stride)
            .map_err(|e| format!("planes: {e}"))
    }
}

impl Backend for GstDecoder {
    fn decode(&mut self, access_unit: &[u8]) -> Result<Yuv420Frame, String> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        let pts = gst::ClockTime::from_mseconds(self.next);
        let wait = if self.next == 0 {
            FIRST_PICTURE_WAIT
        } else {
            PICTURE_WAIT
        };
        self.next += 1;
        let mut buffer = gst::Buffer::from_slice(access_unit.to_vec());
        if let Some(b) = buffer.get_mut() {
            b.set_pts(pts);
        }
        if let Err(e) = self.src.push_buffer(buffer) {
            let e = self
                .bus_error()
                .unwrap_or_else(|| format!("input refused: {e:?}"));
            self.failed = Some(e.clone());
            return Err(e);
        }
        let deadline = std::time::Instant::now() + wait;
        loop {
            let sample = match self.early.take() {
                Some(s) => Some(s),
                None => {
                    let left = deadline.saturating_duration_since(std::time::Instant::now());
                    self.sink.try_pull_sample(gst::ClockTime::from_nseconds(
                        u64::try_from(left.as_nanos()).unwrap_or(u64::MAX),
                    ))
                }
            };
            let Some(sample) = sample else {
                if let Some(e) = self.bus_error() {
                    self.failed = Some(e.clone());
                    return Err(e);
                }
                return Err("the decoder returned no picture in time".into());
            };
            match sample.buffer().and_then(|b| b.pts()) {
                // An older picture, late: its access unit already got an error.
                Some(t) if t < pts => continue,
                Some(t) if t > pts => {
                    // The decoder dropped this access unit; the picture belongs to a later one.
                    self.early = Some(sample);
                    return Err("the decoder dropped the picture".into());
                }
                _ => return self.picture(&sample),
            }
        }
    }
}

impl Drop for GstDecoder {
    fn drop(&mut self) {
        let _ = self.pipeline.set_state(gst::State::Null);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h264::testdata::check_stream;

    /// Every decoder registered on this machine (in CI and in a container: the software ones from
    /// gst-libav or openh264, if installed) returns each picture of the stream at once.
    #[test]
    fn every_registered_decoder_returns_each_picture() {
        let list = candidates();
        if list.is_empty() {
            return eprintln!("skipped: no GStreamer H.264 decoder installed");
        }
        for c in list {
            match open(&c.name) {
                Ok(decoder) => {
                    check_stream(decoder);
                    eprintln!(
                        "{} ({}): ok",
                        c.name,
                        if c.hardware { "hardware" } else { "software" }
                    );
                }
                // A hardware element whose device refuses to start (e.g. no permission to the
                // render node) is not a failure of the code.
                Err(e) if c.hardware => eprintln!("{}: did not start: {e}", c.name),
                Err(e) => panic!("{}: {e}", c.name),
            }
        }
    }

    /// The chain with the real backends gives the same pictures and reports the decoder.
    #[test]
    fn chain_over_gstreamer_reports_the_decoder() {
        use ironrdp_egfx::decode::H264Decoder as _;
        let list = candidates();
        if list.is_empty() {
            return eprintln!("skipped: no GStreamer H.264 decoder installed");
        }
        let shared = super::super::Shared::default();
        let mut chain = super::super::Chain::new(list, shared.clone());
        assert!(chain.wait_until_ready());
        for au in crate::h264::testdata::STREAM {
            chain.decode_yuv420(au).unwrap();
        }
        assert!(shared.take_report().is_some());
    }

    #[test]
    fn hardware_class_is_recognized() {
        assert!(is_hardware("Codec/Decoder/Video/Hardware"));
        assert!(!is_hardware("Codec/Decoder/Video"));
        assert!(!is_hardware("Codec/Decoder/Video/HardwareLike"));
    }

    #[test]
    fn hardware_goes_first_then_rank() {
        let mut list = vec![
            ("avdec_h264".to_string(), false, 256),
            ("vaapih264dec".to_string(), true, 258),
            ("nvh264dec".to_string(), true, 257),
            ("vah264dec".to_string(), true, 256),
            ("varenderD129h264dec".to_string(), true, 0),
        ];
        order(&mut list);
        let names: Vec<_> = list.iter().map(|(n, ..)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                "nvh264dec",
                "vah264dec",
                "varenderD129h264dec",
                "vaapih264dec",
                "avdec_h264",
            ]
        );
    }

    #[test]
    fn va_counts_at_rank_none_and_openh264_is_left_out() {
        assert!(
            wanted("vah264dec", true, 0),
            "GStreamer 1.22 registers va with rank none"
        );
        assert!(!wanted("vulkanh264dec", true, 0));
        assert!(!wanted("vaapih264dec", true, 0));
        assert!(wanted("avdec_h264", false, 256));
        assert!(!wanted("openh264dec", false, 64));
    }
}
