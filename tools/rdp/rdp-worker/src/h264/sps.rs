//! Reading and rewriting of the H.264 sequence parameter set (SPS, ITU-T H.264 7.3.2.1.1 and
//! E.1.1) in Annex B access units.
//!
//! Two uses:
//! - the coded picture size from the SPS, checked before the stream reaches a decoder, because the
//!   decoders allocate their reference pictures for that size outside the memory limit of the
//!   process (`memlimit`);
//! - a low-delay SPS for the GStreamer decoders built on `GstH264Decoder` (VA, NVDEC, V4L2): up to
//!   GStreamer 1.26 their low-latency output gives up when the picture buffer is full after a
//!   picture is inserted, which happens whenever the stream says that the buffer is exactly as
//!   large as the number of reference pictures (what low-latency encoders write). Every picture
//!   then comes out one access unit late. One more buffer slot and no reordering
//!   (`bitstream_restriction` in the VUI) make every picture come out at once; the pictures
//!   themselves do not change.

use std::borrow::Cow;

/// NAL unit types (Table 7-1).
const NAL_IDR: u8 = 5;
pub(crate) const NAL_SPS: u8 = 7;
const NAL_PPS: u8 = 8;

/// The largest picture buffer the standard allows (A.3.1, `max_dec_frame_buffering`).
const MAX_DPB_FRAMES: u32 = 16;

/// The NAL units of an Annex B stream (without start codes, with the header byte).
pub(crate) fn nal_units(stream: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut starts = Vec::new();
    let mut i = 0;
    while i + 3 <= stream.len() {
        if stream[i] == 0 && stream[i + 1] == 0 && stream[i + 2] == 1 {
            starts.push(i + 3);
            i += 3;
        } else {
            i += 1;
        }
    }
    let ends: Vec<usize> = starts
        .iter()
        .skip(1)
        .map(|&s| {
            // The start code of the next unit, without the zero byte of a 4-byte start code and
            // without trailing zero bytes (H.264 B.2).
            let mut end = s - 3;
            while end > 0 && stream[end - 1] == 0 {
                end -= 1;
            }
            end
        })
        .chain(std::iter::once(stream.len()))
        .collect();
    starts
        .into_iter()
        .zip(ends)
        .filter_map(move |(s, e)| stream.get(s..e.max(s)))
        .filter(|nal| !nal.is_empty())
}

pub(crate) fn nal_type(nal: &[u8]) -> u8 {
    nal.first().map_or(0, |b| b & 0x1f)
}

/// Whether the access unit holds an IDR picture, from which a decoder without reference pictures
/// can start.
pub(crate) fn has_idr(access_unit: &[u8]) -> bool {
    nal_units(access_unit).any(|n| nal_type(n) == NAL_IDR)
}

/// The parameter sets of the access unit: (SPS, PPS), each the last one present.
pub(crate) fn parameter_sets(access_unit: &[u8]) -> (Option<&[u8]>, Option<&[u8]>) {
    let mut sps = None;
    let mut pps = None;
    for nal in nal_units(access_unit) {
        match nal_type(nal) {
            NAL_SPS => sps = Some(nal),
            NAL_PPS => pps = Some(nal),
            _ => {}
        }
    }
    (sps, pps)
}

/// What we need from an SPS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Sps {
    /// `seq_parameter_set_id`: a decoder keeps one SPS per identifier.
    pub id: u32,
    /// Coded size in pixels (macroblocks times 16, before cropping).
    pub coded_width: u32,
    pub coded_height: u32,
    /// Pictures the decoder may have to keep, as references or for reordering (at most
    /// [`MAX_DPB_FRAMES`]).
    pub kept_pictures: u32,
}

/// Coded picture size from an SPS NAL unit (with its header byte); `None` for data that is not a
/// valid SPS.
pub(crate) fn parse(nal: &[u8]) -> Option<Sps> {
    if nal_type(nal) != NAL_SPS {
        return None;
    }
    let rbsp = unescape(nal.get(1..)?);
    let mut r = Reader::new(&rbsp);
    let fields = read_until_vui(&mut r)?;
    Some(Sps {
        id: fields.id,
        coded_width: fields.width_mbs.checked_mul(16)?,
        coded_height: fields.height_mbs.checked_mul(16)?,
        kept_pictures: fields
            .max_num_ref_frames
            .max(
                declared_reordering(&mut r).unwrap_or(if fields.no_reordering {
                    0
                } else {
                    MAX_DPB_FRAMES
                }),
            )
            .min(MAX_DPB_FRAMES),
    })
}

/// The access unit with every SPS rewritten for low-delay output (see the module documentation).
/// An SPS that cannot be read or already gives low-delay output stays as it was.
pub(crate) fn low_delay(access_unit: &[u8]) -> Cow<'_, [u8]> {
    if !nal_units(access_unit).any(|n| nal_type(n) == NAL_SPS) {
        return Cow::Borrowed(access_unit);
    }
    let mut out = Vec::with_capacity(access_unit.len() + 16);
    let mut changed = false;
    for nal in nal_units(access_unit) {
        out.extend_from_slice(&[0, 0, 0, 1]);
        match (nal_type(nal) == NAL_SPS)
            .then(|| rewrite_sps(nal))
            .flatten()
        {
            Some(new) => {
                out.extend_from_slice(&new);
                changed = true;
            }
            None => out.extend_from_slice(nal),
        }
    }
    if changed {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(access_unit)
    }
}

struct SpsFields {
    id: u32,
    width_mbs: u32,
    height_mbs: u32,
    max_num_ref_frames: u32,
    /// Profiles without B slices (Baseline, Constrained Baseline) or a picture order that cannot
    /// reorder (`pic_order_cnt_type` 2).
    no_reordering: bool,
}

/// Reads the SPS up to `vui_parameters_present_flag` (the reader stops right before it).
fn read_until_vui(r: &mut Reader) -> Option<SpsFields> {
    let profile_idc = r.bits(8)?;
    r.bits(8)?; // constraint flags and reserved bits
    r.bits(8)?; // level_idc
    let id = r.ue()?; // seq_parameter_set_id
    // At most 32 identifiers (H.264, 7.4.2.1.1).
    if id > 31 {
        return None;
    }
    if matches!(
        profile_idc,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135
    ) {
        let chroma_format_idc = r.ue()?;
        if chroma_format_idc == 3 {
            r.bits(1)?; // separate_colour_plane_flag
        }
        r.ue()?; // bit_depth_luma_minus8
        r.ue()?; // bit_depth_chroma_minus8
        r.bits(1)?; // qpprime_y_zero_transform_bypass_flag
        if r.bits(1)? == 1 {
            let lists = if chroma_format_idc == 3 { 12 } else { 8 };
            for i in 0..lists {
                if r.bits(1)? == 1 {
                    skip_scaling_list(r, if i < 6 { 16 } else { 64 })?;
                }
            }
        }
    }
    r.ue()?; // log2_max_frame_num_minus4
    let poc_type = r.ue()?;
    match poc_type {
        0 => {
            r.ue()?; // log2_max_pic_order_cnt_lsb_minus4
        }
        1 => {
            r.bits(1)?; // delta_pic_order_always_zero_flag
            r.se()?; // offset_for_non_ref_pic
            r.se()?; // offset_for_top_to_bottom_field
            let cycle = r.ue()?;
            if cycle > 255 {
                return None;
            }
            for _ in 0..cycle {
                r.se()?;
            }
        }
        2 => {}
        _ => return None,
    }
    let max_num_ref_frames = r.ue()?;
    r.bits(1)?; // gaps_in_frame_num_value_allowed_flag
    let width_mbs = r.ue()?.checked_add(1)?;
    let height_map_units = r.ue()?.checked_add(1)?;
    let frame_mbs_only = r.bits(1)?;
    if frame_mbs_only == 0 {
        r.bits(1)?; // mb_adaptive_frame_field_flag
    }
    r.bits(1)?; // direct_8x8_inference_flag
    if r.bits(1)? == 1 {
        for _ in 0..4 {
            r.ue()?; // frame_crop_*_offset
        }
    }
    Some(SpsFields {
        id,
        width_mbs,
        height_mbs: height_map_units.checked_mul(2 - frame_mbs_only)?,
        max_num_ref_frames,
        no_reordering: profile_idc == 66 || poc_type == 2,
    })
}

fn skip_scaling_list(r: &mut Reader, size: usize) -> Option<()> {
    let mut last = 8i64;
    let mut next = 8i64;
    for _ in 0..size {
        if next != 0 {
            let delta = r.se()?;
            next = (last + delta + 256).rem_euclid(256);
        }
        if next != 0 {
            last = next;
        }
    }
    Some(())
}

/// Values of `bitstream_restriction` in the VUI.
struct Restriction {
    motion_vectors_over_pic_boundaries: u32,
    max_bytes_per_pic_denom: u32,
    max_bits_per_mb_denom: u32,
    log2_max_mv_length_horizontal: u32,
    log2_max_mv_length_vertical: u32,
    max_num_reorder_frames: u32,
    max_dec_frame_buffering: u32,
}

/// `max_num_reorder_frames` of the SPS (the reader stands before `vui_parameters_present_flag`).
fn declared_reordering(r: &mut Reader) -> Option<u32> {
    if r.bits(1)? == 0 {
        return None;
    }
    skip_vui_until_restriction(r)?;
    if r.bits(1)? == 0 {
        return None;
    }
    read_restriction(r).map(|restriction| restriction.max_num_reorder_frames)
}

fn read_restriction(r: &mut Reader) -> Option<Restriction> {
    Some(Restriction {
        motion_vectors_over_pic_boundaries: r.bits(1)?,
        max_bytes_per_pic_denom: r.ue()?,
        max_bits_per_mb_denom: r.ue()?,
        log2_max_mv_length_horizontal: r.ue()?,
        log2_max_mv_length_vertical: r.ue()?,
        max_num_reorder_frames: r.ue()?,
        max_dec_frame_buffering: r.ue()?,
    })
}

/// A new SPS NAL unit with one more picture buffer slot and no reordering, or `None` when the SPS
/// cannot be read, already has room, or cannot get more room.
fn rewrite_sps(nal: &[u8]) -> Option<Vec<u8>> {
    let header = *nal.first()?;
    let rbsp = unescape(nal.get(1..)?);
    let mut r = Reader::new(&rbsp);
    let fields = read_until_vui(&mut r)?;
    // Everything up to the VUI is copied bit by bit.
    let vui_flag_at = r.pos;
    let mut w = Writer::default();
    copy_bits(&rbsp, 0, vui_flag_at, &mut w)?;
    let vui_present = r.bits(1)? == 1;
    let old = if vui_present {
        let start = r.pos;
        let before_restriction = skip_vui_until_restriction(&mut r)?;
        w.bit(1);
        copy_bits(&rbsp, start, before_restriction, &mut w)?;
        if r.bits(1)? == 1 {
            Some(read_restriction(&mut r)?)
        } else {
            None
        }
    } else {
        // A VUI with no optional parts: aspect ratio, overscan, video signal type, chroma location,
        // timing, both HRDs and picture structure absent.
        w.bit(1);
        for _ in 0..8 {
            w.bit(0);
        }
        None
    };
    let reorder = match &old {
        Some(o) => o.max_num_reorder_frames,
        // Without a restriction the decoder must assume reordering up to the buffer size; a stream
        // that can reorder is left alone. RDP streams do not reorder (no B slices), but the
        // profile alone does not prove it, so only certain cases are rewritten.
        None if fields.no_reordering => 0,
        None => return None,
    };
    let buffering = old
        .as_ref()
        .map_or(0, |o| o.max_dec_frame_buffering)
        .max(fields.max_num_ref_frames)
        .max(reorder)
        .max(1);
    if old
        .as_ref()
        .is_some_and(|o| o.max_dec_frame_buffering > fields.max_num_ref_frames.max(reorder))
    {
        // There is already a free slot: nothing to fix.
        return None;
    }
    if buffering >= MAX_DPB_FRAMES {
        return None;
    }
    w.bit(1); // bitstream_restriction_flag
    match &old {
        Some(o) => {
            w.bits(o.motion_vectors_over_pic_boundaries, 1);
            w.ue(o.max_bytes_per_pic_denom);
            w.ue(o.max_bits_per_mb_denom);
            w.ue(o.log2_max_mv_length_horizontal);
            w.ue(o.log2_max_mv_length_vertical);
        }
        // The values the standard infers when the restriction is absent (E.2.1).
        None => {
            w.bits(1, 1);
            w.ue(2);
            w.ue(1);
            w.ue(15);
            w.ue(15);
        }
    }
    w.ue(reorder);
    w.ue(buffering + 1);
    w.bit(1); // rbsp_stop_one_bit
    let mut out = vec![header];
    escape(&w.finish(), &mut out);
    Some(out)
}

/// Skips the VUI up to `bitstream_restriction_flag` and returns the position of that flag.
fn skip_vui_until_restriction(r: &mut Reader) -> Option<usize> {
    if r.bits(1)? == 1 {
        // aspect_ratio_info_present_flag
        if r.bits(8)? == 255 {
            r.bits(16)?;
            r.bits(16)?;
        }
    }
    if r.bits(1)? == 1 {
        r.bits(1)?; // overscan_appropriate_flag
    }
    if r.bits(1)? == 1 {
        r.bits(3)?; // video_format
        r.bits(1)?; // video_full_range_flag
        if r.bits(1)? == 1 {
            r.bits(24)?; // colour primaries, transfer, matrix
        }
    }
    if r.bits(1)? == 1 {
        r.ue()?;
        r.ue()?;
    }
    if r.bits(1)? == 1 {
        r.bits(32)?;
        r.bits(32)?;
        r.bits(1)?;
    }
    let nal_hrd = r.bits(1)? == 1;
    if nal_hrd {
        skip_hrd(r)?;
    }
    let vcl_hrd = r.bits(1)? == 1;
    if vcl_hrd {
        skip_hrd(r)?;
    }
    if nal_hrd || vcl_hrd {
        r.bits(1)?; // low_delay_hrd_flag
    }
    r.bits(1)?; // pic_struct_present_flag
    Some(r.pos)
}

fn skip_hrd(r: &mut Reader) -> Option<()> {
    let count = r.ue()?.checked_add(1)?;
    if count > 32 {
        return None;
    }
    r.bits(8)?; // bit_rate_scale, cpb_size_scale
    for _ in 0..count {
        r.ue()?;
        r.ue()?;
        r.bits(1)?;
    }
    r.bits(20)?; // four 5-bit lengths
    Some(())
}

/// RBSP from the NAL payload: without emulation prevention bytes (`00 00 03`).
fn unescape(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len());
    let mut zeros = 0;
    for &b in payload {
        if zeros >= 2 && b == 3 {
            zeros = 0;
            continue;
        }
        zeros = if b == 0 { zeros + 1 } else { 0 };
        out.push(b);
    }
    out
}

/// RBSP to the NAL payload: an emulation prevention byte before 00..03 after two zero bytes.
fn escape(rbsp: &[u8], out: &mut Vec<u8>) {
    let mut zeros = 0;
    for &b in rbsp {
        if zeros >= 2 && b <= 3 {
            out.push(3);
            zeros = 0;
        }
        zeros = if b == 0 { zeros + 1 } else { 0 };
        out.push(b);
    }
}

fn copy_bits(src: &[u8], from: usize, to: usize, w: &mut Writer) -> Option<()> {
    let mut r = Reader::new(src);
    r.pos = from;
    for _ in from..to {
        w.bit(r.bits(1)?);
    }
    Some(())
}

struct Reader<'a> {
    data: &'a [u8],
    /// Position in bits.
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn bits(&mut self, n: u32) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..n {
            let byte = *self.data.get(self.pos / 8)?;
            let bit = (byte >> (7 - self.pos % 8)) & 1;
            v = (v << 1) | u32::from(bit);
            self.pos += 1;
        }
        Some(v)
    }

    /// Unsigned Exp-Golomb code (9.1), at most 32 leading zeros.
    fn ue(&mut self) -> Option<u32> {
        let mut zeros = 0;
        while self.bits(1)? == 0 {
            zeros += 1;
            if zeros > 31 {
                return None;
            }
        }
        let rest = self.bits(zeros)?;
        ((1u64 << zeros) - 1 + u64::from(rest)).try_into().ok()
    }

    fn se(&mut self) -> Option<i64> {
        let k = i64::from(self.ue()?);
        Some(if k % 2 == 1 { (k + 1) / 2 } else { -(k / 2) })
    }
}

#[derive(Default)]
struct Writer {
    bytes: Vec<u8>,
    bit_count: usize,
}

impl Writer {
    fn bit(&mut self, b: u32) {
        if self.bit_count.is_multiple_of(8) {
            self.bytes.push(0);
        }
        if b & 1 == 1 {
            let last = self.bytes.len() - 1;
            self.bytes[last] |= 1 << (7 - self.bit_count % 8);
        }
        self.bit_count += 1;
    }

    fn bits(&mut self, v: u32, n: u32) {
        for i in (0..n).rev() {
            self.bit((v >> i) & 1);
        }
    }

    fn ue(&mut self, v: u32) {
        let x = u64::from(v) + 1;
        let len = 64 - x.leading_zeros();
        for _ in 1..len {
            self.bit(0);
        }
        for i in (0..len).rev() {
            self.bit(u32::try_from((x >> i) & 1).unwrap_or(0));
        }
    }

    /// The bytes, the last one padded with zero bits (`rbsp_alignment_zero_bit`).
    fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SPS of the shared test stream (`testdata::STREAM`): Constrained Baseline, 66x50 coded as
    /// 80x64, 3 reference pictures, a VUI with a buffer of exactly 3 pictures and no reordering.
    fn test_sps() -> Vec<u8> {
        let (sps, _) = parameter_sets(crate::h264::testdata::STREAM[0]);
        sps.expect("the test stream has an SPS").to_vec()
    }

    fn restriction(nal: &[u8]) -> Option<(u32, u32)> {
        let rbsp = unescape(&nal[1..]);
        let mut r = Reader::new(&rbsp);
        read_until_vui(&mut r)?;
        if r.bits(1)? == 0 {
            return None;
        }
        skip_vui_until_restriction(&mut r)?;
        if r.bits(1)? == 0 {
            return None;
        }
        r.bits(1)?;
        for _ in 0..4 {
            r.ue()?;
        }
        Some((r.ue()?, r.ue()?))
    }

    #[test]
    fn exp_golomb_round_trip() {
        let mut w = Writer::default();
        for v in [0, 1, 2, 3, 7, 8, 255, 65_535, 1 << 20] {
            w.ue(v);
        }
        let bytes = w.finish();
        let mut r = Reader::new(&bytes);
        for v in [0, 1, 2, 3, 7, 8, 255, 65_535, 1 << 20] {
            assert_eq!(r.ue(), Some(v));
        }
    }

    #[test]
    fn escape_inverts_unescape() {
        let data = [0, 0, 0, 0, 0, 1, 0, 0, 2, 0, 0, 3, 7, 0, 0];
        let mut nal = Vec::new();
        escape(&data, &mut nal);
        assert!(!nal.windows(3).any(|w| w[0] == 0 && w[1] == 0 && w[2] <= 2));
        assert_eq!(unescape(&nal), data);
    }

    #[test]
    fn coded_size_comes_from_the_sps() {
        let sps = parse(&test_sps()).unwrap();
        assert_eq!((sps.coded_width, sps.coded_height), (80, 64));
        assert_eq!(sps.kept_pictures, 3);
        assert_eq!(parse(&[0x68, 0xce]), None, "a PPS is not an SPS");
        assert_eq!(parse(&[0x67]), None, "a truncated SPS");
    }

    /// The test SPS without its VUI.
    fn sps_without_vui() -> Vec<u8> {
        let old = test_sps();
        let rbsp = unescape(&old[1..]);
        let mut r = Reader::new(&rbsp);
        read_until_vui(&mut r).unwrap();
        let mut w = Writer::default();
        copy_bits(&rbsp, 0, r.pos, &mut w).unwrap();
        w.bit(0); // vui_parameters_present_flag
        w.bit(1); // rbsp_stop_one_bit
        let mut nal = vec![old[0]];
        escape(&w.finish(), &mut nal);
        nal
    }

    #[test]
    fn full_buffer_gets_one_more_slot() {
        let old = test_sps();
        assert_eq!(restriction(&old), Some((0, 3)));
        let new = rewrite_sps(&old).expect("the SPS is rewritten");
        assert_eq!(restriction(&new), Some((0, 4)));
        assert_eq!(parse(&new), parse(&old), "the picture size stays the same");
        assert_eq!(rewrite_sps(&new), None, "a rewritten SPS already has room");
    }

    #[test]
    fn sps_without_vui_gets_a_restriction() {
        let old = sps_without_vui();
        assert_eq!(restriction(&old), None);
        assert_eq!(parse(&old), parse(&test_sps()));
        let new = rewrite_sps(&old).expect("the SPS is rewritten");
        assert_eq!(restriction(&new), Some((0, 4)));
        assert_eq!(parse(&new), parse(&old));
    }

    /// The rewritten stream still decodes to the same pictures (avdec_h264 or any other decoder in
    /// the system; skipped without GStreamer decoders).
    #[cfg(target_os = "linux")]
    #[test]
    fn rewritten_stream_decodes_the_same() {
        let stream: Vec<Vec<u8>> = crate::h264::testdata::STREAM
            .iter()
            .map(|au| low_delay(au).into_owned())
            .collect();
        assert_ne!(stream[0], crate::h264::testdata::STREAM[0]);
        let Some(c) = crate::h264::gst::candidates()
            .into_iter()
            .find(|c| !c.hardware)
        else {
            return eprintln!("skipped: no software GStreamer decoder");
        };
        let units: Vec<&[u8]> = stream.iter().map(Vec::as_slice).collect();
        crate::h264::testdata::check_units(c.open().unwrap(), &units);
    }

    #[test]
    fn access_unit_keeps_its_other_units() {
        let au = crate::h264::testdata::STREAM[0];
        let new = low_delay(au);
        assert!(matches!(new, Cow::Owned(_)));
        let old_units: Vec<&[u8]> = nal_units(au).collect();
        let new_units: Vec<&[u8]> = nal_units(&new).collect();
        assert_eq!(old_units.len(), new_units.len());
        for (a, b) in old_units.iter().zip(&new_units) {
            assert_eq!(nal_type(a), nal_type(b));
            if nal_type(a) != NAL_SPS {
                assert_eq!(a, b);
            }
        }
        assert!(has_idr(au));
        assert!(!has_idr(crate::h264::testdata::STREAM[1]));
        let p = crate::h264::testdata::STREAM[1];
        assert!(matches!(low_delay(p), Cow::Borrowed(_)), "no SPS, no copy");
    }

    #[test]
    fn garbage_is_left_alone() {
        for data in [
            &[][..],
            &[0, 0, 1],
            &[0, 0, 1, 0x67, 0xff, 0xff],
            &[1, 2, 3, 4],
        ] {
            assert_eq!(&*low_delay(data), data);
            let _ = has_idr(data);
        }
    }
}
