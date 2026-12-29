//! Pure functions for the RDP clipboard formats: DIB image <-> RGBA, the CF_HTML header and safe
//! paths of files sent by the server. Data from the server is untrusted, so every parse is bounded.

use std::path::PathBuf;

/// Largest image we accept (width or height).
pub const MAX_IMAGE_SIDE: u32 = 16_384;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rgba {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn i32_at(b: &[u8], o: usize) -> Option<i32> {
    Some(i32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// Positions of red, green, blue and alpha in a pixel of an ordinary DIB.
const BGRA: [usize; 4] = [2, 1, 0, 3];

/// Positions of red, green, blue and the remaining byte (alpha) in a 32-bit pixel with these masks
/// of red, green and blue (the same place in every header: right after a 40-byte one, or in the
/// fields of a newer one). Masks left at zero mean the ordinary layout; `None` for masks that are
/// not three different whole bytes.
fn channel_bytes(masks: [u32; 3]) -> Option<[usize; 4]> {
    if masks == [0; 3] {
        return Some(BGRA);
    }
    let byte = |mask: u32| (0..4).find(|i| mask == 0xff << (8 * i));
    let (r, g, b) = (byte(masks[0])?, byte(masks[1])?, byte(masks[2])?);
    // 0 + 1 + 2 + 3 = 6: the byte left for alpha.
    (r != g && g != b && r != b).then(|| [r, g, b, 6 - r - g - b])
}

/// Decodes a DIB bitmap (a BITMAPINFOHEADER header or a newer one, 24 or 32 bits, without
/// compression). `None` also for channel masks that are not whole bytes.
pub fn dib_to_rgba(dib: &[u8]) -> Option<Rgba> {
    let header = u32_at(dib, 0)? as usize;
    if header < 40 || header > dib.len() {
        return None;
    }
    let width = i32_at(dib, 4)?;
    let raw_height = i32_at(dib, 8)?;
    let bits = u16_at(dib, 14)?;
    let compression = u32_at(dib, 16)?;
    let colors_used = u32_at(dib, 32)? as usize;
    // The color table is optional for 24 and 32 bits (palette optimization); we skip over it.
    if width <= 0 || raw_height == 0 || !(bits == 24 || bits == 32) || colors_used > 256 {
        return None;
    }
    // 0 = BI_RGB, 3 = BI_BITFIELDS (the channel masks say where the colors are).
    if compression != 0 && compression != 3 {
        return None;
    }
    let (w, h) = (width as u32, raw_height.unsigned_abs());
    if w > MAX_IMAGE_SIDE || h > MAX_IMAGE_SIDE {
        return None;
    }
    let [r, g, b, a] = if compression == 3 && bits == 32 {
        channel_bytes([u32_at(dib, 40)?, u32_at(dib, 44)?, u32_at(dib, 48)?])?
    } else {
        BGRA
    };
    let top_down = raw_height < 0;
    let mut offset = header;
    if compression == 3 && header == 40 {
        offset += 12; // three color masks
    }
    offset += colors_used * 4;
    let bytes_pp = usize::from(bits / 8);
    let stride = (w as usize * bytes_pp).div_ceil(4) * 4;
    let needed = offset.checked_add(stride.checked_mul(h as usize)?)?;
    if dib.len() < needed {
        return None;
    }
    let mut rgba = Vec::with_capacity(w as usize * h as usize * 4);
    for row in 0..h as usize {
        let src_row = if top_down { row } else { h as usize - 1 - row };
        let line = &dib[offset + src_row * stride..][..w as usize * bytes_pp];
        for px in line.chunks_exact(bytes_pp) {
            let alpha = if bytes_pp == 4 { px[a] } else { 255 };
            rgba.extend_from_slice(&[px[r], px[g], px[b], alpha]);
        }
    }
    // Many applications write 32 bits with a zero alpha channel: the image is to be opaque then.
    if bytes_pp == 4 && rgba.as_chunks::<4>().0.iter().all(|p| p[3] == 0) {
        rgba.as_chunks_mut::<4>()
            .0
            .iter_mut()
            .for_each(|p| p[3] = 255);
    }
    Some(Rgba {
        width: w,
        height: h,
        rgba,
    })
}

/// Encodes RGBA as a 32-bit DIB (BITMAPINFOHEADER, bottom-up).
pub fn rgba_to_dib(img: &Rgba) -> Option<Vec<u8>> {
    let (w, h) = (img.width, img.height);
    if w == 0
        || h == 0
        || w > MAX_IMAGE_SIDE
        || h > MAX_IMAGE_SIDE
        || img.rgba.len() != w as usize * h as usize * 4
    {
        return None;
    }
    let data_len = w as usize * h as usize * 4;
    let mut out = Vec::with_capacity(40 + data_len);
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(w as i32).to_le_bytes());
    out.extend_from_slice(&(h as i32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    out.extend_from_slice(&(data_len as u32).to_le_bytes());
    out.extend_from_slice(&[0u8; 16]); // resolution and palettes
    for row in (0..h as usize).rev() {
        for px in img.rgba[row * w as usize * 4..][..w as usize * 4]
            .as_chunks::<4>()
            .0
        {
            out.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
        }
    }
    Some(out)
}

/// Wraps an HTML fragment in the CF_HTML header ("HTML Format").
pub fn html_to_cf_html(fragment: &str) -> Vec<u8> {
    const PREFIX: &str = "<html><body>\r\n<!--StartFragment-->";
    const SUFFIX: &str = "<!--EndFragment-->\r\n</body></html>";
    let header = |start_html: usize, end_html: usize, start_frag: usize, end_frag: usize| {
        format!(
            "Version:0.9\r\nStartHTML:{start_html:010}\r\nEndHTML:{end_html:010}\r\nStartFragment:{start_frag:010}\r\nEndFragment:{end_frag:010}\r\n"
        )
    };
    let header_len = header(0, 0, 0, 0).len();
    let start_html = header_len;
    let start_frag = start_html + PREFIX.len();
    let end_frag = start_frag + fragment.len();
    let end_html = end_frag + SUFFIX.len();
    let mut out = header(start_html, end_html, start_frag, end_frag).into_bytes();
    out.extend_from_slice(PREFIX.as_bytes());
    out.extend_from_slice(fragment.as_bytes());
    out.extend_from_slice(SUFFIX.as_bytes());
    out
}

/// Extracts the HTML fragment from CF_HTML data. Resistant to missing or wrong offsets.
pub fn cf_html_to_html(data: &[u8]) -> Option<String> {
    let data = match data.iter().position(|&b| b == 0) {
        Some(n) => &data[..n],
        None => data,
    };
    let text = String::from_utf8_lossy(data);
    let field = |name: &str| -> Option<usize> {
        let line = text.lines().take(12).find_map(|l| l.strip_prefix(name))?;
        line.trim().parse().ok()
    };
    // Offsets that point into the header (some programs leave them at zero) are wrong too. The
    // fragment itself may start with plain text, so the first `<` is no sign of its beginning.
    let header_end = ["StartFragment:", "EndFragment:"]
        .iter()
        .filter_map(|name| data.windows(name.len()).position(|w| w == name.as_bytes()))
        .max()
        .unwrap_or(0);
    if let (Some(s), Some(e)) = (field("StartFragment:"), field("EndFragment:"))
        && s < e
        && s > header_end
        && e <= data.len()
        && let Ok(frag) = std::str::from_utf8(&data[s..e])
    {
        return Some(frag.to_owned());
    }
    // Without correct offsets: we look for the markers, and as a last resort take everything after
    // the header.
    let (a, b) = (
        text.find("<!--StartFragment-->"),
        text.find("<!--EndFragment-->"),
    );
    if let (Some(a), Some(b)) = (a, b) {
        let start = a + "<!--StartFragment-->".len();
        if start <= b {
            return Some(text[start..b].to_owned());
        }
    }
    let html = text.find("<html").or_else(|| text.find('<'))?;
    Some(text[html..].to_owned())
}

/// Windows device names (with an extension or without); `COM¹`-`COM³` and `LPT¹`-`LPT³` are
/// superscript digits, which Windows treats as devices too.
const RESERVED: [&str; 32] = [
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "CONIN$",
    "CONOUT$",
    "COM0",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "COM\u{b9}",
    "COM\u{b2}",
    "COM\u{b3}",
    "LPT0",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
    "LPT\u{b9}",
    "LPT\u{b2}",
    "LPT\u{b3}",
];

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// Longest name of a file in [`name_len`] units.
pub const MAX_NAME: usize = 255;

/// Length of a file name in the units the file system of this computer counts: UTF-16 on Windows
/// and macOS, bytes elsewhere.
pub fn name_len(name: &str) -> usize {
    if cfg!(any(windows, target_os = "macos")) {
        name.encode_utf16().count()
    } else {
        name.len()
    }
}

/// Characters Windows does not allow in a name, with the separators and control characters.
fn is_forbidden(ch: char) -> bool {
    ch.is_control() || matches!(ch, ':' | '<' | '>' | '"' | '|' | '?' | '*' | '/' | '\\')
}

/// Name of a local file for a Windows server: what Windows does not allow becomes `_`, dots and
/// spaces at the end are cut, a device name gets a leading `_`. A single such name (`Report
/// 12:30.pdf` from Linux) would otherwise stop the whole paste, and `a\b.txt` would arrive as a
/// folder with a file.
pub fn windows_name(name: &str) -> String {
    let replaced: String = name
        .chars()
        .map(|ch| if is_forbidden(ch) { '_' } else { ch })
        .collect();
    let trimmed = replaced.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || is_reserved(trimmed) {
        format!("_{trimmed}")
    } else {
        trimmed.to_owned()
    }
}

/// Whether Windows would open a device under this name. It skips the spaces at the end of a device
/// name, so "CON .txt" is the console too.
fn is_reserved(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end();
    RESERVED.contains(&stem.to_ascii_uppercase().as_str())
}

/// `name` with ` (n)` before its extension, for a name already taken.
pub fn numbered_name(name: &str, n: u32) -> String {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem} ({n}).{ext}"),
        _ => format!("{name} ({n})"),
    }
}

fn safe_component(c: &str) -> Option<String> {
    if c.is_empty() || c == "." || c == ".." || name_len(c) > MAX_NAME {
        return None;
    }
    if c.chars().any(is_forbidden) {
        return None;
    }
    let trimmed = c.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() {
        return None;
    }
    // Characters that change the direction of text would show a name like `invoice\u{202e}fdp.exe`
    // as `invoiceexe.pdf` in the file manager; they become `_`, as in `ssh::local_name`.
    let trimmed: String = trimmed
        .chars()
        .map(|ch| if is_bidi_control(ch) { '_' } else { ch })
        .collect();
    (!is_reserved(&trimmed)).then_some(trimmed)
}

/// Safe relative path for an item of the file list from the server (the separator `\` or `/`).
/// Returns `None` for absolute paths, paths with `..`, drives, control characters and reserved
/// names.
pub fn safe_relative_path(relative_dir: Option<&str>, name: &str) -> Option<PathBuf> {
    const MAX_DEPTH: usize = 32;
    let mut out = PathBuf::new();
    let mut depth = 0;
    let dir = relative_dir.unwrap_or("");
    if dir.starts_with(['\\', '/']) || name.starts_with(['\\', '/']) {
        return None;
    }
    for part in dir.split(['\\', '/']).filter(|p| !p.is_empty()) {
        out.push(safe_component(part)?);
        depth += 1;
    }
    if name.contains(['\\', '/']) {
        return None;
    }
    out.push(safe_component(name)?);
    depth += 1;
    (depth <= MAX_DEPTH).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn dib_round_trip_keeps_pixels_and_orientation() {
        let img = Rgba {
            width: 3,
            height: 2,
            rgba: vec![
                255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, // top row
                10, 20, 30, 128, 40, 50, 60, 255, 70, 80, 90, 0, // bottom row
            ],
        };
        let dib = rgba_to_dib(&img).unwrap();
        assert_eq!(dib_to_rgba(&dib).unwrap(), img);
    }

    #[test]
    fn dib_24_bit_with_padding_and_top_down() {
        // 1x2, 24 bits, rows padded to 4 bytes, top-down (negative height).
        let mut dib = Vec::new();
        dib.extend_from_slice(&40u32.to_le_bytes());
        dib.extend_from_slice(&1i32.to_le_bytes());
        dib.extend_from_slice(&(-2i32).to_le_bytes());
        dib.extend_from_slice(&1u16.to_le_bytes());
        dib.extend_from_slice(&24u16.to_le_bytes());
        dib.extend_from_slice(&[0u8; 24]);
        dib.extend_from_slice(&[1, 2, 3, 0]); // BGR + padding
        dib.extend_from_slice(&[4, 5, 6, 0]);
        let img = dib_to_rgba(&dib).unwrap();
        assert_eq!(img.rgba, vec![3, 2, 1, 255, 6, 5, 4, 255]);
    }

    #[test]
    fn optional_color_table_in_24_bit_dib_is_skipped() {
        // 1x1, 24 bits, two entries of the color table (biClrUsed = 2) before the pixels.
        let mut dib = Vec::new();
        dib.extend_from_slice(&40u32.to_le_bytes());
        dib.extend_from_slice(&1i32.to_le_bytes());
        dib.extend_from_slice(&1i32.to_le_bytes());
        dib.extend_from_slice(&1u16.to_le_bytes());
        dib.extend_from_slice(&24u16.to_le_bytes());
        dib.extend_from_slice(&[0u8; 16]); // compression, size, resolution
        dib.extend_from_slice(&2u32.to_le_bytes()); // biClrUsed
        dib.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant
        dib.extend_from_slice(&[0xAA; 8]); // color table
        dib.extend_from_slice(&[1, 2, 3, 0]);
        let img = dib_to_rgba(&dib).unwrap();
        assert_eq!(img.rgba, vec![3, 2, 1, 255]);
    }

    #[test]
    fn zero_alpha_32_bit_becomes_opaque() {
        let img = Rgba {
            width: 1,
            height: 1,
            rgba: vec![9, 8, 7, 0],
        };
        let out = dib_to_rgba(&rgba_to_dib(&img).unwrap()).unwrap();
        assert_eq!(out.rgba, vec![9, 8, 7, 255]);
    }

    #[test]
    fn hostile_dibs_are_rejected_without_panics() {
        assert!(dib_to_rgba(&[]).is_none());
        assert!(dib_to_rgba(&[0u8; 39]).is_none());
        // Huge dimensions.
        let mut big = rgba_to_dib(&Rgba {
            width: 1,
            height: 1,
            rgba: vec![0; 4],
        })
        .unwrap();
        big[4..8].copy_from_slice(&i32::MAX.to_le_bytes());
        assert!(dib_to_rgba(&big).is_none());
        // Truncated pixel data.
        let ok = rgba_to_dib(&Rgba {
            width: 4,
            height: 4,
            rgba: vec![1; 64],
        })
        .unwrap();
        assert!(dib_to_rgba(&ok[..ok.len() - 1]).is_none());
        // A palette (8 bits) is not supported.
        let mut pal = ok.clone();
        pal[14..16].copy_from_slice(&8u16.to_le_bytes());
        assert!(dib_to_rgba(&pal).is_none());
        // A header longer than the data.
        let mut hdr = ok;
        hdr[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(dib_to_rgba(&hdr).is_none());
        assert!(
            rgba_to_dib(&Rgba {
                width: 2,
                height: 2,
                rgba: vec![0; 3]
            })
            .is_none()
        );
    }

    #[test]
    fn cf_html_round_trip_with_unicode() {
        let frag = "<b>zażółć gęślą jaźń</b>";
        let encoded = html_to_cf_html(frag);
        assert!(String::from_utf8_lossy(&encoded).starts_with("Version:0.9\r\nStartHTML:"));
        assert_eq!(cf_html_to_html(&encoded).as_deref(), Some(frag));
    }

    #[test]
    fn cf_html_tolerates_bad_offsets_and_trailing_nul() {
        let mut bad = html_to_cf_html("<i>x</i>");
        let s = String::from_utf8(bad.clone())
            .unwrap()
            .replace("StartFragment:00000", "StartFragment:99999");
        bad = s.into_bytes();
        bad.push(0);
        assert_eq!(cf_html_to_html(&bad).as_deref(), Some("<i>x</i>"));
        assert_eq!(
            cf_html_to_html(b"<p>bare</p>").as_deref(),
            Some("<p>bare</p>")
        );
        assert_eq!(cf_html_to_html(b"no markers"), None);
    }

    #[test]
    fn dib_channel_masks_are_respected() {
        // 1x1, 32 bits, BI_BITFIELDS, pixel bytes 1, 2, 3, 4.
        let dib = |header: u32, masks: [u32; 3]| {
            let mut dib = Vec::new();
            dib.extend_from_slice(&header.to_le_bytes());
            dib.extend_from_slice(&1i32.to_le_bytes());
            dib.extend_from_slice(&1i32.to_le_bytes());
            dib.extend_from_slice(&1u16.to_le_bytes());
            dib.extend_from_slice(&32u16.to_le_bytes());
            dib.extend_from_slice(&3u32.to_le_bytes());
            dib.extend_from_slice(&[0; 20]);
            for mask in masks {
                dib.extend_from_slice(&mask.to_le_bytes());
            }
            dib.resize((header as usize).max(52), 0);
            dib.extend_from_slice(&[1, 2, 3, 4]);
            dib_to_rgba(&dib).map(|i| i.rgba)
        };
        for header in [40, 52, 108, 124] {
            // BGRA, RGBA, and masks left at zero.
            let bgra = dib(header, [0xff_0000, 0xff00, 0xff]);
            assert_eq!(bgra, Some(vec![3, 2, 1, 4]), "{header}");
            let rgba = dib(header, [0xff, 0xff00, 0xff_0000]);
            assert_eq!(rgba, Some(vec![1, 2, 3, 4]), "{header}");
            let argb = dib(header, [0xff00, 0xff_0000, 0xff00_0000]);
            assert_eq!(argb, Some(vec![2, 3, 4, 1]), "{header}");
            assert_eq!(dib(header, [0; 3]), Some(vec![3, 2, 1, 4]), "{header}");
            // 10 bits a channel and the same byte twice are not decoded into wrong colors.
            assert_eq!(dib(header, [0x3ff0_0000, 0xf_fc00, 0x3ff]), None);
            assert_eq!(dib(header, [0xff, 0xff, 0xff00]), None);
        }
    }

    #[test]
    fn cf_html_offsets_into_the_header_give_way_to_the_markers() {
        for (start, end) in [("0000000000", "0000000000"), ("0000000010", "0000000040")] {
            let data = format!(
                "Version:0.9\r\nStartHTML:-1\r\nEndHTML:-1\r\nStartFragment:{start}\r\nEndFragment:{end}\r\n<html><body><!--StartFragment-->ok<!--EndFragment--></body></html>"
            );
            assert_eq!(
                cf_html_to_html(data.as_bytes()).as_deref(),
                Some("ok"),
                "{start}..{end}"
            );
        }
        // Correct offsets of a fragment that starts with text and has no markers: nothing is lost.
        let header = "StartFragment:0000000050\r\nEndFragment:0000000064\r\n";
        assert_eq!(header.len(), 50);
        let data = format!("{header}text <b>x</b>\n");
        assert_eq!(
            cf_html_to_html(data.as_bytes()).as_deref(),
            Some("text <b>x</b>\n")
        );
        // A fragment that really is empty stays empty.
        assert_eq!(cf_html_to_html(&html_to_cf_html("")).as_deref(), Some(""));
    }

    #[test]
    fn local_names_are_made_fit_for_windows() {
        for (name, expected) in [
            ("a.txt", "a.txt"),
            ("Report 12:30.pdf", "Report 12_30.pdf"),
            ("co?.txt", "co_.txt"),
            ("a\\b.txt", "a_b.txt"),
            ("a\nb", "a_b"),
            ("dots. .", "dots"),
            ("...", "_"),
            ("aux.c", "_aux.c"),
            ("żółć.txt", "żółć.txt"),
        ] {
            let got = windows_name(name);
            assert_eq!(got, expected);
            // What we announce is a name we would accept ourselves.
            assert!(safe_relative_path(None, &got).is_some(), "{got}");
        }
        assert_eq!(numbered_name("a.tar.gz", 2), "a.tar (2).gz");
        assert_eq!(numbered_name(".profile", 2), ".profile (2)");
        assert_eq!(numbered_name("a", 3), "a (3)");
    }

    #[test]
    fn names_are_measured_like_the_file_system_does() {
        let cyrillic = "\u{436}".repeat(130);
        // 260 bytes, but 130 UTF-16 units.
        assert_eq!(
            safe_relative_path(None, &cyrillic).is_some(),
            cfg!(any(windows, target_os = "macos"))
        );
        assert!(safe_relative_path(None, &"a".repeat(255)).is_some());
        assert!(safe_relative_path(None, &"a".repeat(256)).is_none());
    }

    #[test]
    fn safe_paths_accept_normal_and_reject_traversal() {
        assert_eq!(
            safe_relative_path(None, "file.txt"),
            Some(Path::new("file.txt").into())
        );
        assert_eq!(
            safe_relative_path(Some("temp\\sub"), "a.txt"),
            Some(Path::new("temp/sub/a.txt").into())
        );
        assert_eq!(
            safe_relative_path(Some("a/b"), "ż ó.txt").unwrap(),
            Path::new("a/b/ż ó.txt")
        );
        for (dir, name) in [
            (Some("..\\x"), "a"),
            (Some("a\\..\\b"), "c"),
            (None, ".."),
            (None, "."),
            (Some("\\abs"), "a"),
            (Some("/etc"), "passwd"),
            (None, "C:\\Windows\\a"),
            (None, "a:b"),
            (None, "con"),
            (None, "NUL.txt"),
            (Some("ok\\LPT1"), "a"),
            (None, "CONOUT$"),
            (None, "conin$.txt"),
            (None, "COM0"),
            (None, "LPT0.log"),
            (None, "COM\u{b9}"),
            (None, "LPT\u{b3}.txt"),
            (None, "CON .txt"),
            (None, "bad\u{0}char"),
            (None, ""),
            (None, "a/b"),
        ] {
            assert_eq!(safe_relative_path(dir, name), None, "{dir:?} {name:?}");
        }
        // Trailing dots and spaces are trimmed (as in Windows), not let through.
        assert_eq!(
            safe_relative_path(None, "dots..."),
            Some(Path::new("dots").into())
        );
        let deep = "d\\".repeat(40);
        assert_eq!(safe_relative_path(Some(&deep), "a"), None);
        // Characters that reverse the direction of text are replaced.
        assert_eq!(
            safe_relative_path(Some("a\u{2066}b"), "invoice\u{202e}fdp.exe"),
            Some(Path::new("a_b/invoice_fdp.exe").into())
        );
    }
}
