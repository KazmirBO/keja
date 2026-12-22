//! The ZRLE encoding (RFC 6143, 7.7.6): tiles of 64x64 in one zlib stream for the whole session.
//!
//! The rectangle is unpacked piece by piece into a small buffer, from which whole tiles are read.
//! That keeps the memory constant, so neither a declared length nor a zlib bomb can exhaust it.

use flate2::{Decompress, FlushDecompress};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::{Error, Pixel, Rect};

const TILE: u16 = 64;
const TILE_PIXELS: usize = TILE as usize * TILE as usize;
/// The longest tile: every pixel as its own run (three bytes of color and one of length).
const MAX_TILE: usize = 1 + TILE_PIXELS * 4;
/// Compressed data read from the connection at a time.
const INPUT: usize = 32 * 1024;
/// Unpacked data; the more tiles fit, the fewer calls of zlib.
const OUTPUT: usize = 128 * 1024;
/// Unpacked data allowed after the last tile (a correct server sends none).
const MAX_EXTRA: usize = 64 * 1024;

pub(crate) struct Zrle {
    inflate: Decompress,
    input: Vec<u8>,
    taken: usize,
    output: Box<[u8]>,
    /// The unpacked bytes not read yet.
    ready: std::ops::Range<usize>,
    tile: Box<[Pixel]>,
}

impl Zrle {
    pub(crate) fn new() -> Self {
        Self {
            inflate: Decompress::new(true),
            input: Vec::with_capacity(INPUT),
            taken: 0,
            output: vec![0; OUTPUT].into(),
            ready: 0..0,
            tile: vec![[0; 4]; TILE_PIXELS].into(),
        }
    }

    /// Reads a rectangle and gives every tile to `put`.
    pub(crate) async fn read<R>(
        &mut self,
        from: &mut R,
        rect: Rect,
        mut put: impl FnMut(Rect, &[Pixel]),
    ) -> Result<(), Error>
    where
        R: AsyncRead + Unpin,
    {
        let mut left = from.read_u32().await? as usize;
        self.ready = 0..0;
        let mut more = true;
        let mut top = 0;
        while top < rect.height {
            let height = TILE.min(rect.height - top);
            let mut across = 0;
            while across < rect.width {
                let width = TILE.min(rect.width - across);
                while more && self.ready.len() < MAX_TILE {
                    more = self.unpack(from, &mut left).await?;
                }
                let pixels = &mut self.tile[..usize::from(width) * usize::from(height)];
                let used = tile(&self.output[self.ready.clone()], usize::from(width), pixels)
                    .ok_or(Error::BadImage)?;
                self.ready.start += used;
                let at = Rect {
                    x: rect.x + across,
                    y: rect.y + top,
                    width,
                    height,
                };
                put(at, pixels);
                across += width;
            }
            top += height;
        }
        // The rest of the data belongs to the zlib stream, which goes on in the next rectangle.
        let mut extra = 0;
        while more {
            extra += self.ready.len();
            if extra > MAX_EXTRA {
                return Err(Error::BadImage);
            }
            self.ready = 0..0;
            more = self.unpack(from, &mut left).await?;
        }
        Ok(())
    }

    /// Unpacks a piece of the rectangle, `left` bytes of which have not been read from the
    /// connection yet. `false` when there is no more.
    async fn unpack<R>(&mut self, from: &mut R, left: &mut usize) -> Result<bool, Error>
    where
        R: AsyncRead + Unpin,
    {
        if self.taken == self.input.len() && *left > 0 {
            self.input.clear();
            self.taken = 0;
            let got = from
                .take((*left).min(INPUT) as u64)
                .read_buf(&mut self.input)
                .await?;
            if got == 0 {
                return Err(Error::Closed);
            }
            *left -= got;
        }
        if self.output.len() - self.ready.end < self.output.len() / 2 {
            self.output.copy_within(self.ready.clone(), 0);
            self.ready = 0..self.ready.len();
        }
        let (read, written) = (self.inflate.total_in(), self.inflate.total_out());
        let input = &self.input[self.taken..];
        self.inflate
            .decompress(
                input,
                &mut self.output[self.ready.end..],
                FlushDecompress::Sync,
            )
            .map_err(|_| Error::BadImage)?;
        let read = (self.inflate.total_in() - read) as usize;
        let written = (self.inflate.total_out() - written) as usize;
        let idle = read == 0 && written == 0;
        if idle && !input.is_empty() {
            // The end of the zlib stream, which should last as long as the session.
            return Err(Error::BadImage);
        }
        self.taken += read;
        self.ready.end += written;
        Ok(!idle || *left > 0)
    }
}

/// Reads one tile, `width` pixels wide, and returns its length; `None` when the data is wrong.
fn tile(data: &[u8], width: usize, pixels: &mut [Pixel]) -> Option<usize> {
    let mut data = Bytes { data, at: 0 };
    let kind = data.byte()?;
    match kind {
        0 => {
            let colors = data.colors(pixels.len())?;
            for (p, raw) in pixels.iter_mut().zip(colors) {
                *p = opaque(*raw);
            }
        }
        1 => pixels.fill(data.color()?),
        2..=16 => {
            let palette = data.palette(usize::from(kind))?;
            let bits = match kind {
                2 => 1,
                3..=4 => 2,
                _ => 4,
            };
            for row in pixels.chunks_exact_mut(width) {
                let packed = data.take((width * bits).div_ceil(8))?;
                for (i, p) in row.iter_mut().enumerate() {
                    let bit = i * bits;
                    let shift = 8 - bits - bit % 8;
                    let index = usize::from(packed[bit / 8] >> shift) & ((1 << bits) - 1);
                    *p = *palette.get(index)?;
                }
            }
        }
        128 => {
            let mut at = 0;
            while at < pixels.len() {
                let color = data.color()?;
                let end = at + data.run()?;
                pixels.get_mut(at..end)?.fill(color);
                at = end;
            }
        }
        130.. => {
            let palette = data.palette(usize::from(kind) - 128)?;
            let mut at = 0;
            while at < pixels.len() {
                let index = data.byte()?;
                let color = *palette.get(usize::from(index & 127))?;
                let end = at + if index & 128 == 0 { 1 } else { data.run()? };
                pixels.get_mut(at..end)?.fill(color);
                at = end;
            }
        }
        _ => return None,
    }
    Some(data.at)
}

fn opaque([r, g, b]: [u8; 3]) -> Pixel {
    [r, g, b, 255]
}

struct Bytes<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Bytes<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let got = self.data.get(self.at..self.at + len)?;
        self.at += len;
        Some(got)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    /// Colors in three bytes: the client asks for a format whose fourth byte is unused.
    fn colors(&mut self, count: usize) -> Option<&'a [[u8; 3]]> {
        Some(self.take(count * 3)?.as_chunks::<3>().0)
    }

    fn color(&mut self) -> Option<Pixel> {
        Some(opaque(self.colors(1)?[0]))
    }

    fn palette(&mut self, len: usize) -> Option<Vec<Pixel>> {
        Some(self.colors(len)?.iter().map(|c| opaque(*c)).collect())
    }

    /// The length of a run: one more than the sum of bytes up to the first other than 255.
    fn run(&mut self) -> Option<usize> {
        let mut len = 1;
        loop {
            let b = self.byte()?;
            len += usize::from(b);
            if b != 255 {
                return Some(len);
            }
            if len > TILE_PIXELS {
                return None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use flate2::{Compress, Compression, FlushCompress};

    use super::*;

    const RED: Pixel = [255, 0, 0, 255];
    const BLUE: Pixel = [0, 0, 255, 255];

    /// A rectangle as a server sends it, in the zlib stream of the session.
    fn packed(zlib: &mut Compress, plain: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(plain.len() * 2 + 1024);
        zlib.compress_vec(plain, &mut out, FlushCompress::Sync)
            .unwrap();
        let mut msg = (out.len() as u32).to_be_bytes().to_vec();
        msg.extend(out);
        msg
    }

    fn rect(width: u16, height: u16) -> Rect {
        Rect {
            x: 5,
            y: 7,
            width,
            height,
        }
    }

    async fn read(zrle: &mut Zrle, msg: &[u8], r: Rect) -> Result<Vec<(Rect, Vec<Pixel>)>, Error> {
        let mut got = Vec::new();
        zrle.read(&mut &msg[..], r, |at, px| got.push((at, px.to_vec())))
            .await?;
        Ok(got)
    }

    #[test]
    fn every_kind_of_tile_is_read() {
        let mut px = [[0; 4]; 6];
        // Raw, two rows of three.
        let raw: Vec<u8> = (0..19).collect();
        assert_eq!(tile(&raw, 3, &mut px), Some(19));
        assert_eq!(px[0], [1, 2, 3, 255]);
        assert_eq!(px[5], [16, 17, 18, 255]);
        // One color.
        assert_eq!(tile(&[1, 255, 0, 0, 9], 3, &mut px), Some(4));
        assert_eq!(px, [RED; 6]);
        // Two colors, a bit for a pixel, each row from a new byte.
        let two = [2, 255, 0, 0, 0, 0, 255, 0b0100_0000, 0b1010_0000];
        assert_eq!(tile(&two, 3, &mut px), Some(9));
        assert_eq!(px, [RED, BLUE, RED, BLUE, RED, BLUE]);
        // Three colors, two bits each; the index above the palette is an error.
        let three = [3, 255, 0, 0, 0, 0, 255, 1, 1, 1, 0b0001_1000, 0];
        assert_eq!(tile(&three, 3, &mut px), Some(12));
        assert_eq!(px, [RED, BLUE, [1, 1, 1, 255], RED, RED, RED]);
        let mut wrong = three;
        wrong[10] = 0b1100_0000;
        assert_eq!(tile(&wrong, 3, &mut px), None);
        // Runs of colors.
        assert_eq!(
            tile(&[128, 255, 0, 0, 1, 0, 0, 255, 3], 3, &mut px),
            Some(9)
        );
        assert_eq!(px, [RED, RED, BLUE, BLUE, BLUE, BLUE]);
        // Runs from a palette: one pixel, then five.
        let runs = [130, 255, 0, 0, 0, 0, 255, 0, 129, 4];
        assert_eq!(tile(&runs, 3, &mut px), Some(10));
        assert_eq!(px, [RED, BLUE, BLUE, BLUE, BLUE, BLUE]);
        // A run longer than the tile, unknown kinds and cut data.
        assert_eq!(tile(&[128, 255, 0, 0, 6], 3, &mut px), None);
        for kind in [17, 127, 129] {
            assert_eq!(tile(&[kind; 64], 3, &mut px), None);
        }
        for len in 0..raw.len() {
            assert_eq!(tile(&raw[..len], 3, &mut px), None);
        }
    }

    #[test]
    fn a_long_run_is_a_sum_of_bytes() {
        let mut px = [[0; 4]; TILE_PIXELS];
        let mut data = vec![128, 255, 0, 0];
        // 4096 = 1 + 16 * 255 + 15.
        data.extend([255; 16]);
        data.push(15);
        assert_eq!(tile(&data, 64, &mut px), Some(data.len()));
        assert_eq!(px, [RED; TILE_PIXELS]);
        assert_eq!(tile(&[255; 64], 64, &mut px), None);
    }

    #[tokio::test]
    async fn the_stream_goes_on_between_rectangles() {
        let mut zlib = Compress::new(Compression::default(), true);
        let mut zrle = Zrle::new();
        for color in [RED, BLUE, RED] {
            // Two tiles across and two down.
            let one = [1, color[0], color[1], color[2]];
            let msg = packed(&mut zlib, &one.repeat(4));
            let got = read(&mut zrle, &msg, rect(65, 66)).await.unwrap();
            let sizes: Vec<_> = got
                .iter()
                .map(|(r, px)| (r.x, r.y, r.width, r.height, px.len()))
                .collect();
            assert_eq!(
                sizes,
                [
                    (5, 7, 64, 64, 4096),
                    (69, 7, 1, 64, 64),
                    (5, 71, 64, 2, 128),
                    (69, 71, 1, 2, 2)
                ]
            );
            assert!(got.iter().all(|(_, px)| px.iter().all(|p| *p == color)));
        }
    }

    #[tokio::test]
    async fn a_large_rectangle_of_raw_tiles_is_read_whole() {
        const TILE: usize = 1 + TILE_PIXELS * 3;
        let mut plain = vec![0; 40 * TILE];
        let mut seed = 1u32;
        for tile in plain.as_chunks_mut::<TILE>().0 {
            // The first byte stays 0: a raw tile.
            for byte in &mut tile[1..] {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *byte = (seed >> 24) as u8;
            }
        }
        let mut zlib = Compress::new(Compression::fast(), true);
        let msg = packed(&mut zlib, &plain);
        let got = read(&mut Zrle::new(), &msg, rect(640, 256)).await.unwrap();
        assert_eq!(got.len(), 40);
        for ((_, px), raw) in got.iter().zip(plain.as_chunks::<TILE>().0) {
            assert!(
                px.iter()
                    .zip(raw[1..].as_chunks::<3>().0)
                    .all(|(p, c)| *p == opaque(*c))
            );
        }
    }

    #[tokio::test]
    async fn wrong_data_ends_with_an_error() {
        let mut zlib = Compress::new(Compression::default(), true);
        // One tile of the four.
        let short = packed(&mut zlib, &[1, 1, 2, 3]);
        let err = read(&mut Zrle::new(), &short, rect(65, 66)).await;
        assert!(matches!(err, Err(Error::BadImage)));
        // Not zlib at all.
        let err = read(&mut Zrle::new(), &[0, 0, 0, 3, 1, 2, 3], rect(1, 1)).await;
        assert!(matches!(err, Err(Error::BadImage)));
        // The connection ends inside.
        let err = read(&mut Zrle::new(), &short[..6], rect(1, 1)).await;
        assert!(matches!(err, Err(Error::Closed)));
        // A bomb: a megabyte of zeros after one small tile.
        let mut zlib = Compress::new(Compression::best(), true);
        let mut bomb = vec![1, 1, 2, 3];
        bomb.resize(1 << 20, 0);
        let bomb = packed(&mut zlib, &bomb);
        assert!(bomb.len() < 4096);
        let err = read(&mut Zrle::new(), &bomb, rect(1, 1)).await;
        assert!(matches!(err, Err(Error::BadImage)));
    }
}
