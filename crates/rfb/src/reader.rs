//! The messages of the server after the login. The image goes straight to the shared framebuffer,
//! piece by piece, so nothing of the size of the desktop is held besides it.

use tokio::io::{AsyncRead, AsyncReadExt, BufReader};

use crate::zrle::Zrle;
use crate::{Error, MAX_CURSOR_SIDE, MAX_UNREPORTED, Rect, Shared, Update};

const RAW: i32 = 0;
const COPY: i32 = 1;
const ZRLE: i32 = 16;
const CURSOR: i32 = -239;
const DESKTOP_SIZE: i32 = -223;
const EXTENDED_DESKTOP_SIZE: i32 = -308;
/// In the order of preference. Tight is left out (JPEG would need another decoder), and so is the
/// clipboard: RFB carries it as Latin-1.
const ENCODINGS: [i32; 6] = [ZRLE, COPY, RAW, CURSOR, DESKTOP_SIZE, EXTENDED_DESKTOP_SIZE];
/// Read buffer; larger reads go past it.
const BUFFER: usize = 64 * 1024;
/// Raw pixels moved to the framebuffer at a time (at least one row).
const RAW_PIECE: usize = 256 * 1024;

/// The first messages of the client: the pixel format (RGB in the first three bytes of four) and
/// the encodings.
pub(crate) fn setup() -> Vec<u8> {
    let mut m = vec![0, 0, 0, 0];
    // 32 bits, depth 24, little endian, true color, the largest value and the shift of each color.
    m.extend([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0]);
    m.extend([2, 0, 0, ENCODINGS.len() as u8]);
    for e in ENCODINGS {
        m.extend(e.to_be_bytes());
    }
    m
}

/// Reads until the connection ends and returns the reason.
pub(crate) async fn run<R>(from: R, shared: &Shared) -> Error
where
    R: AsyncRead + Unpin,
{
    let mut from = BufReader::with_capacity(BUFFER, from);
    let mut zrle = Zrle::new();
    loop {
        if let Err(why) = message(&mut from, &mut zrle, shared).await {
            return why;
        }
    }
}

async fn message<R>(from: &mut R, zrle: &mut Zrle, shared: &Shared) -> Result<(), Error>
where
    R: AsyncRead + Unpin,
{
    match from.read_u8().await? {
        0 => {
            while shared.lock().finished.len() >= MAX_UNREPORTED {
                shared.room.notified().await;
            }
            from.read_u8().await?;
            for _ in 0..from.read_u16().await? {
                // A few bytes may move the whole desktop, and what is already in the buffer is read
                // without waiting, so a closed session would otherwise go on for minutes.
                tokio::task::coop::consume_budget().await;
                rectangle(from, zrle, shared).await?;
            }
            {
                let mut state = shared.lock();
                let changed = std::mem::take(&mut state.changed);
                state.finished.push_back(changed);
            }
            shared.news.notify_one();
        }
        // Colors of a palette, which the pixel format does not use.
        1 => {
            skip(from, 3).await?;
            let colors = from.read_u16().await?;
            skip(from, u64::from(colors) * 6).await?;
        }
        // The bell.
        2 => {}
        // The clipboard of the server.
        3 => {
            skip(from, 3).await?;
            let len = from.read_u32().await?;
            skip(from, u64::from(len)).await?;
        }
        kind => {
            return Err(Error::Protocol(format!("unknown message {kind}")));
        }
    }
    Ok(())
}

async fn rectangle<R>(from: &mut R, zrle: &mut Zrle, shared: &Shared) -> Result<(), Error>
where
    R: AsyncRead + Unpin,
{
    let r = Rect {
        x: from.read_u16().await?,
        y: from.read_u16().await?,
        width: from.read_u16().await?,
        height: from.read_u16().await?,
    };
    let encoding = from.read_i32().await?;
    // Only the reader changes the size, so a rectangle checked here still fits later.
    if matches!(encoding, RAW | COPY | ZRLE) && !r.is_empty() && !shared.lock().fb.holds(&r) {
        return Err(Error::Protocol("image outside the desktop".into()));
    }
    match encoding {
        RAW => raw(from, r, shared).await,
        COPY => {
            let x = from.read_u16().await?;
            let y = from.read_u16().await?;
            if r.is_empty() {
                return Ok(());
            }
            shared.change(|state| {
                if !state.fb.holds(&Rect { x, y, ..r }) {
                    return Err(Error::Protocol("copy outside the desktop".into()));
                }
                state.fb.copy(&r, x, y);
                state.damage.add(&r);
                Ok(())
            })
        }
        ZRLE => {
            zrle.read(from, r, |at, pixels| {
                shared.change(|state| {
                    state.fb.put(&at, pixels.as_flattened());
                    state.damage.add(&at);
                });
            })
            .await
        }
        CURSOR => {
            let shape = cursor(from, r).await?;
            shared.change(|state| state.cursor = Some(shape));
            Ok(())
        }
        DESKTOP_SIZE => shared.change(|state| state.resize(r.width, r.height)),
        EXTENDED_DESKTOP_SIZE => {
            let screens = from.read_u8().await?;
            skip(from, 3 + u64::from(screens) * 16).await?;
            // The position is the reason and the result: a refused request of this client leaves
            // the size as it was.
            if r.x == 1 && r.y != 0 {
                return Ok(());
            }
            shared.change(|state| state.resize(r.width, r.height))
        }
        other => Err(Error::Protocol(format!("unknown encoding {other}"))),
    }
}

async fn raw<R>(from: &mut R, r: Rect, shared: &Shared) -> Result<(), Error>
where
    R: AsyncRead + Unpin,
{
    if r.is_empty() {
        return Ok(());
    }
    let row = usize::from(r.width) * 4;
    // At least one row, and never more than the height, which fits u16.
    let rows = (RAW_PIECE / row).clamp(1, usize::from(r.height)) as u16;
    let mut piece = vec![0; row * usize::from(rows)];
    let mut done = 0;
    while done < r.height {
        let at = Rect {
            y: r.y + done,
            height: rows.min(r.height - done),
            ..r
        };
        let piece = &mut piece[..row * usize::from(at.height)];
        from.read_exact(piece).await?;
        // The fourth byte is padding in the pixel format; the view draws it as alpha.
        for px in piece.as_chunks_mut::<4>().0 {
            px[3] = 255;
        }
        shared.change(|state| {
            state.fb.put(&at, piece);
            state.damage.add(&at);
        });
        done += at.height;
    }
    Ok(())
}

/// A cursor shape: the pixels, then a bit mask with rows from full bytes. The position of the
/// rectangle is the hot spot.
async fn cursor<R>(from: &mut R, r: Rect) -> Result<Update, Error>
where
    R: AsyncRead + Unpin,
{
    let pixels = u64::from(r.width) * u64::from(r.height) * 4;
    let mask_row = usize::from(r.width).div_ceil(8);
    let mask = mask_row as u64 * u64::from(r.height);
    if r.is_empty() || r.width > MAX_CURSOR_SIDE || r.height > MAX_CURSOR_SIDE {
        skip(from, pixels + mask).await?;
        return Ok(Update::CursorDefault);
    }
    let mut rgba = vec![0; pixels as usize];
    from.read_exact(&mut rgba).await?;
    let mut visible = vec![0; mask as usize];
    from.read_exact(&mut visible).await?;
    for (line, bits) in rgba
        .chunks_exact_mut(usize::from(r.width) * 4)
        .zip(visible.chunks_exact(mask_row))
    {
        for (i, px) in line.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let shown = bits[i / 8] >> (7 - i % 8) & 1;
            px[3] = shown * 255;
        }
    }
    Ok(Update::Cursor {
        hot_x: r.x.min(r.width - 1),
        hot_y: r.y.min(r.height - 1),
        width: r.width,
        height: r.height,
        rgba,
    })
}

async fn skip<R>(from: &mut R, len: u64) -> Result<(), Error>
where
    R: AsyncRead + Unpin,
{
    let got = tokio::io::copy(&mut from.take(len), &mut tokio::io::sink()).await?;
    if got == len {
        Ok(())
    } else {
        Err(Error::Closed)
    }
}
