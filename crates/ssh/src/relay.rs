//! Carrying one forwarded connection between a local socket and its SSH channel.
//!
//! `russh` hands the data of all channels over in one loop, which waits when the queue of any of
//! them is full. A local program that stops reading (`curl ... | less`, a paused download) would so
//! stop the whole session: the terminal, the files and the other forwards. That is why the data from
//! the server waits here, in a buffer with a limit, and a connection whose program takes nothing
//! while the buffer is full is closed; the session itself keeps working.
//!
//! The channel is read message by message and not through its stream: the stream stops at the end of
//! the data and does not show that the server closed the whole channel. A program that only sends
//! would then keep writing into nothing.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use russh::client::Msg;
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

/// Most bytes from the server waiting for one local program.
const MAX_WAITING: usize = 16 * 1024 * 1024;
/// Most bytes waiting for all local programs together.
const MAX_WAITING_ALL: usize = 128 * 1024 * 1024;
/// Every connection may keep this much, also when the others use up the common limit.
const ALWAYS: usize = 256 * 1024;
/// How long a full buffer may hold the session back before the connection is closed. A program that
/// reads slowly makes room all the time and is not affected.
const STALL: Duration = Duration::from_secs(3);
const CHUNK: usize = 32 * 1024;

/// Bytes waiting in all buffers.
static WAITING: AtomicUsize = AtomicUsize::new(0);

/// Data from the server that the local program has not taken yet.
struct Backlog<'a> {
    chunks: VecDeque<Vec<u8>>,
    /// Bytes of the first chunk already written.
    done: usize,
    len: usize,
    all: &'a AtomicUsize,
}

impl<'a> Backlog<'a> {
    fn new(all: &'a AtomicUsize) -> Self {
        Self {
            chunks: VecDeque::new(),
            done: 0,
            len: 0,
            all,
        }
    }

    fn room(&self) -> bool {
        self.len < ALWAYS
            || (self.len < MAX_WAITING && self.all.load(Ordering::Relaxed) < MAX_WAITING_ALL)
    }

    fn push(&mut self, data: &[u8]) {
        // Small messages are joined, so that a chunk does not cost more than what it carries.
        match self.chunks.back_mut() {
            Some(last) if last.len() + data.len() <= CHUNK => last.extend_from_slice(data),
            _ => self.chunks.push_back(data.to_vec()),
        }
        self.len += data.len();
        self.all.fetch_add(data.len(), Ordering::Relaxed);
    }

    /// The next bytes to write; empty when nothing waits.
    fn front(&self) -> &[u8] {
        self.chunks.front().map_or(&[], |c| &c[self.done..])
    }

    fn written(&mut self, n: usize) {
        self.done += n;
        self.len -= n;
        self.all.fetch_sub(n, Ordering::Relaxed);
        if self.chunks.front().is_some_and(|c| c.len() == self.done) {
            self.chunks.pop_front();
            self.done = 0;
        }
    }
}

impl Drop for Backlog<'_> {
    fn drop(&mut self) {
        self.all.fetch_sub(self.len, Ordering::Relaxed);
    }
}

/// What comes from the server.
enum Piece {
    Data(Vec<u8>),
    /// No more data; the other direction goes on.
    End,
    /// The channel is gone in both directions.
    Closed,
}

/// The side of the server. `next` must lose nothing when its future is dropped.
trait Source {
    async fn next(&mut self) -> io::Result<Piece>;
}

impl Source for ChannelReadHalf {
    async fn next(&mut self) -> io::Result<Piece> {
        loop {
            return Ok(match self.wait().await {
                Some(ChannelMsg::Data { data }) => Piece::Data(data.to_vec()),
                Some(ChannelMsg::Eof) => Piece::End,
                Some(ChannelMsg::Close) | None => Piece::Closed,
                Some(_) => continue,
            });
        }
    }
}

/// Closes the channel in every case, also when the relaying is aborted.
struct CloseOnDrop(Option<ChannelWriteHalf<Msg>>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        if let Some(half) = self.0.take() {
            tokio::spawn(async move {
                let _ = half.close().await;
            });
        }
    }
}

/// Copies both directions until both have ended or the server closes the channel, without letting a
/// slow `local` hold back the reading of `channel`.
pub(crate) async fn relay<L>(local: L, channel: Channel<Msg>) -> io::Result<()>
where
    L: AsyncRead + AsyncWrite,
{
    let (mut from, half) = channel.split();
    let to = half.make_writer();
    let _close = CloseOnDrop(Some(half));
    both(local, &mut from, to).await
}

async fn both<L, R, W>(local: L, from: &mut R, mut to: W) -> io::Result<()>
where
    L: AsyncRead + AsyncWrite,
    R: Source,
    W: AsyncWrite + Unpin,
{
    let (mut local_read, mut local_write) = tokio::io::split(local);
    // To the server: the writing waits for the window of this channel alone, so a plain copy does.
    let up = async {
        tokio::io::copy(&mut local_read, &mut to).await?;
        to.shutdown().await
    };
    let down = async {
        if !buffered(from, &mut local_write, &WAITING, STALL).await? {
            local_write.shutdown().await?;
            return Ok::<_, io::Error>(Some(from));
        }
        Ok(None)
    };
    tokio::pin!(up, down);
    let mut sent = false;
    let from = loop {
        tokio::select! {
            r = &mut up, if !sent => {
                r?;
                sent = true;
            }
            r = &mut down => match r? {
                Some(from) => break from,
                None => return Ok(()),
            },
        }
    };
    if sent {
        return Ok(());
    }
    // The server has nothing more to say, but it may still take data, until it closes the channel.
    let closed = async { while !matches!(from.next().await, Ok(Piece::Closed) | Err(_)) {} };
    tokio::select! {
        r = &mut up => r,
        () = closed => Ok(()),
    }
}

/// Copies the data of the server to `to` until its end; `true` when the whole channel is closed.
async fn buffered<R, W>(
    from: &mut R,
    to: &mut W,
    all: &AtomicUsize,
    stall: Duration,
) -> io::Result<bool>
where
    R: Source,
    W: AsyncWrite + Unpin,
{
    let mut backlog = Backlog::new(all);
    let (mut ended, mut closed) = (false, false);
    let mut full_since: Option<Instant> = None;
    loop {
        if ended && backlog.len == 0 {
            return Ok(closed);
        }
        let room = backlog.room();
        let wait = if room || ended {
            full_since = None;
            Duration::ZERO
        } else {
            let full = full_since.get_or_insert_with(Instant::now).elapsed();
            if full >= stall {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the local program does not read the data",
                ));
            }
            // The common limit is freed by the other connections, so it is checked again soon.
            (stall - full).min(Duration::from_millis(50))
        };
        tokio::select! {
            got = from.next(), if room && !ended => match got? {
                Piece::Data(data) => backlog.push(&data),
                Piece::End => ended = true,
                Piece::Closed => (ended, closed) = (true, true),
            },
            put = to.write(backlog.front()), if backlog.len > 0 => match put? {
                0 => return Err(io::ErrorKind::WriteZero.into()),
                n => backlog.written(n),
            },
            () = tokio::time::sleep(wait), if !room && !ended => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, DuplexStream};

    /// The end of the stream is the end of the data.
    impl Source for DuplexStream {
        async fn next(&mut self) -> io::Result<Piece> {
            let mut buf = vec![0u8; CHUNK];
            let n = self.read(&mut buf).await?;
            buf.truncate(n);
            Ok(if n == 0 { Piece::End } else { Piece::Data(buf) })
        }
    }

    /// A server that sends prepared messages.
    struct Script(tokio::sync::mpsc::Receiver<Piece>);

    impl Source for Script {
        async fn next(&mut self) -> io::Result<Piece> {
            Ok(self.0.recv().await.unwrap_or(Piece::Closed))
        }
    }

    #[tokio::test]
    async fn a_closed_channel_ends_a_program_that_only_sends() {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let (mut program, local) = tokio::io::duplex(1000);
        let (to, mut server) = tokio::io::duplex(1000);
        let relaying = tokio::spawn(async move { both(local, &mut Script(rx), to).await });
        tx.send(Piece::Data(b"bye".to_vec())).await.unwrap();
        tx.send(Piece::End).await.unwrap();
        // The end of the data alone leaves the other direction open.
        let mut got = [0u8; 3];
        program.read_exact(&mut got).await.unwrap();
        assert_eq!(program.read(&mut [0u8; 1]).await.unwrap(), 0);
        program.write_all(b"more").await.unwrap();
        let mut got = [0u8; 4];
        server.read_exact(&mut got).await.unwrap();
        assert!(!relaying.is_finished());
        tx.send(Piece::Closed).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), relaying)
            .await
            .expect("the relaying ends")
            .unwrap()
            .unwrap();
        assert!(program.write_all(b"lost").await.is_err());
    }

    #[tokio::test]
    async fn data_passes_whole_and_the_end_too() {
        let all = AtomicUsize::new(0);
        let (mut server, mut from) = tokio::io::duplex(1000);
        let (mut to, mut program) = tokio::io::duplex(700);
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let sent = data.clone();
        let writer = async move {
            for part in sent.chunks(777) {
                server.write_all(part).await.unwrap();
            }
        };
        let copy = async {
            buffered(&mut from, &mut to, &all, STALL).await.unwrap();
            to.shutdown().await.unwrap();
        };
        let reader = async {
            let mut got = Vec::new();
            program.read_to_end(&mut got).await.unwrap();
            got
        };
        let ((), (), got) = tokio::join!(writer, copy, reader);
        assert!(got == data);
        assert_eq!(all.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn a_program_that_does_not_read_ends_the_connection() {
        // The common limit is used up by others, so this connection has only its own part.
        let all = AtomicUsize::new(MAX_WAITING_ALL);
        let (mut server, mut from) = tokio::io::duplex(1 << 16);
        let (mut to, _program) = tokio::io::duplex(1000);
        let writer = tokio::spawn(async move {
            let block = vec![1u8; 1 << 16];
            while server.write_all(&block).await.is_ok() {}
        });
        let err = buffered(&mut from, &mut to, &all, Duration::from_millis(200))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        // What waited is given back.
        assert_eq!(all.load(Ordering::Relaxed), MAX_WAITING_ALL);
        drop(from);
        writer.await.unwrap();
    }

    #[test]
    fn the_limits_leave_every_connection_its_part() {
        let all = AtomicUsize::new(0);
        let mut b = Backlog::new(&all);
        b.push(&vec![0; MAX_WAITING]);
        assert!(!b.room());
        b.written(1);
        assert!(b.room());
        all.fetch_add(MAX_WAITING_ALL, Ordering::Relaxed);
        assert!(!b.room());
        assert!(Backlog::new(&all).room());
        drop(b);
        assert_eq!(all.load(Ordering::Relaxed), MAX_WAITING_ALL);
    }
}
