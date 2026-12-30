//! The network connection under an SSH session, with two guards `russh` does not have: a limit on a
//! write the network does not take, and an end that comes at once when connecting is abandoned.
//!
//! `russh` checks the keepalive only between its writes to the socket. When the network disappears
//! during a large upload, the send buffer of the system is full, the write waits and nobody counts
//! the unanswered keepalives any more: the tab looks alive until TCP gives up (about 15 minutes on
//! Linux). A limit on the write alone does not touch a healthy session that only receives slowly.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use tokio::time::{Instant, Sleep, sleep};

/// A limit noticed this long after its moment was not up on a running program: the computer slept (on
/// Windows its clock goes on then) or the process was stopped.
const SLEPT: Duration = Duration::from_secs(5);

/// Held while a hop is being connected; dropping it without `keep` ends the connection. The task of
/// `russh` does not notice an abandoned handle during the key exchange, so a cancelled or timed out
/// attempt would leave it and its socket waiting for the server.
pub(crate) struct Hold(Option<oneshot::Sender<()>>);

impl Hold {
    /// The hop is connected: from now on its handle decides about the connection.
    pub fn keep(mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(());
        }
    }
}

pub(crate) struct Link<S> {
    inner: S,
    /// Longest wait for the network to take any part of a write; `None` without a limit.
    stall: Option<Duration>,
    waiting: Option<Pin<Box<Sleep>>>,
    /// The other end of `Hold`; `None` once the hop is connected.
    hold: Option<oneshot::Receiver<()>>,
}

impl<S> Link<S> {
    pub fn new(inner: S, stall: Option<Duration>) -> (Self, Hold) {
        let (tx, rx) = oneshot::channel();
        let link = Self {
            inner,
            stall,
            waiting: None,
            hold: Some(rx),
        };
        (link, Hold(Some(tx)))
    }

    /// Passes the result of a write on, or an error when the network takes nothing for too long.
    fn progress<T>(
        &mut self,
        cx: &mut Context<'_>,
        got: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let Some(stall) = self.stall else {
            return got;
        };
        if got.is_ready() {
            self.waiting = None;
            return got;
        }
        let timer = self.waiting.get_or_insert_with(|| Box::pin(sleep(stall)));
        while timer.as_mut().poll(cx).is_ready() {
            let now = Instant::now();
            let late = now.duration_since(timer.deadline());
            // A later write starts with a new limit instead of a timer that has already ended.
            timer.as_mut().reset(now + stall);
            if late > SLEPT {
                // The network has had no time to take anything yet, so it gets a whole new limit.
                continue;
            }
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the network does not take the data",
            )));
        }
        Poll::Pending
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Link<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(hold) = self.hold.as_mut()
            && let Poll::Ready(kept) = Pin::new(hold).poll(cx)
        {
            self.hold = None;
            if kept.is_err() {
                return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
            }
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Link<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let got = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.progress(cx, got)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let got = Pin::new(&mut self.inner).poll_flush(cx);
        self.progress(cx, got)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const STALL: Duration = Duration::from_millis(200);

    // The clock of the test moves only when every task waits: on a real one a loaded machine could be
    // late with the slow reads by more than the limit.
    #[tokio::test(start_paused = true)]
    async fn a_write_the_network_does_not_take_ends() {
        let (near, mut far) = tokio::io::duplex(1000);
        let (mut link, hold) = Link::new(near, Some(STALL));
        hold.keep();
        // Slow, but moving: longer than the limit in total.
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 1000];
            for _ in 0..5 {
                tokio::time::sleep(STALL / 2).await;
                far.read_exact(&mut buf).await.unwrap();
            }
            far
        });
        link.write_all(&[0; 5000]).await.unwrap();
        let _far = reader.await.unwrap();
        let err = link.write_all(&[0; 5000]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn a_write_waiting_during_sleep_gets_a_new_limit() {
        let (near, mut far) = tokio::io::duplex(1000);
        let (mut link, hold) = Link::new(near, Some(STALL));
        hold.keep();
        let writer = tokio::spawn(async move {
            let sent = link.write_all(&[0; 2000]).await;
            (sent, link)
        });
        // The write waits with its limit running, and then an hour passes at once.
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(3600)).await;
        tokio::time::sleep(STALL / 2).await;
        tokio::time::timeout(STALL, far.read_exact(&mut [0u8; 2000]))
            .await
            .expect("the writer goes on")
            .unwrap();
        let (sent, mut link) = writer.await.unwrap();
        sent.unwrap();
        // The limit itself still works afterwards.
        let err = link.write_all(&[0; 5000]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn an_abandoned_attempt_ends_the_reading() {
        let (near, _far) = tokio::io::duplex(1000);
        let (mut link, hold) = Link::new(near, None);
        let reading = tokio::spawn(async move { link.read(&mut [0u8; 10]).await });
        tokio::task::yield_now().await;
        drop(hold);
        let got = tokio::time::timeout(Duration::from_secs(5), reading).await;
        assert_eq!(
            got.unwrap().unwrap().unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
    }

    #[tokio::test]
    async fn a_kept_connection_goes_on() {
        let (near, mut far) = tokio::io::duplex(1000);
        let (mut link, hold) = Link::new(near, None);
        hold.keep();
        far.write_all(b"ok").await.unwrap();
        let mut buf = [0u8; 2];
        link.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
    }
}
