//! Flow control of a stream to the interface (RDP image, SSH terminal output).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::Notify;

/// Limits of the image window (RDP, VNC); within them it is two full screens. The interface
/// acknowledges the image in steps of 1 MiB, so the window has to be well above that.
const IMAGE_WINDOW_MIN: u64 = 4 * 1024 * 1024;
const IMAGE_WINDOW_MAX: u64 = 64 * 1024 * 1024;
/// SSH terminal output window. The terminal processes data slower than the network delivers it
/// (e.g. `cat` of a big file), and many sessions at once should not take memory beyond measure. All of
/// it is still written out after Ctrl+C, so the window is a few acknowledgements (256 KiB) wide.
pub const SSH_WINDOW: u64 = 1024 * 1024;

/// Flow control of one session. The channel to the interface has no limit, so without it a slowly
/// drawing interface (or a quickly changing screen, a quickly flowing terminal) would make memory
/// grow without bound. The session loop counts the bytes sent, the interface acknowledges the
/// received ones (`rdp_ack`, `ssh_ack`), and once the window is exceeded the loop stops taking
/// events from the source, which through the queue, the pipe and the network slows down the server
/// itself.
pub struct Flow {
    window: AtomicU64,
    outstanding: AtomicU64,
    acked: Notify,
}

impl Flow {
    pub fn new(window: u64) -> Self {
        Self {
            window: AtomicU64::new(window),
            outstanding: AtomicU64::new(0),
            acked: Notify::new(),
        }
    }

    /// Flow of the image of a desktop of this size.
    pub fn for_desktop(width: u16, height: u16) -> Self {
        let flow = Self::new(IMAGE_WINDOW_MIN);
        flow.fit_desktop(width, height);
        flow
    }

    /// The window of two screens: with a slow interface or a slow link to the graphics card the
    /// image on the screen is then at most two screens behind, whatever the size of the desktop.
    pub fn fit_desktop(&self, width: u16, height: u16) {
        let screen = u64::from(width) * u64::from(height) * 4;
        let window = (2 * screen).clamp(IMAGE_WINDOW_MIN, IMAGE_WINDOW_MAX);
        self.window.store(window, Ordering::Relaxed);
        // A larger window may already have room.
        self.acked.notify_one();
    }

    pub fn sent(&self, bytes: u64) {
        self.outstanding.fetch_add(bytes, Ordering::Relaxed);
    }

    /// The interface received `bytes` bytes. An excess acknowledgment zeroes the counter.
    pub fn ack(&self, bytes: u64) {
        // Saturating subtraction in a `compare_exchange` loop: works on every compiler version
        // (`fetch_update` is deprecated since Rust 1.100, and older ones lack its successor).
        let mut current = self.outstanding.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_sub(bytes);
            match self.outstanding.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(seen) => current = seen,
            }
        }
        self.acked.notify_one();
    }

    pub(crate) fn congested(&self) -> bool {
        self.outstanding.load(Ordering::Relaxed) > self.window.load(Ordering::Relaxed)
    }

    /// Waits until there is room in the window. Returns `false` when the session ceased to exist in
    /// the meantime (`alive` is checked every 250 ms, so that closing a session does not leave the
    /// loop hanging).
    pub async fn wait(&self, alive: impl Fn() -> bool) -> bool {
        while self.congested() {
            if !alive() {
                return false;
            }
            let _ = tokio::time::timeout(Duration::from_millis(250), self.acked.notified()).await;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn image_flow_waits_for_acks_and_stops_when_session_is_gone() {
        const WINDOW: u64 = 16 * 1024 * 1024;
        let flow = Flow::new(WINDOW);
        // Within the window: no waiting, also exactly at the boundary.
        flow.sent(WINDOW);
        assert!(!flow.congested());
        assert!(flow.wait(|| true).await);
        // Over the window: waiting lasts until an acknowledgment.
        flow.sent(1);
        assert!(flow.congested());
        let waiting = tokio::time::timeout(Duration::from_millis(100), flow.wait(|| true)).await;
        assert!(waiting.is_err(), "without an acknowledgment the loop waits");
        flow.ack(1024);
        assert!(flow.wait(|| true).await);
        // The session disappeared during the stall: waiting ends with `false`.
        flow.sent(WINDOW);
        assert!(!flow.wait(|| false).await);
        // An excess acknowledgment does not wrap the counter.
        flow.ack(u64::MAX);
        assert!(!flow.congested());
        assert!(flow.wait(|| true).await);
    }

    #[test]
    fn image_window_follows_the_desktop() {
        let window = |f: &Flow| f.window.load(Ordering::Relaxed);
        let flow = Flow::for_desktop(1920, 1080);
        assert_eq!(window(&flow), 2 * 1920 * 1080 * 4);
        flow.fit_desktop(640, 480);
        assert_eq!(window(&flow), IMAGE_WINDOW_MIN);
        flow.fit_desktop(8192, 8192);
        assert_eq!(window(&flow), IMAGE_WINDOW_MAX);
    }

    #[tokio::test]
    async fn ssh_window_is_smaller_and_released_by_acks() {
        assert_eq!(SSH_WINDOW, 1024 * 1024);
        let flow = Flow::new(SSH_WINDOW);
        flow.sent(SSH_WINDOW);
        assert!(flow.wait(|| true).await, "exactly the window still fits");
        flow.sent(1);
        let waiting = tokio::time::timeout(Duration::from_millis(100), flow.wait(|| true)).await;
        assert!(waiting.is_err());
        // An acknowledgment arriving during the wait wakes the loop.
        let flow = std::sync::Arc::new(flow);
        let f = flow.clone();
        let waiter = tokio::spawn(async move { f.wait(|| true).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        flow.ack(4096);
        assert!(
            tokio::time::timeout(Duration::from_secs(10), waiter)
                .await
                .unwrap()
                .unwrap()
        );
        // Closing the session interrupts the wait.
        flow.sent(SSH_WINDOW);
        assert!(!flow.wait(|| false).await);
    }
}
