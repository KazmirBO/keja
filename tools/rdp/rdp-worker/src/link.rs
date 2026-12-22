//! Outgoing side of the session loop: clipboard data goes out in small pieces between everything
//! else.
//!
//! A pasted 4K screenshot is over 30 MB. Written in one go from the only loop of the process, it
//! held back the image, the sound, the keyboard and the mouse for as long as the link needed to
//! carry it (13 s at 20 Mb/s). Here the packets of the clipboard channel wait in a queue, from which
//! the loop takes the next piece only when the previous one has left for the system. Every other
//! packet goes out at once. The order within the clipboard channel does not change: all its
//! packets go through the queue, so a short message never lands in the middle of a long one.
//!
//! The module also keeps the packets of other channels that arrive during a reactivation (see
//! `reactivate` in `main`).

use std::borrow::Cow;
use std::collections::VecDeque;
use std::io;
use std::time::{Duration, Instant};

use ironrdp_connector::MonotonicInstant;
use ironrdp_core::decode;
use ironrdp_pdu::Action;
use ironrdp_pdu::mcs::McsMessage;
use ironrdp_pdu::x224::X224;

use crate::Framed;

/// The largest piece of the queue handed to the socket at a time.
const PIECE: usize = 64 * 1024;
/// With this much waiting, clipboard events are not processed any more, so that a server asking for
/// file after file without receiving them does not fill the memory.
const BACKLOG: usize = 8 * 1024 * 1024;
/// Limit of the packets set aside during one reactivation, which takes a fraction of a second.
const MAX_HELD: usize = 16 * 1024 * 1024;

/// Packets of the clipboard channel waiting to be sent.
#[derive(Default)]
struct Bulk {
    channel: Option<u16>,
    packets: VecDeque<Vec<u8>>,
    bytes: usize,
}

/// Length of the first TPKT packet of `bytes`; `None` for fast-path input or a damaged header.
fn tpkt_len(bytes: &[u8]) -> Option<usize> {
    let [3, _, high, low, ..] = *bytes else {
        return None;
    };
    let len = usize::from(u16::from_be_bytes([high, low]));
    (4..=bytes.len()).contains(&len).then_some(len)
}

/// MCS channel of a TPKT packet that carries a Send Data Request.
pub(crate) fn sent_channel(packet: &[u8]) -> Option<u16> {
    match decode::<X224<McsMessage<'_>>>(packet) {
        Ok(X224(McsMessage::SendDataRequest(data))) => Some(data.channel_id),
        _ => None,
    }
}

/// MCS channel of a packet from the server; `None` when it is not channel data.
pub(crate) fn received_channel(packet: &[u8]) -> Option<u16> {
    match decode::<X224<McsMessage<'_>>>(packet) {
        Ok(X224(McsMessage::SendDataIndication(data))) => Some(data.channel_id),
        _ => None,
    }
}

impl Bulk {
    /// Puts the packets of the clipboard channel in the queue and returns the rest, to be sent now.
    fn sort<'a>(&mut self, frame: &'a [u8]) -> Cow<'a, [u8]> {
        let Some(channel) = self.channel else {
            return Cow::Borrowed(frame);
        };
        let mut rest = frame;
        let mut now = Vec::new();
        let mut queued = false;
        while let Some(len) = tpkt_len(rest) {
            let (packet, tail) = rest.split_at(len);
            if sent_channel(packet) == Some(channel) {
                queued = true;
                self.bytes += packet.len();
                self.packets.push_back(packet.to_vec());
            } else {
                now.extend_from_slice(packet);
            }
            rest = tail;
        }
        if !queued {
            return Cow::Borrowed(frame);
        }
        now.extend_from_slice(rest);
        Cow::Owned(now)
    }

    /// The next whole packets, up to `PIECE` in total (at least one).
    fn piece(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(next) = self.packets.front() {
            if !out.is_empty() && out.len() + next.len() > PIECE {
                break;
            }
            out.extend_from_slice(next);
            self.bytes -= next.len();
            self.packets.pop_front();
        }
        out
    }
}

/// Connection of the session loop.
pub(crate) struct Link {
    pub(crate) framed: Framed,
    bulk: Bulk,
    held: VecDeque<(Vec<u8>, Option<MonotonicInstant>)>,
    held_bytes: usize,
}

impl Link {
    /// `clipboard`: MCS channel whose packets go through the queue.
    pub(crate) fn new(framed: Framed, clipboard: Option<u16>) -> Self {
        Self {
            framed,
            bulk: Bulk {
                channel: clipboard,
                ..Bulk::default()
            },
            held: VecDeque::new(),
            held_bytes: 0,
        }
    }

    /// Sends a frame: right away, or through the queue for the clipboard channel.
    pub(crate) fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        let now = self.bulk.sort(frame);
        if now.is_empty() {
            return Ok(());
        }
        self.framed.write_all(&now)
    }

    /// Hands the next piece of the queue to the socket when nothing waits there. Called on every
    /// pass of the session loop.
    pub(crate) fn pump(&mut self) -> io::Result<()> {
        if self.bulk.packets.is_empty() || self.sock_pending() > 0 {
            return Ok(());
        }
        let piece = self.bulk.piece();
        self.framed.write_all(&piece)
    }

    /// Whether clipboard events have to wait for the queue (see `BACKLOG`).
    pub(crate) fn congested(&self) -> bool {
        self.bulk.bytes >= BACKLOG
    }

    /// Whether the system has not taken everything yet, so the loop has to come back soon.
    pub(crate) fn waiting_to_send(&mut self) -> bool {
        !self.bulk.packets.is_empty() || self.sock_pending() > 0
    }

    fn sock_pending(&mut self) -> usize {
        self.framed.get_inner_mut().0.sock_mut().pending()
    }

    /// Waits until everything sent has left the process, at most `limit`: at the end of a session
    /// the process exits, and what waits in the socket buffer of the process would be lost.
    pub(crate) fn drain(&mut self, limit: Duration) {
        let deadline = Instant::now() + limit;
        let sock = self.framed.get_inner_mut().0.sock_mut();
        while sock.push().is_ok() && sock.pending() > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Sets aside a packet received during a reactivation; `false` when there is too much of them.
    pub(crate) fn hold(&mut self, packet: &[u8]) -> bool {
        self.held_bytes += packet.len();
        self.held
            .push_back((packet.to_vec(), self.framed.last_read_at()));
        self.held_bytes <= MAX_HELD
    }

    /// The next PDU: first those set aside, then from the network.
    pub(crate) fn read_pdu(&mut self) -> io::Result<(Action, Vec<u8>, Option<MonotonicInstant>)> {
        if let Some((packet, at)) = self.held.pop_front() {
            self.held_bytes -= packet.len();
            return Ok((Action::X224, packet, at));
        }
        let (action, pdu) = self.framed.read_pdu()?;
        Ok((action, pdu.into(), self.framed.last_read_at()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironrdp_pdu::mcs::SendDataRequest;

    fn packet(channel_id: u16, data: &[u8]) -> Vec<u8> {
        ironrdp_core::encode_vec(&X224(McsMessage::SendDataRequest(SendDataRequest {
            initiator_id: 1007,
            channel_id,
            user_data: Cow::Borrowed(data),
        })))
        .unwrap()
    }

    fn bulk() -> Bulk {
        Bulk {
            channel: Some(1005),
            ..Bulk::default()
        }
    }

    #[test]
    fn only_clipboard_packets_wait_and_keep_their_order() {
        let mut b = bulk();
        let (clip1, sound, clip2) = (
            packet(1005, b"one"),
            packet(1006, b"s"),
            packet(1005, b"two"),
        );
        let frame = [clip1.clone(), sound.clone(), clip2.clone()].concat();
        assert_eq!(b.sort(&frame).as_ref(), sound);
        assert_eq!(b.bytes, clip1.len() + clip2.len());
        assert_eq!(b.piece(), [clip1, clip2].concat());
        assert_eq!((b.bytes, b.packets.len()), (0, 0));
    }

    #[test]
    fn input_and_damaged_frames_go_out_unchanged() {
        let mut b = bulk();
        // Fast-path input starts with a byte whose two lowest bits are zero.
        for frame in [
            &[0x04, 0x05, 0x00, 0x1e, 0x00][..],
            &[3, 0, 0xff, 0xff, 1],
            &[3],
            &[],
        ] {
            assert_eq!(b.sort(frame).as_ref(), frame);
        }
        assert!(b.packets.is_empty());
        let mut none = Bulk::default();
        let p = packet(1005, b"x");
        assert_eq!(none.sort(&p).as_ref(), p);
    }

    #[test]
    fn a_long_queue_goes_out_in_pieces_of_whole_packets() {
        let mut b = bulk();
        let one = packet(1005, &[7; 1600]);
        for _ in 0..100 {
            b.sort(&one);
        }
        let mut sent = 0;
        while !b.packets.is_empty() {
            let piece = b.piece();
            assert!(piece.len() <= PIECE && piece.len().is_multiple_of(one.len()));
            sent += piece.len();
        }
        assert_eq!((sent, b.bytes), (100 * one.len(), 0));
    }
}
