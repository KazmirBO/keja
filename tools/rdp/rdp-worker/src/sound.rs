//! Sound of the remote session ([MS-RDPEA] over the static `rdpsnd` channel) and the `rdpdr`
//! channel without devices that a Windows server requires before it uses `rdpsnd` ([MS-RDPEA],
//! appendix A, note 1: without `rdpdr` the server sends nothing on `rdpsnd`).
//!
//! Playback goes through `ironrdp-rdpsnd-native` (CPAL: WASAPI on Windows, ALSA on Linux, Core
//! Audio on macOS) on the default output device of the system, which it follows when it changes.
//! Only formats decoded without extra libraries are offered (PCM, ADPCM, G.711, GSM 6.10): Opus
//! would build libopus from C, and AAC imports Media Foundation at load time, which Windows N
//! editions lack (see `h264::mf`).
//!
//! The player works in a thread of its own: closing its stream waits for the playback thread of
//! CPAL, and a device that disappeared in the middle of a write can keep that one busy forever. The
//! session loop only puts commands in a queue and never waits.
//!
//! A message of the server that cannot be decoded is skipped with a log entry instead of ending
//! the whole session, as in `clip` and `scard`.

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::Duration;

use ironrdp_core::impl_as_any;
use ironrdp_pdu::PduResult;
use ironrdp_pdu::gcc::ChannelName;
use ironrdp_rdpdr::{NoopRdpdrBackend, Rdpdr};
use ironrdp_rdpsnd::client::{NoopRdpsndBackend, Rdpsnd, RdpsndClientHandler};
use ironrdp_rdpsnd::pdu::{AudioFormat, AudioFormatFlags, PitchPdu, VolumePdu};
use ironrdp_rdpsnd_native::cpal::RdpsndBackend;
use ironrdp_svc::{CompressionCondition, SvcClientProcessor, SvcMessage, SvcProcessor};

use crate::log_cap::LogCap;

fn tolerant(channel: &str, result: PduResult<Vec<SvcMessage>>) -> PduResult<Vec<SvcMessage>> {
    static LOG: LogCap = LogCap::new("sound", 20);
    Ok(result.unwrap_or_else(|e| {
        LOG.log(format!("channel {channel} skipped a server message: {e}"));
        Vec::new()
    }))
}

/// Commands waiting for the player thread; a thread that is stuck gets no more of them.
const QUEUE: usize = 256;

enum Command {
    Wave(AudioFormat, u32, Vec<u8>),
    Volume(VolumePdu),
    Close,
}

/// The player in its own thread, seen from the session loop.
#[derive(Debug)]
struct Player<B> {
    /// Answers the questions about formats; it never opens a stream.
    formats: B,
    /// Missing when the thread could not start.
    queue: Option<SyncSender<Command>>,
    /// Latency of the playback after the last wave, in microseconds.
    latency: Arc<AtomicU64>,
    dropped: bool,
}

impl<B: RdpsndClientHandler + 'static> Player<B> {
    fn new(formats: B, backend: B) -> Self {
        let (tx, rx) = sync_channel(QUEUE);
        let latency = Arc::new(AtomicU64::new(0));
        let shared = latency.clone();
        let started = std::thread::Builder::new()
            .name("sound".into())
            .spawn(move || play(backend, &rx, &shared));
        if let Err(e) = &started {
            crate::log(format!("sound: could not start the player: {e}"));
        }
        Self {
            formats,
            queue: started.is_ok().then_some(tx),
            latency,
            dropped: false,
        }
    }

    fn command(&mut self, command: Command) {
        let Some(queue) = &self.queue else { return };
        if queue.try_send(command).is_err() && !std::mem::replace(&mut self.dropped, true) {
            crate::log("sound: the player does not keep up or has stopped, skipping its commands");
        }
    }
}

/// Ends when the session drops its `Player`.
fn play(mut backend: impl RdpsndClientHandler, commands: &Receiver<Command>, latency: &AtomicU64) {
    for command in commands {
        match command {
            Command::Wave(format, timestamp, data) => {
                backend.wave(&format, timestamp, Cow::Owned(data));
                let micros = u64::try_from(backend.playback_latency().as_micros());
                latency.store(micros.unwrap_or(u64::MAX), Ordering::Relaxed);
            }
            Command::Volume(volume) => backend.set_volume(volume),
            Command::Close => {
                backend.close();
                latency.store(0, Ordering::Relaxed);
            }
        }
    }
}

impl<B: RdpsndClientHandler + 'static> RdpsndClientHandler for Player<B> {
    fn get_flags(&self) -> AudioFormatFlags {
        self.formats.get_flags()
    }

    fn get_formats(&self) -> &[AudioFormat] {
        self.formats.get_formats()
    }

    fn choose_formats(&self, server_formats: &[AudioFormat]) -> Vec<AudioFormat> {
        self.formats.choose_formats(server_formats)
    }

    fn wave(&mut self, format: &AudioFormat, timestamp: u32, data: Cow<'_, [u8]>) {
        self.command(Command::Wave(format.clone(), timestamp, data.into_owned()));
    }

    fn playback_latency(&self) -> Duration {
        Duration::from_micros(self.latency.load(Ordering::Relaxed))
    }

    fn set_volume(&mut self, volume: VolumePdu) {
        self.command(Command::Volume(volume));
    }

    // The player does not announce support for it (`get_flags`).
    fn set_pitch(&mut self, _pitch: PitchPdu) {}

    fn close(&mut self) {
        self.command(Command::Close);
    }
}

/// The `rdpsnd` channel.
#[derive(Debug)]
pub(crate) struct Sound(Rdpsnd);

impl Sound {
    /// Plays the sound of the session on the default output device.
    pub(crate) fn playing() -> Self {
        Self(Rdpsnd::new(Box::new(Player::new(
            RdpsndBackend::new(),
            RdpsndBackend::new(),
        ))))
    }

    /// Reports no sound format, so the server plays nothing on the client side: the companion of
    /// `rdpdr` with card readers when the sound of the session is off.
    pub(crate) fn silent() -> Self {
        Self(Rdpsnd::new(Box::new(NoopRdpsndBackend)))
    }
}

impl_as_any!(Sound);

impl SvcProcessor for Sound {
    fn channel_name(&self) -> ChannelName {
        self.0.channel_name()
    }

    fn compression_condition(&self) -> CompressionCondition {
        self.0.compression_condition()
    }

    fn start(&mut self) -> PduResult<Vec<SvcMessage>> {
        self.0.start()
    }

    fn process(&mut self, payload: &[u8]) -> PduResult<Vec<SvcMessage>> {
        tolerant("rdpsnd", self.0.process(payload))
    }
}

impl SvcClientProcessor for Sound {}

/// The `rdpdr` channel announcing no device: registered only so that the server plays sound when
/// card readers are not redirected.
#[derive(Debug)]
pub(crate) struct NoDevices(Rdpdr);

impl NoDevices {
    pub(crate) fn new(computer_name: String) -> Self {
        Self(Rdpdr::new(Box::new(NoopRdpdrBackend), computer_name))
    }
}

impl_as_any!(NoDevices);

impl SvcProcessor for NoDevices {
    fn channel_name(&self) -> ChannelName {
        self.0.channel_name()
    }

    fn compression_condition(&self) -> CompressionCondition {
        self.0.compression_condition()
    }

    fn start(&mut self) -> PduResult<Vec<SvcMessage>> {
        self.0.start()
    }

    fn process(&mut self, payload: &[u8]) -> PduResult<Vec<SvcMessage>> {
        tolerant("rdpdr", self.0.process(payload))
    }
}

impl SvcClientProcessor for NoDevices {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::Sender;
    use std::time::Instant;

    /// A backend whose `close` never returns, like CPAL with a lost ALSA device.
    #[derive(Debug)]
    struct Stuck(Sender<&'static str>);

    impl RdpsndClientHandler for Stuck {
        fn get_formats(&self) -> &[AudioFormat] {
            &[]
        }
        fn wave(&mut self, _: &AudioFormat, _: u32, _: Cow<'_, [u8]>) {}
        fn playback_latency(&self) -> Duration {
            Duration::ZERO
        }
        fn set_volume(&mut self, _: VolumePdu) {
            self.0.send("volume").unwrap();
        }
        fn set_pitch(&mut self, _: PitchPdu) {}
        fn close(&mut self) {
            self.0.send("close").unwrap();
            loop {
                std::thread::park();
            }
        }
    }

    #[test]
    fn a_stuck_player_does_not_hold_the_session() {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut player = Player::new(Stuck(tx.clone()), Stuck(tx));
        let volume = || VolumePdu {
            volume_left: 1,
            volume_right: 1,
        };
        player.set_volume(volume());
        player.close();
        let wait = Duration::from_secs(5);
        assert_eq!(rx.recv_timeout(wait), Ok("volume"));
        assert_eq!(rx.recv_timeout(wait), Ok("close"));
        let started = Instant::now();
        for _ in 0..2 * QUEUE {
            player.set_volume(volume());
        }
        assert!(player.dropped);
        drop(player);
        // A session that waited for the player would never get here; the limit only has room for a
        // loaded machine.
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn undecodable_server_messages_are_skipped() {
        let mut sound = Sound::silent();
        assert_eq!(sound.channel_name().as_str(), Some("rdpsnd"));
        assert!(sound.process(&[0xff; 1]).unwrap().is_empty());
        let mut devices = NoDevices::new("test".to_owned());
        assert_eq!(devices.channel_name().as_str(), Some("rdpdr"));
        assert!(devices.process(&[0xff; 3]).unwrap().is_empty());
    }
}
