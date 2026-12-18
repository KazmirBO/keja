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
//! A message of the server that cannot be decoded is skipped with a log entry instead of ending
//! the whole session, as in `clip` and `scard`.

use ironrdp_core::impl_as_any;
use ironrdp_pdu::PduResult;
use ironrdp_pdu::gcc::ChannelName;
use ironrdp_rdpdr::{NoopRdpdrBackend, Rdpdr};
use ironrdp_rdpsnd::client::{NoopRdpsndBackend, Rdpsnd};
use ironrdp_rdpsnd_native::cpal::RdpsndBackend;
use ironrdp_svc::{CompressionCondition, SvcClientProcessor, SvcMessage, SvcProcessor};

fn tolerant(channel: &str, result: PduResult<Vec<SvcMessage>>) -> PduResult<Vec<SvcMessage>> {
    Ok(result.unwrap_or_else(|e| {
        crate::log(format!(
            "sound: channel {channel} skipped a server message: {e}"
        ));
        Vec::new()
    }))
}

/// The `rdpsnd` channel.
#[derive(Debug)]
pub(crate) struct Sound(Rdpsnd);

impl Sound {
    /// Plays the sound of the session on the default output device.
    pub(crate) fn playing() -> Self {
        Self(Rdpsnd::new(Box::new(RdpsndBackend::new())))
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
