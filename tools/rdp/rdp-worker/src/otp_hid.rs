//! The OTP application of a YubiKey over its HID keyboard interface: the status, the serial number
//! and the HMAC-SHA1 challenge-response. A key connected over USB computes HMAC only through this
//! interface (over the smart card interface only over NFC), which is why the OTP bridge
//! (`otp_bridge`) uses it for programs on the remote desktop.
//!
//! The frame protocol over 8-byte feature reports follows the description by Yubico
//! (yubikey-personalization, `yubikit` `otp.rs`): a 70-byte frame (64 bytes of data, the command,
//! CRC-16, padding) goes in 7-byte pieces with a sequence number, and the response is read from
//! reports with the "response pending" flag. While the key waits for a touch, the status report
//! has the "timeout wait" flag; the key gives up by itself after about 15 seconds.
//!
//! Access to the device is behind the `Link` and `Keys` traits: the real implementation (`hidapi`)
//! exists only on Windows, where the card redirection works, and tests use a stand-in.

use std::time::{Duration, Instant};

/// Data of one frame (a challenge is padded to this length).
pub(crate) const SLOT_DATA_SIZE: usize = 64;
const FRAME_SIZE: usize = SLOT_DATA_SIZE + 6;
pub(crate) const REPORT_SIZE: usize = 8;
const REPORT_DATA_SIZE: usize = REPORT_SIZE - 1;
/// Length of the status: version (3 bytes), programming sequence, touch level (2 bytes).
pub(crate) const STATUS_SIZE: usize = 6;

const RESP_PENDING_FLAG: u8 = 0x40;
const SLOT_WRITE_FLAG: u8 = 0x80;
const RESP_TIMEOUT_WAIT_FLAG: u8 = 0x20;
const SEQUENCE_MASK: u8 = 0x1F;
const STATUS_OFFSET_PROG_SEQ: usize = 4;
const STATUS_OFFSET_TOUCH_LOW: usize = 5;
const CONFIG_SLOTS_PROGRAMMED_MASK: u8 = 0b11;
const CRC_OK_RESIDUAL: u16 = 0xF0B8;

/// Commands ("slots" in the protocol's naming).
pub(crate) const CMD_DEVICE_SERIAL: u8 = 0x10;
pub(crate) const CMD_HMAC_1: u8 = 0x30;
pub(crate) const CMD_HMAC_2: u8 = 0x38;
/// Length of an HMAC-SHA1 response and of a serial number.
pub(crate) const HMAC_SIZE: usize = 20;
pub(crate) const SERIAL_SIZE: usize = 4;

/// Waiting until the key accepts the next piece of a frame: this many reads, `WRITE_WAIT` apart.
const WRITE_READY_TRIES: u32 = 20;
const WRITE_WAIT: Duration = Duration::from_millis(50);
/// Pauses between status reads while the key works or waits for a touch.
const BUSY_WAIT: Duration = Duration::from_millis(20);
const TOUCH_WAIT: Duration = Duration::from_millis(100);
/// The key ends waiting for a touch by itself; this limit only guards against a key that stops
/// answering in the middle of a response.
const RESPONSE_LIMIT: Duration = Duration::from_secs(30);
/// A step on the way to the key that takes at least this long goes to the log. A whole key search
/// of KeePassXC (7 commands) normally takes 2 to 3 seconds.
pub(crate) const SLOW_STEP: Duration = Duration::from_secs(1);
/// This many reads, `BUSY_WAIT` apart, for a report that is a status.
const STATUS_TRIES: u32 = 10;

/// A failed operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Fail {
    /// Reading or writing a report failed (the key was pulled out, no access).
    Transport(String),
    /// The key answered without data: the slot is not set up for this command.
    NoData,
    /// The key waited for a touch and gave up.
    TouchTimeout,
    /// The key would wait for a touch, and the caller did not want to wait.
    WouldBlock,
    /// The caller stopped waiting for the touch.
    Abandoned,
    /// A response that does not fit the protocol.
    BadResponse(&'static str),
    /// The key stopped answering in the middle of a response.
    Timeout,
    /// Another program uses the key.
    Busy,
}

impl std::fmt::Display for Fail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Fail::Transport(error) => write!(f, "HID error: {error}"),
            Fail::NoData => f.write_str("no data from the key"),
            Fail::TouchTimeout => f.write_str("no touch within the key's time limit"),
            Fail::WouldBlock => f.write_str("the key waits for a touch"),
            Fail::Abandoned => f.write_str("the waiting for a touch was ended"),
            Fail::BadResponse(what) => write!(f, "bad response: {what}"),
            Fail::Timeout => f.write_str("the key stopped answering"),
            Fail::Busy => f.write_str("another program uses the key"),
        }
    }
}

/// An opened OTP HID interface of one key.
pub(crate) trait Link {
    /// Reads the 8-byte feature report.
    fn receive(&mut self) -> Result<[u8; REPORT_SIZE], Fail>;
    /// Writes an 8-byte feature report.
    fn send(&mut self, report: &[u8; REPORT_SIZE]) -> Result<(), Fail>;
    /// A pause between reads; tests skip it.
    fn pause(&mut self, time: Duration) {
        std::thread::sleep(time);
    }
}

/// Why no key could be opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Lookup {
    NoKey,
    /// The bridge cannot tell which key belongs to the redirected reader.
    SeveralKeys(usize),
    Failed(String),
}

/// An opened interface with the times of getting it (a slow HID device goes to the log).
pub(crate) struct Opened {
    pub link: Box<dyn Link + Send>,
    /// Looking for the keys among the HID devices of this computer.
    pub search: Duration,
    /// Opening the interface of the key found.
    pub open: Duration,
}

/// The OTP HID interfaces of the keys connected to this computer.
pub(crate) trait Keys: Send + Sync + 'static {
    /// Opens the interface of the only connected key.
    fn open(&self) -> Result<Opened, Lookup>;
}

/// CRC-16 (CCITT, reflected) used by the OTP frames.
pub(crate) fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            let carry = crc & 1;
            crc >>= 1;
            if carry == 1 {
                crc ^= 0x8408;
            }
        }
    }
    crc
}

/// The status of the OTP application: version, programming sequence and touch level. A report with
/// any flag is not a status but a piece of a response of another program (the interface is shared)
/// or the state of a command in progress, so it must not go to the server.
pub(crate) fn status(link: &mut dyn Link) -> Result<[u8; STATUS_SIZE], Fail> {
    for _ in 0..STATUS_TRIES {
        let report = link.receive()?;
        if report[REPORT_DATA_SIZE] == 0 {
            let mut status = [0; STATUS_SIZE];
            status.copy_from_slice(&report[1..=STATUS_SIZE]);
            return Ok(status);
        }
        link.pause(BUSY_WAIT);
    }
    Err(Fail::Busy)
}

/// Sends a command with up to 64 bytes of data and reads a response of `expected_len` bytes
/// (checked with the CRC). While the key waits for a touch, `on_touch` is called before every pause
/// and says whether to wait further; when it does not, the command is cancelled in the key and ends
/// with `Abandoned`. Without `on_touch` it is cancelled at once and ends with `WouldBlock`.
pub(crate) fn exchange(
    link: &mut dyn Link,
    command: u8,
    data: &[u8],
    expected_len: usize,
    on_touch: Option<&dyn Fn() -> bool>,
) -> Result<Vec<u8>, Fail> {
    if data.len() > SLOT_DATA_SIZE {
        return Err(Fail::BadResponse("data longer than a frame"));
    }
    let mut payload = [0u8; SLOT_DATA_SIZE];
    payload[..data.len()].copy_from_slice(data);
    let frame = format_frame(command, &payload);
    let prog_seq = send_frame(link, &frame)?;
    let mut raw = read_frame(link, prog_seq, on_touch)?;
    let result = strip_crc(&raw, expected_len);
    raw.fill(0);
    result
}

fn format_frame(command: u8, payload: &[u8; SLOT_DATA_SIZE]) -> [u8; FRAME_SIZE] {
    let mut frame = [0u8; FRAME_SIZE];
    frame[..SLOT_DATA_SIZE].copy_from_slice(payload);
    frame[SLOT_DATA_SIZE] = command;
    frame[SLOT_DATA_SIZE + 1..SLOT_DATA_SIZE + 3].copy_from_slice(&crc16(payload).to_le_bytes());
    frame
}

/// Pieces made only of zeros are skipped, except the first and the last one (the key fills the
/// gaps itself).
fn should_send(piece: &[u8], seq: u8) -> bool {
    seq == 0 || seq == 9 || piece.iter().any(|&byte| byte != 0)
}

fn await_ready_to_write(link: &mut dyn Link) -> Result<(), Fail> {
    for _ in 0..WRITE_READY_TRIES {
        if link.receive()?[REPORT_DATA_SIZE] & SLOT_WRITE_FLAG == 0 {
            return Ok(());
        }
        link.pause(WRITE_WAIT);
    }
    Err(Fail::Timeout)
}

fn send_frame(link: &mut dyn Link, frame: &[u8; FRAME_SIZE]) -> Result<u8, Fail> {
    let prog_seq = link.receive()?[STATUS_OFFSET_PROG_SEQ];
    for (seq, piece) in (0u8..).zip(frame.chunks(REPORT_DATA_SIZE)) {
        if should_send(piece, seq) {
            let mut report = [0u8; REPORT_SIZE];
            report[..piece.len()].copy_from_slice(piece);
            report[REPORT_DATA_SIZE] = 0x80 | seq;
            await_ready_to_write(link)?;
            link.send(&report)?;
        }
    }
    Ok(prog_seq)
}

/// A changed programming sequence means a command without a response was carried out.
fn is_sequence_updated(report: &[u8; REPORT_SIZE], prev_seq: u8) -> bool {
    let next_seq = report[STATUS_OFFSET_PROG_SEQ];
    next_seq == prev_seq.wrapping_add(1)
        || (next_seq == 0
            && prev_seq > 0
            && report[STATUS_OFFSET_TOUCH_LOW] & CONFIG_SLOTS_PROGRAMMED_MASK == 0)
}

/// Clears the state of the key after a response or a cancelled command.
fn reset_state(link: &mut dyn Link) -> Result<(), Fail> {
    let mut report = [0u8; REPORT_SIZE];
    report[REPORT_DATA_SIZE] = 0xFF;
    link.send(&report)
}

fn read_frame(
    link: &mut dyn Link,
    prog_seq: u8,
    on_touch: Option<&dyn Fn() -> bool>,
) -> Result<Vec<u8>, Fail> {
    let deadline = Instant::now() + RESPONSE_LIMIT;
    let mut response = Vec::new();
    let mut seq = 0u8;
    let mut needs_touch = false;
    loop {
        let report = link.receive()?;
        let flags = report[REPORT_DATA_SIZE];
        if flags & RESP_PENDING_FLAG != 0 {
            if seq == flags & SEQUENCE_MASK {
                response.extend_from_slice(&report[..REPORT_DATA_SIZE]);
                seq = seq.wrapping_add(1);
            } else if flags & SEQUENCE_MASK == 0 {
                reset_state(link)?;
                return Ok(response);
            }
        } else if flags == 0 {
            if !response.is_empty() {
                response.fill(0);
                return Err(Fail::BadResponse("incomplete transfer"));
            }
            if is_sequence_updated(&report, prog_seq) {
                // Carried out without a response: none of the commands we send does that.
                return Err(Fail::NoData);
            }
            return Err(if needs_touch {
                Fail::TouchTimeout
            } else {
                Fail::NoData
            });
        } else if flags & RESP_TIMEOUT_WAIT_FLAG != 0 {
            let Some(on_touch) = on_touch else {
                reset_state(link)?;
                return Err(Fail::WouldBlock);
            };
            if !on_touch() {
                reset_state(link)?;
                return Err(Fail::Abandoned);
            }
            needs_touch = true;
            link.pause(TOUCH_WAIT);
        } else {
            link.pause(BUSY_WAIT);
        }
        if Instant::now() > deadline {
            response.fill(0);
            let _ = reset_state(link);
            return Err(Fail::Timeout);
        }
    }
}

fn strip_crc(response: &[u8], expected_len: usize) -> Result<Vec<u8>, Fail> {
    let Some(checked) = response.get(..expected_len + 2) else {
        return Err(Fail::BadResponse("response too short"));
    };
    if crc16(checked) == CRC_OK_RESIDUAL {
        Ok(checked[..expected_len].to_vec())
    } else {
        Err(Fail::BadResponse("wrong CRC"))
    }
}

/// The OTP HID interfaces found through `hidapi` (Windows). A YubiKey's keyboard interface can be
/// opened without the right to read input; feature reports work without it, also without
/// administrator rights.
///
/// Listing a device reads its name, maker and serial number from the device itself, and a device
/// that does not answer may hold each of these reads for seconds. A card command that takes more
/// than 5 seconds loses the card: Windows resets it when a transaction has no operation for that
/// long.
/// So only the devices of Yubico are listed for a command. `hidapi` lists all of them once, when it
/// starts, and this happens at the start of the session on a thread of its own.
#[cfg(windows)]
pub(crate) struct HidKeys {
    api: std::sync::Arc<std::sync::Mutex<Option<hidapi::HidApi>>>,
}

#[cfg(windows)]
impl HidKeys {
    const YUBICO_VID: u16 = 0x1050;
    /// The generic desktop page, the keyboard usage: the OTP interface.
    const USAGE_PAGE: u16 = 0x0001;
    const USAGE: u16 = 0x0006;

    pub(crate) fn new() -> Self {
        let api = std::sync::Arc::new(std::sync::Mutex::new(None));
        let first = std::sync::Arc::clone(&api);
        // Without the thread the first command starts the library itself.
        let _ = std::thread::Builder::new()
            .name("otp-hid-start".into())
            .spawn(move || {
                let started = Instant::now();
                let mut api = first
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let result = Self::start(&mut api).map(|_| ());
                let took = started.elapsed();
                if let Err(error) = result {
                    crate::log(format!(
                        "cards: OTP bridge: the HID devices could not be listed: {error}"
                    ));
                } else if took >= SLOW_STEP {
                    crate::log(format!(
                        "cards: OTP bridge: the first list of all HID devices took {} ms; one of \
                         them answers slowly",
                        took.as_millis()
                    ));
                }
            });
        Self { api }
    }

    fn start(api: &mut Option<hidapi::HidApi>) -> Result<&mut hidapi::HidApi, hidapi::HidError> {
        Ok(match api.take() {
            Some(ready) => api.insert(ready),
            None => api.insert(hidapi::HidApi::new()?),
        })
    }
}

#[cfg(windows)]
impl Keys for HidKeys {
    fn open(&self) -> Result<Opened, Lookup> {
        let failed = |error: hidapi::HidError| Lookup::Failed(error.to_string());
        let started = Instant::now();
        let mut api = self
            .api
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let api = Self::start(&mut api).map_err(failed)?;
        // The list is read again every time: the key can be pulled out and another one put in
        // during the session.
        api.reset_devices().map_err(failed)?;
        api.add_devices(Self::YUBICO_VID, 0).map_err(failed)?;
        let search = started.elapsed();
        let found: Vec<_> = api
            .device_list()
            .filter(|device| {
                device.vendor_id() == Self::YUBICO_VID
                    && device.usage_page() == Self::USAGE_PAGE
                    && device.usage() == Self::USAGE
            })
            .collect();
        match found.as_slice() {
            [] => Err(Lookup::NoKey),
            [device] => {
                let started = Instant::now();
                let device = device.open_device(api).map_err(failed)?;
                Ok(Opened {
                    link: Box::new(HidLink(device)),
                    search,
                    open: started.elapsed(),
                })
            }
            several => Err(Lookup::SeveralKeys(several.len())),
        }
    }
}

#[cfg(windows)]
struct HidLink(hidapi::HidDevice);

#[cfg(windows)]
impl Link for HidLink {
    fn receive(&mut self) -> Result<[u8; REPORT_SIZE], Fail> {
        // The first byte is the report number (zero), the report follows.
        let mut buf = [0u8; REPORT_SIZE + 1];
        let read = self
            .0
            .get_feature_report(&mut buf)
            .map_err(|error| Fail::Transport(error.to_string()))?;
        let data = match buf.get(..read.min(buf.len())) {
            Some([0, rest @ ..]) if rest.len() == REPORT_SIZE => rest,
            Some(rest) if rest.len() == REPORT_SIZE => rest,
            _ => return Err(Fail::BadResponse("feature report of a wrong size")),
        };
        let mut report = [0u8; REPORT_SIZE];
        report.copy_from_slice(data);
        Ok(report)
    }

    fn send(&mut self, report: &[u8; REPORT_SIZE]) -> Result<(), Fail> {
        let mut buf = [0u8; REPORT_SIZE + 1];
        buf[1..].copy_from_slice(report);
        self.0
            .send_feature_report(&buf)
            .map_err(|error| Fail::Transport(error.to_string()))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// What a stand-in key does after receiving a whole frame.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Touch {
        /// Answers at once.
        Never,
        /// Waits for a touch this many status reads, then answers.
        After(u32),
        /// Waits for a touch and gives up.
        Missing,
    }

    /// A stand-in OTP application: HMAC-SHA1 is replaced by a fixed transformation of the
    /// challenge (each byte plus the slot number), which is enough to check the framing.
    pub(crate) struct FakeKey {
        pub serial: u32,
        pub version: [u8; 3],
        /// Slots set up for challenge-response and whether they need a touch.
        pub slot1: Option<Touch>,
        pub slot2: Option<Touch>,
        prog_seq: u8,
        frame: Vec<u8>,
        response: VecDeque<[u8; REPORT_SIZE]>,
        waiting: Option<(Touch, u32, Vec<u8>)>,
        pub resets: u32,
        pub frames: Vec<u8>,
        /// This many next reads fail, as on an interface of a key that was pulled out.
        pub failing_reads: u32,
    }

    impl FakeKey {
        pub(crate) fn new(slot1: Option<Touch>, slot2: Option<Touch>) -> Self {
            Self {
                serial: 0x0123_4567,
                version: [5, 4, 3],
                slot1,
                slot2,
                prog_seq: 7,
                frame: Vec::new(),
                response: VecDeque::new(),
                waiting: None,
                resets: 0,
                frames: Vec::new(),
                failing_reads: 0,
            }
        }

        pub(crate) fn fake_hmac(command: u8, challenge: &[u8]) -> Vec<u8> {
            (0..HMAC_SIZE)
                .map(|i| challenge.get(i).copied().unwrap_or(0).wrapping_add(command))
                .collect()
        }

        /// The user touches the key that waits for it.
        pub(crate) fn touch(&mut self) {
            if let Some((touch, ..)) = &mut self.waiting {
                *touch = Touch::After(0);
            }
        }

        fn status_report(&self, flags: u8) -> [u8; REPORT_SIZE] {
            let [major, minor, patch] = self.version;
            [0, major, minor, patch, self.prog_seq, 0x03, 0, flags]
        }

        fn queue_response(&mut self, data: &[u8]) {
            let mut body = data.to_vec();
            let crc = !crc16(data);
            body.extend_from_slice(&crc.to_le_bytes());
            for (seq, piece) in (0u8..).zip(body.chunks(REPORT_DATA_SIZE)) {
                let mut report = [0u8; REPORT_SIZE];
                report[..piece.len()].copy_from_slice(piece);
                report[REPORT_DATA_SIZE] = RESP_PENDING_FLAG | seq;
                self.response.push_back(report);
            }
            // End of the transfer: the pending flag with sequence zero.
            let mut end = [0u8; REPORT_SIZE];
            end[REPORT_DATA_SIZE] = RESP_PENDING_FLAG;
            self.response.push_back(end);
        }

        fn run(&mut self) {
            let command = self.frame[SLOT_DATA_SIZE];
            self.frames.push(command);
            let payload = self.frame[..SLOT_DATA_SIZE].to_vec();
            match command {
                CMD_DEVICE_SERIAL => {
                    let serial = self.serial.to_be_bytes();
                    self.queue_response(&serial);
                }
                CMD_HMAC_1 | CMD_HMAC_2 => {
                    let slot = if command == CMD_HMAC_1 {
                        self.slot1
                    } else {
                        self.slot2
                    };
                    match slot {
                        None => {}
                        Some(Touch::Never) => {
                            self.queue_response(&Self::fake_hmac(command, &payload));
                        }
                        Some(touch) => self.waiting = Some((touch, 0, payload)),
                    }
                }
                _ => {}
            }
        }
    }

    impl Link for FakeKey {
        fn receive(&mut self) -> Result<[u8; REPORT_SIZE], Fail> {
            if self.failing_reads > 0 {
                self.failing_reads -= 1;
                return Err(Fail::Transport("the device is not connected".to_owned()));
            }
            if let Some((touch, reads, payload)) = self.waiting.take() {
                return Ok(match touch {
                    Touch::After(needed) if reads >= needed => {
                        let command = self.frames.last().copied().unwrap_or(0);
                        self.queue_response(&Self::fake_hmac(command, &payload));
                        self.response.pop_front().unwrap_or_default()
                    }
                    Touch::Missing if reads >= 3 => self.status_report(0),
                    _ => {
                        self.waiting = Some((touch, reads + 1, payload));
                        self.status_report(RESP_TIMEOUT_WAIT_FLAG)
                    }
                });
            }
            if let Some(report) = self.response.pop_front() {
                return Ok(report);
            }
            Ok(self.status_report(0))
        }

        fn send(&mut self, report: &[u8; REPORT_SIZE]) -> Result<(), Fail> {
            let flags = report[REPORT_DATA_SIZE];
            if flags == 0xFF {
                self.resets += 1;
                self.waiting = None;
                self.response.clear();
                return Ok(());
            }
            let seq = usize::from(flags & SEQUENCE_MASK);
            if seq == 0 {
                self.frame = vec![0; FRAME_SIZE];
            }
            let start = seq * REPORT_DATA_SIZE;
            let end = (start + REPORT_DATA_SIZE).min(FRAME_SIZE);
            self.frame[start..end].copy_from_slice(&report[..end - start]);
            if seq == 9 {
                self.run();
            }
            Ok(())
        }

        fn pause(&mut self, _time: Duration) {}
    }

    #[test]
    fn crc_of_a_frame_with_its_crc_gives_the_residual() {
        let data = b"challenge";
        let mut with_crc = data.to_vec();
        with_crc.extend_from_slice(&(!crc16(data)).to_le_bytes());
        assert_eq!(crc16(&with_crc), CRC_OK_RESIDUAL);
    }

    #[test]
    fn known_crc_value() {
        // The CRC-16/MCRF4XX check value for "123456789".
        assert_eq!(crc16(b"123456789"), 0x6F91);
    }

    #[test]
    fn frame_carries_payload_command_and_crc() {
        let mut payload = [0u8; SLOT_DATA_SIZE];
        payload[0] = 0xAB;
        let frame = format_frame(CMD_HMAC_2, &payload);
        assert_eq!(frame[0], 0xAB);
        assert_eq!(frame[SLOT_DATA_SIZE], CMD_HMAC_2);
        assert_eq!(
            u16::from_le_bytes([frame[SLOT_DATA_SIZE + 1], frame[SLOT_DATA_SIZE + 2]]),
            crc16(&payload)
        );
        assert_eq!(&frame[SLOT_DATA_SIZE + 3..], &[0, 0, 0]);
    }

    #[test]
    fn zero_pieces_are_skipped_except_first_and_last() {
        assert!(should_send(&[0; 7], 0));
        assert!(should_send(&[0; 7], 9));
        assert!(!should_send(&[0; 7], 4));
        assert!(should_send(&[0, 0, 1, 0, 0, 0, 0], 4));
    }

    #[test]
    fn status_is_read_from_the_report() {
        let mut key = FakeKey::new(None, None);
        assert_eq!(status(&mut key).unwrap(), [5, 4, 3, 7, 0x03, 0]);
    }

    #[test]
    fn a_piece_of_a_foreign_response_is_not_taken_for_the_status() {
        let mut key = FakeKey::new(None, None);
        // Another program read only a part of its response.
        key.queue_response(&[0xAA; 6]);
        assert_eq!(status(&mut key).unwrap(), [5, 4, 3, 7, 0x03, 0]);
        // A longer one, still being read: no status, and nothing of the response.
        key.queue_response(&[0xAA; 100]);
        assert_eq!(status(&mut key), Err(Fail::Busy));
    }

    #[test]
    fn serial_number_round_trip() {
        let mut key = FakeKey::new(None, None);
        let serial = exchange(
            &mut key,
            CMD_DEVICE_SERIAL,
            &[],
            SERIAL_SIZE,
            Some(&|| true),
        )
        .unwrap();
        assert_eq!(serial, 0x0123_4567u32.to_be_bytes());
    }

    #[test]
    fn hmac_without_touch() {
        let mut key = FakeKey::new(None, Some(Touch::Never));
        let challenge = [0x11u8; SLOT_DATA_SIZE];
        let response =
            exchange(&mut key, CMD_HMAC_2, &challenge, HMAC_SIZE, Some(&|| true)).unwrap();
        assert_eq!(response, FakeKey::fake_hmac(CMD_HMAC_2, &challenge));
        assert_eq!(key.resets, 1, "the state is reset after the response");
    }

    #[test]
    fn hmac_waits_for_touch_when_allowed() {
        let mut key = FakeKey::new(Some(Touch::After(4)), None);
        let challenge = [0x22u8; SLOT_DATA_SIZE];
        let response =
            exchange(&mut key, CMD_HMAC_1, &challenge, HMAC_SIZE, Some(&|| true)).unwrap();
        assert_eq!(response, FakeKey::fake_hmac(CMD_HMAC_1, &challenge));
    }

    #[test]
    fn hmac_needing_touch_is_cancelled_when_blocking_is_not_allowed() {
        let mut key = FakeKey::new(Some(Touch::After(4)), None);
        let result = exchange(&mut key, CMD_HMAC_1, &[1], HMAC_SIZE, None);
        assert_eq!(result, Err(Fail::WouldBlock));
        assert_eq!(key.resets, 1, "the command is cancelled in the key");
    }

    #[test]
    fn waiting_for_a_touch_ends_when_the_caller_wants() {
        let mut key = FakeKey::new(Some(Touch::After(10)), None);
        let turns = std::cell::Cell::new(0);
        let on_touch = || {
            turns.set(turns.get() + 1);
            turns.get() < 3
        };
        let result = exchange(&mut key, CMD_HMAC_1, &[1], HMAC_SIZE, Some(&on_touch));
        assert_eq!(result, Err(Fail::Abandoned));
        assert_eq!(turns.get(), 3);
        assert_eq!(key.resets, 1, "the command is cancelled in the key");
    }

    #[test]
    fn missing_touch_is_reported() {
        let mut key = FakeKey::new(None, Some(Touch::Missing));
        let result = exchange(&mut key, CMD_HMAC_2, &[1], HMAC_SIZE, Some(&|| true));
        assert_eq!(result, Err(Fail::TouchTimeout));
    }

    #[test]
    fn slot_without_challenge_response_gives_no_data() {
        let mut key = FakeKey::new(None, None);
        let result = exchange(&mut key, CMD_HMAC_1, &[1], HMAC_SIZE, None);
        assert_eq!(result, Err(Fail::NoData));
    }

    #[test]
    fn data_longer_than_a_frame_is_refused() {
        let mut key = FakeKey::new(None, None);
        let result = exchange(&mut key, CMD_HMAC_1, &[0; 65], HMAC_SIZE, Some(&|| true));
        assert!(matches!(result, Err(Fail::BadResponse(_))));
        assert!(key.frames.is_empty());
    }

    #[test]
    fn wrong_crc_is_rejected() {
        assert_eq!(
            strip_crc(&[1, 2, 3, 4, 0, 0], SERIAL_SIZE),
            Err(Fail::BadResponse("wrong CRC"))
        );
        assert_eq!(
            strip_crc(&[1, 2], SERIAL_SIZE),
            Err(Fail::BadResponse("response too short"))
        );
    }
}
