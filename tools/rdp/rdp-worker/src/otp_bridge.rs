//! OTP bridge: KeePassXC on the remote desktop unlocks a database with a YubiKey connected to this
//! computer.
//!
//! KeePassXC asks the key for HMAC-SHA1 challenge-response through the OTP application of the
//! card (`SELECT A0 00 00 05 27 20 01`, then `00 01 <command>`). A key connected over USB does not
//! compute HMAC over its smart card interface (Yubico: "HMAC challenge-response works over OTP HID
//! (USB) or CCID (NFC only)"), and the HID interface does not reach the remote desktop. The bridge
//! takes the commands for the OTP application out of the card commands of a redirected YubiKey and
//! carries them out through the HID interface of the key (`otp_hid`). Every other command goes to
//! the card unchanged.
//!
//! The bridge serves only reading: the status, the serial number and challenge-response. Commands
//! that change the key (writing a slot configuration, swapping slots, NDEF, the scan map) get
//! "instruction not supported" and never reach the key. Challenges and responses never go to the
//! log.
//!
//! KeePassXC looks for keys with a 1-byte test challenge and expects a key that needs a touch to
//! answer "conditions not satisfied" (`69 85`) instead of waiting. Over HID the bridge does the same
//! for such a short challenge: when the key starts waiting for a touch, it cancels the command.
//! A real challenge waits for the touch and the user is told about it. It is carried out only while
//! the session has the focus (`focus`), and the waiting ends when the user leaves the session for
//! longer than a moment (`TOUCH_AWAY`): they could otherwise touch the key for another program and
//! answer a challenge of the server.

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::focus::{Focus, Notice, Refusal};
use crate::log_cap::LogCap;
use crate::otp_hid::{self, Fail, Keys, Link, Lookup, SLOW_STEP};
use crate::scard::{CardOps, Code};

/// Identifier of the OTP application of a YubiKey.
pub(crate) const OTP_AID: [u8; 7] = [0xA0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01];

const CLA_ISO: u8 = 0x00;
const INS_SELECT: u8 = 0xA4;
const SELECT_BY_AID: u8 = 0x04;
const INS_API_REQ: u8 = 0x01;
const INS_STATUS: u8 = 0x03;

const SW_OK: [u8; 2] = [0x90, 0x00];
const SW_WRONG_LENGTH: [u8; 2] = [0x67, 0x00];
const SW_CONDITIONS: [u8; 2] = [0x69, 0x85];
const SW_NOT_FOUND: [u8; 2] = [0x6A, 0x82];
const SW_INS_NOT_SUPPORTED: [u8; 2] = [0x6D, 0x00];
const SW_CLA_NOT_SUPPORTED: [u8; 2] = [0x6E, 0x00];
const SW_UNKNOWN: [u8; 2] = [0x6F, 0x00];

/// The card buffer of the server is too small for the response (`SCARD_E_INSUFFICIENT_BUFFER`).
const E_INSUFFICIENT_BUFFER: Code = 0x8010_0008;

/// After a real challenge waited for a touch in vain, further challenges get `69 85` at once for
/// this long. KeePassXC repeats a failed challenge 20 times within about 5 seconds, and each repeat
/// would otherwise wait for a touch again.
const TOUCH_COOLDOWN: Duration = Duration::from_secs(6);
/// A challenge that already waits for a touch goes on this long without the focus (after the grace
/// of `focus`). Ending it at once would fail an unlock because the user clicked beside the remote
/// desktop or looked into another tab, and the key itself waits only about 15 seconds.
const TOUCH_AWAY: Duration = Duration::from_secs(4);
/// This many bridge entries go to the log in one window of `LogCap` (KeePassXC looks for keys every
/// time its window shows, and repeats a failed challenge 20 times).
const MAX_LOGGED: u32 = 40;

/// The bridge of one session, shared by the threads of its cards.
pub(crate) struct Bridge {
    keys: Box<dyn Keys>,
    /// One operation on the key at a time: the HID protocol has one frame in flight.
    busy: Mutex<Option<Instant>>,
    focus: Arc<Focus>,
    announced: AtomicBool,
    log: LogCap,
    /// `TOUCH_AWAY`, shorter in tests.
    touch_away: Duration,
}

impl Bridge {
    pub(crate) fn new(keys: Box<dyn Keys>, focus: Arc<Focus>) -> Self {
        Self {
            keys,
            focus,
            busy: Mutex::new(None),
            announced: AtomicBool::new(false),
            log: LogCap::new("cards: OTP bridge", MAX_LOGGED),
            touch_away: TOUCH_AWAY,
        }
    }

    fn log(&self, message: impl AsRef<str>) {
        self.log.log(message);
    }

    /// A step that took suspiciously long goes to the log.
    fn note_slow(&self, step: &str, took: Duration) {
        if took >= SLOW_STEP {
            self.log(format!("slow: {step} took {} ms", took.as_millis()));
        }
    }

    /// Runs an operation on the only connected key. `link` is the interface kept from the previous
    /// operation of the same card connection; without one it is opened, and after an error of the
    /// interface it is not kept. The lock also holds the time of the last missed touch. `what`
    /// names the operation for the log when it is slow; `None` for one that may wait for the user.
    fn with_key<T>(
        &self,
        link: &mut Option<OpenLink>,
        what: Option<&str>,
        op: impl FnOnce(&mut dyn Link, &mut Option<Instant>) -> Result<T, Fail>,
    ) -> Result<T, Miss> {
        let started = Instant::now();
        let mut touch_missed = self.busy.lock().unwrap_or_else(PoisonError::into_inner);
        self.note_slow("waiting for another command on the key", started.elapsed());
        let mut open = match link.take() {
            Some(open) => open,
            None => self.open()?,
        };
        let started = Instant::now();
        let result = op(open.as_mut(), &mut touch_missed);
        if let Some(what) = what {
            self.note_slow(what, started.elapsed());
        }
        if !matches!(
            result,
            Err(Fail::Transport(_) | Fail::BadResponse(_) | Fail::Timeout)
        ) {
            *link = Some(open);
        }
        result.map_err(Miss::Key)
    }

    fn open(&self) -> Result<OpenLink, Miss> {
        let started = Instant::now();
        match self.keys.open() {
            Ok(opened) => {
                self.note_slow("looking for the key among the HID devices", opened.search);
                self.note_slow("opening the HID interface of the key", opened.open);
                Ok(opened.link)
            }
            Err(lookup) => {
                self.note_slow("a failed opening of the HID interface", started.elapsed());
                Err(Miss::Lookup(lookup))
            }
        }
    }
}

type OpenLink = Box<dyn Link + Send>;

#[derive(Debug)]
enum Miss {
    Lookup(Lookup),
    Key(Fail),
}

/// A parsed short command (ISO 7816-4): header, data and the expected length.
struct Apdu<'a> {
    cla: u8,
    ins: u8,
    p1: u8,
    data: &'a [u8],
}

impl<'a> Apdu<'a> {
    /// Short commands only; an extended one (or a malformed one) gives `None`.
    fn parse(send: &'a [u8]) -> Option<Self> {
        let (&[cla, ins, p1, _p2], body) = send.split_first_chunk::<4>()?;
        let data = match body {
            // Case 1 and case 2 (only Le).
            [] | [_] => &[][..],
            [0, ..] => return None,
            [lc, rest @ ..] => {
                let lc = usize::from(*lc);
                // Case 3, or case 4 with one more byte of Le.
                if rest.len() != lc && rest.len() != lc + 1 {
                    return None;
                }
                &rest[..lc]
            }
        };
        Some(Self { cla, ins, p1, data })
    }
}

/// The length of a challenge without the padding: the key treats the last byte and all equal
/// bytes before it as padding.
fn challenge_len(data: &[u8]) -> usize {
    match data.last() {
        Some(&last) if data.len() == otp_hid::SLOT_DATA_SIZE => {
            data.len() - data.iter().rev().take_while(|&&byte| byte == last).count()
        }
        _ => data.len(),
    }
}

fn with_sw(data: &[u8], sw: [u8; 2]) -> Vec<u8> {
    let mut response = Vec::with_capacity(data.len() + 2);
    response.extend_from_slice(data);
    response.extend_from_slice(&sw);
    response
}

/// The bridge state of one connected card.
pub(crate) struct CardBridge {
    bridge: Option<Arc<Bridge>>,
    /// The server selected the OTP application and the bridge answers it.
    selected: bool,
    /// The card is a YubiKey (by its ATR); checked at the first selection of the OTP application.
    yubikey: Option<bool>,
    /// The HID interface of the key, kept open while the OTP application is selected: finding and
    /// opening it again for every command could take longer than the card transaction lasts.
    link: Option<OpenLink>,
}

impl CardBridge {
    pub(crate) fn new(bridge: Option<Arc<Bridge>>) -> Self {
        Self {
            bridge,
            selected: false,
            yubikey: None,
            link: None,
        }
    }

    /// Answers a card command meant for the OTP application. `None` means the command goes to the
    /// card.
    pub(crate) fn transmit(
        &mut self,
        card: &impl CardOps,
        send: &[u8],
        max_recv: usize,
    ) -> Option<Result<Vec<u8>, Code>> {
        let bridge = Arc::clone(self.bridge.as_ref()?);
        let response = self.answer(&bridge, card, send)?;
        Some(if response.len() > max_recv {
            Err(E_INSUFFICIENT_BUFFER)
        } else {
            Ok(response)
        })
    }

    fn answer(&mut self, bridge: &Bridge, card: &impl CardOps, send: &[u8]) -> Option<Vec<u8>> {
        let Some(apdu) = Apdu::parse(send) else {
            return self.selected.then(|| SW_WRONG_LENGTH.to_vec());
        };
        if apdu.cla == CLA_ISO && apdu.ins == INS_SELECT {
            let response =
                (apdu.p1 == SELECT_BY_AID && apdu.data == OTP_AID && self.is_yubikey(card))
                    .then(|| self.select(bridge))
                    .flatten();
            self.selected = response.is_some();
            if !self.selected {
                self.link = None;
            }
            return response;
        }
        if !self.selected {
            return None;
        }
        if apdu.cla != CLA_ISO {
            return Some(SW_CLA_NOT_SUPPORTED.to_vec());
        }
        Some(match (apdu.ins, apdu.p1) {
            (INS_STATUS, _) => match self.status(bridge) {
                Ok(status) => with_sw(&status, SW_OK),
                Err(miss) => fail_sw(bridge, "status", &miss),
            },
            (INS_API_REQ, otp_hid::CMD_DEVICE_SERIAL) => {
                let what = Some("reading the serial number of the key");
                let serial = bridge.with_key(&mut self.link, what, |link, _| {
                    otp_hid::exchange(
                        link,
                        otp_hid::CMD_DEVICE_SERIAL,
                        &[],
                        otp_hid::SERIAL_SIZE,
                        Some(&|| true),
                    )
                });
                match serial {
                    Ok(serial) => with_sw(&serial, SW_OK),
                    Err(miss) => fail_sw(bridge, "serial number", &miss),
                }
            }
            (INS_API_REQ, command @ (otp_hid::CMD_HMAC_1 | otp_hid::CMD_HMAC_2)) => {
                hmac(bridge, &mut self.link, command, apdu.data)
            }
            (ins, p1) => {
                bridge.log(format!(
                    "refused a command (INS {ins:#04x}, P1 {p1:#04x}); only the status, the \
                     serial number and challenge-response are served"
                ));
                SW_INS_NOT_SUPPORTED.to_vec()
            }
        })
    }

    fn is_yubikey(&mut self, card: &impl CardOps) -> bool {
        *self.yubikey.get_or_insert_with(|| {
            card.status().is_ok_and(|info| {
                info.atr
                    .windows(7)
                    .any(|part| part.eq_ignore_ascii_case(b"yubikey"))
            })
        })
    }

    /// The status of the key. A kept interface that no longer works (the key was pulled out and put
    /// back) is opened again once: reading the status can be repeated without harm.
    fn status(&mut self, bridge: &Bridge) -> Result<[u8; otp_hid::STATUS_SIZE], Miss> {
        let kept = self.link.is_some();
        let what = Some("reading the status of the key");
        match bridge.with_key(&mut self.link, what, |link, _| otp_hid::status(link)) {
            Err(Miss::Key(Fail::Transport(_))) if kept => {
                bridge.with_key(&mut self.link, what, |link, _| otp_hid::status(link))
            }
            result => result,
        }
    }

    /// The response to selecting the OTP application: the status of the key, as the application
    /// on the card gives it. `None` when the bridge cannot serve (no key, several keys): the
    /// command then goes to the card.
    fn select(&mut self, bridge: &Bridge) -> Option<Vec<u8>> {
        match self.status(bridge) {
            Ok(status) => {
                if !bridge.announced.swap(true, Ordering::Relaxed) {
                    let [major, minor, patch, ..] = status;
                    bridge.log(format!(
                        "the server opened the OTP application of the key; Keja answers through \
                         the key's HID interface (firmware {major}.{minor}.{patch})"
                    ));
                }
                Some(with_sw(&status, SW_OK))
            }
            Err(miss) => {
                bridge.log(format!("{}; the command goes to the card", describe(&miss)));
                None
            }
        }
    }
}

fn hmac(bridge: &Bridge, link: &mut Option<OpenLink>, command: u8, challenge: &[u8]) -> Vec<u8> {
    let slot = if command == otp_hid::CMD_HMAC_1 { 1 } else { 2 };
    if challenge.is_empty() || challenge.len() > otp_hid::SLOT_DATA_SIZE {
        return SW_WRONG_LENGTH.to_vec();
    }
    // The test challenge of KeePassXC: 1 byte plus padding.
    let probe = challenge_len(challenge) <= 1;
    if !probe && let Err(refusal) = bridge.focus.check() {
        return refuse(bridge, slot, refusal);
    }
    let started = Instant::now();
    // The session lost the focus while the challenge waited: for another command on the key or for
    // the touch.
    let unfocused = || bridge.focus.check() == Err(Refusal::NoFocus);
    let announced = Cell::new(false);
    let away = Cell::new(None::<Instant>);
    let on_touch: &dyn Fn() -> bool = &|| {
        if unfocused() {
            let since = away.get().unwrap_or_else(Instant::now);
            away.set(Some(since));
            if since.elapsed() >= bridge.touch_away {
                return false;
            }
        } else {
            away.set(None);
        }
        if !announced.replace(true) {
            bridge.focus.notify(Notice::Touch);
        }
        true
    };
    // A real challenge may wait for a touch and writes its time itself.
    let what = probe.then_some("a test challenge");
    let result = bridge.with_key(link, what, |link, touch_missed| {
        if !probe && touch_missed.is_some_and(|at| at.elapsed() < TOUCH_COOLDOWN) {
            return Err(Fail::TouchTimeout);
        }
        if !probe && unfocused() {
            return Err(Fail::Abandoned);
        }
        let result = otp_hid::exchange(
            link,
            command,
            challenge,
            otp_hid::HMAC_SIZE,
            (!probe).then_some(on_touch),
        );
        match &result {
            Err(Fail::TouchTimeout) => *touch_missed = Some(Instant::now()),
            Ok(_) => *touch_missed = None,
            Err(_) => {}
        }
        result
    });
    match result {
        Ok(mut response) => {
            if !probe {
                bridge.log(format!(
                    "challenge-response slot {slot}: done in {} ms",
                    started.elapsed().as_millis()
                ));
            }
            let answer = with_sw(&response, SW_OK);
            response.fill(0);
            answer
        }
        Err(Miss::Key(Fail::WouldBlock)) => SW_CONDITIONS.to_vec(),
        Err(Miss::Key(Fail::Abandoned)) => refuse(bridge, slot, Refusal::NoFocus),
        Err(Miss::Key(Fail::NoData)) => {
            if !probe {
                bridge.log(format!(
                    "challenge-response slot {slot}: the slot is not set up for challenge-response"
                ));
            }
            SW_NOT_FOUND.to_vec()
        }
        Err(Miss::Key(Fail::TouchTimeout)) => {
            bridge.log(format!(
                "challenge-response slot {slot}: no touch within the key's time limit"
            ));
            SW_CONDITIONS.to_vec()
        }
        Err(miss) => fail_sw(bridge, &format!("challenge-response slot {slot}"), &miss),
    }
}

/// The answer to a real challenge that must not use the key now. Only the missing focus is news for
/// the user: after a cancelled operation they know what they did.
fn refuse(bridge: &Bridge, slot: u8, refusal: Refusal) -> Vec<u8> {
    let why = match refusal {
        Refusal::NoFocus => {
            bridge.focus.notify(Notice::Refused);
            "the session has no focus"
        }
        Refusal::JustCancelled => "the previous operation was cancelled a moment ago",
    };
    bridge.log(format!("challenge-response slot {slot}: refused, {why}"));
    SW_CONDITIONS.to_vec()
}

fn describe(miss: &Miss) -> String {
    match miss {
        Miss::Lookup(Lookup::NoKey) => "no YubiKey with the OTP interface (HID) found".to_owned(),
        Miss::Lookup(Lookup::SeveralKeys(count)) => {
            format!("{count} YubiKeys connected; the bridge works with one key only")
        }
        Miss::Lookup(Lookup::Failed(error)) => {
            format!("the HID interface of the key could not be opened: {error}")
        }
        Miss::Key(fail) => fail.to_string(),
    }
}

fn fail_sw(bridge: &Bridge, what: &str, miss: &Miss) -> Vec<u8> {
    bridge.log(format!("{what}: {}", describe(miss)));
    match miss {
        Miss::Lookup(_) => SW_NOT_FOUND.to_vec(),
        Miss::Key(Fail::NoData) => SW_NOT_FOUND.to_vec(),
        Miss::Key(_) => SW_UNKNOWN.to_vec(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::AtomicU32;

    use super::*;
    use crate::otp_hid::tests::{FakeKey, Touch};
    use crate::scard::CardInfo;

    /// The ATR of a YubiKey 5 over USB (historical bytes with "YubiKey").
    pub(crate) const YUBIKEY_ATR: [u8; 23] = [
        0x3b, 0xfd, 0x13, 0x00, 0x00, 0x81, 0x31, 0xfe, 0x15, 0x80, 0x73, 0xc0, 0x21, 0xc0, 0x57,
        0x59, 0x75, 0x62, 0x69, 0x4b, 0x65, 0x79, 0x40,
    ];

    /// Stand-in keys: every `open` gives the same key (shared state), or a lookup error.
    pub(crate) struct FakeKeys {
        key: Arc<Mutex<FakeKey>>,
        lookup: Option<Lookup>,
        opened: Arc<AtomicU32>,
        /// The reported time of looking for the key.
        search: Duration,
    }

    struct SharedLink(Arc<Mutex<FakeKey>>);

    impl otp_hid::Link for SharedLink {
        fn receive(&mut self) -> Result<[u8; otp_hid::REPORT_SIZE], Fail> {
            self.0.lock().unwrap().receive()
        }
        fn send(&mut self, report: &[u8; otp_hid::REPORT_SIZE]) -> Result<(), Fail> {
            self.0.lock().unwrap().send(report)
        }
        fn pause(&mut self, _time: Duration) {}
    }

    impl FakeKeys {
        pub(crate) fn new(key: Arc<Mutex<FakeKey>>) -> Self {
            Self {
                key,
                lookup: None,
                opened: Arc::new(AtomicU32::new(0)),
                search: Duration::ZERO,
            }
        }
    }

    impl Keys for FakeKeys {
        fn open(&self) -> Result<otp_hid::Opened, Lookup> {
            self.opened.fetch_add(1, Ordering::Relaxed);
            match &self.lookup {
                Some(lookup) => Err(lookup.clone()),
                None => Ok(otp_hid::Opened {
                    link: Box::new(SharedLink(Arc::clone(&self.key))),
                    search: self.search,
                    open: Duration::ZERO,
                }),
            }
        }
    }

    /// A stand-in card: records the commands that reach it and answers `90 00`.
    struct FakeCard {
        atr: Vec<u8>,
        sent: Mutex<Vec<Vec<u8>>>,
    }

    impl CardOps for FakeCard {
        fn transmit(&self, send: &[u8], _max_recv: usize) -> Result<Vec<u8>, Code> {
            self.sent.lock().unwrap().push(send.to_vec());
            Ok(SW_OK.to_vec())
        }
        fn status(&self) -> Result<CardInfo, Code> {
            Ok(CardInfo {
                readers: vec!["Smart Card Reader 1".to_owned()],
                state: 6,
                protocol: 2,
                atr: self.atr.clone(),
            })
        }
    }

    struct Rig {
        card: FakeCard,
        bridge: CardBridge,
        key: Arc<Mutex<FakeKey>>,
        focus: Arc<Focus>,
        opened: Arc<AtomicU32>,
    }

    /// The view of the session has the focus.
    pub(crate) fn focused() -> Arc<Focus> {
        let focus = Focus::default();
        focus.set(true);
        Arc::new(focus)
    }

    impl Rig {
        fn new(key: FakeKey) -> Self {
            Self::with(key, None, YUBIKEY_ATR.to_vec())
        }

        fn with(key: FakeKey, lookup: Option<Lookup>, atr: Vec<u8>) -> Self {
            let key = Arc::new(Mutex::new(key));
            let opened = Arc::new(AtomicU32::new(0));
            let focus = focused();
            let keys = FakeKeys {
                key: Arc::clone(&key),
                lookup,
                opened: Arc::clone(&opened),
                search: Duration::ZERO,
            };
            Self {
                card: FakeCard {
                    atr,
                    sent: Mutex::new(Vec::new()),
                },
                bridge: CardBridge::new(Some(Arc::new(Bridge::new(
                    Box::new(keys),
                    Arc::clone(&focus),
                )))),
                focus,
                key,
                opened,
            }
        }

        /// Sends a command like the card thread: the bridge answers, or the card does.
        fn send(&mut self, apdu: &[u8]) -> Vec<u8> {
            match self.bridge.transmit(&self.card, apdu, 258) {
                Some(result) => result.expect("bridge response"),
                None => self.card.transmit(apdu, 258).unwrap(),
            }
        }

        fn card_commands(&self) -> usize {
            self.card.sent.lock().unwrap().len()
        }

        fn key_frames(&self) -> Vec<u8> {
            self.key.lock().unwrap().frames.clone()
        }
    }

    pub(crate) fn select_otp() -> Vec<u8> {
        let mut apdu = vec![0x00, 0xA4, 0x04, 0x00, 7];
        apdu.extend_from_slice(&OTP_AID);
        apdu
    }

    /// A challenge as KeePassXC pads it (PKCS#7-like, to 64 bytes).
    pub(crate) fn keepassxc_challenge(command: u8, challenge: &[u8]) -> Vec<u8> {
        let pad = otp_hid::SLOT_DATA_SIZE - challenge.len();
        let mut apdu = vec![0x00, 0x01, command, 0x00, 64];
        apdu.extend_from_slice(challenge);
        apdu.extend(std::iter::repeat_n(u8::try_from(pad).unwrap(), pad));
        apdu
    }

    fn sw(response: &[u8]) -> [u8; 2] {
        let len = response.len();
        [response[len - 2], response[len - 1]]
    }

    #[test]
    fn select_is_answered_with_the_key_status() {
        let mut rig = Rig::new(FakeKey::new(None, Some(Touch::Never)));
        let response = rig.send(&select_otp());
        assert_eq!(response, [5, 4, 3, 7, 0x03, 0, 0x90, 0x00]);
        assert_eq!(
            rig.card_commands(),
            0,
            "the card does not see the selection"
        );
    }

    /// The commands of KeePassXC's key search (`findValidKeys`) and of an unlock (`challenge`).
    #[test]
    fn keepassxc_finds_the_key_and_unlocks() {
        let mut rig = Rig::new(FakeKey::new(None, Some(Touch::Never)));
        assert_eq!(sw(&rig.send(&select_otp())), SW_OK);
        // getSerial: select + command with Le 6.
        assert_eq!(sw(&rig.send(&select_otp())), SW_OK);
        assert_eq!(
            rig.send(&[0x00, 0x01, 0x10, 0x00, 0x06]),
            [0x01, 0x23, 0x45, 0x67, 0x90, 0x00]
        );
        // Test challenges of both slots: slot 1 is not set up, slot 2 answers.
        assert_eq!(sw(&rig.send(&select_otp())), SW_OK);
        assert_eq!(
            rig.send(&keepassxc_challenge(0x30, &[0x42])),
            SW_NOT_FOUND.to_vec()
        );
        assert_eq!(sw(&rig.send(&select_otp())), SW_OK);
        assert_eq!(sw(&rig.send(&keepassxc_challenge(0x38, &[0x42]))), SW_OK);
        // The unlock: a 32-byte seed.
        let seed = [0x5Au8; 32];
        assert_eq!(sw(&rig.send(&select_otp())), SW_OK);
        let apdu = keepassxc_challenge(0x38, &seed);
        let response = rig.send(&apdu);
        assert_eq!(response.len(), 22);
        assert_eq!(&response[..20], FakeKey::fake_hmac(0x38, &apdu[5..]));
        assert_eq!(sw(&response), SW_OK);
        assert_eq!(rig.card_commands(), 0);
        assert_eq!(rig.key_frames(), [0x10, 0x30, 0x38, 0x38]);
        assert_eq!(
            rig.opened.load(Ordering::Relaxed),
            1,
            "the interface stays open for the whole card connection"
        );
    }

    #[test]
    fn a_kept_interface_that_fails_is_opened_again() {
        let mut rig = Rig::new(FakeKey::new(None, Some(Touch::Never)));
        rig.send(&select_otp());
        // The key was pulled out and put back: the next selection works at once.
        rig.key.lock().unwrap().failing_reads = 1;
        assert_eq!(sw(&rig.send(&select_otp())), SW_OK);
        assert_eq!(rig.opened.load(Ordering::Relaxed), 2);
        // Another command is not repeated, but the next one gets a new interface.
        rig.key.lock().unwrap().failing_reads = 1;
        assert_eq!(rig.send(&keepassxc_challenge(0x38, &[1])), SW_UNKNOWN);
        assert_eq!(sw(&rig.send(&keepassxc_challenge(0x38, &[1]))), SW_OK);
        assert_eq!(rig.opened.load(Ordering::Relaxed), 3);
        // A freshly opened interface that fails is not tried again.
        rig.bridge.link = None;
        rig.key.lock().unwrap().failing_reads = 1;
        assert_eq!(rig.send(&select_otp()), SW_OK, "the card answers");
        assert_eq!(rig.card_commands(), 1);
        assert_eq!(rig.opened.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn another_application_closes_the_interface() {
        let mut rig = Rig::new(FakeKey::new(None, Some(Touch::Never)));
        rig.send(&select_otp());
        assert!(rig.bridge.link.is_some());
        rig.send(&[0x00, 0xA4, 0x04, 0x00, 5, 0xA0, 0x00, 0x00, 0x03, 0x08]);
        assert!(rig.bridge.link.is_none());
    }

    #[test]
    fn a_slow_search_for_the_key_goes_to_the_log() {
        let slow_entries = |search| {
            let key = Arc::new(Mutex::new(FakeKey::new(None, Some(Touch::Never))));
            let mut keys = FakeKeys::new(key);
            keys.search = search;
            let bridge = Bridge::new(Box::new(keys), focused());
            crate::EMITTED.with(|e| e.borrow_mut().clear());
            assert!(bridge.open().is_ok());
            crate::EMITTED.with(|e| {
                std::mem::take(&mut *e.borrow_mut())
                    .into_iter()
                    .filter_map(|m| match m {
                        rdp_proto::FromWorker::Log { message } => Some(message),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            })
        };
        assert!(slow_entries(Duration::from_millis(200)).is_empty());
        assert_eq!(
            slow_entries(Duration::from_secs(41)),
            ["cards: OTP bridge: slow: looking for the key among the HID devices took 41000 ms"]
        );
    }

    #[test]
    fn probe_of_a_touch_slot_answers_conditions_without_waiting() {
        let mut rig = Rig::new(FakeKey::new(None, Some(Touch::After(3))));
        rig.send(&select_otp());
        assert_eq!(
            rig.send(&keepassxc_challenge(0x38, &[0x01])),
            SW_CONDITIONS.to_vec()
        );
        assert_eq!(
            rig.key.lock().unwrap().resets,
            1,
            "the waiting is cancelled"
        );
        // A real challenge waits for the touch.
        let response = rig.send(&keepassxc_challenge(0x38, &[0x33; 32]));
        assert_eq!(sw(&response), SW_OK);
        assert_eq!(response.len(), 22);
    }

    #[test]
    fn missed_touch_makes_repeats_fail_fast() {
        let mut rig = Rig::new(FakeKey::new(None, Some(Touch::Missing)));
        rig.send(&select_otp());
        let challenge = keepassxc_challenge(0x38, &[0x33; 32]);
        assert_eq!(rig.send(&challenge), SW_CONDITIONS.to_vec());
        assert_eq!(rig.key_frames(), [0x38]);
        // KeePassXC repeats: the key is not asked again during the cooldown.
        assert_eq!(rig.send(&challenge), SW_CONDITIONS.to_vec());
        assert_eq!(rig.key_frames(), [0x38]);
    }

    #[test]
    fn without_focus_a_real_challenge_does_not_reach_the_key() {
        let mut rig = Rig::new(FakeKey::new(None, Some(Touch::After(3))));
        // A session that never had the focus (losing it leaves a short grace).
        let keys = FakeKeys::new(Arc::clone(&rig.key));
        rig.focus = Arc::new(Focus::default());
        rig.bridge = CardBridge::new(Some(Arc::new(Bridge::new(
            Box::new(keys),
            Arc::clone(&rig.focus),
        ))));
        rig.send(&select_otp());
        let challenge = keepassxc_challenge(0x38, &[0x33; 32]);
        crate::EMITTED.with(|e| e.borrow_mut().clear());
        assert_eq!(rig.send(&challenge), SW_CONDITIONS.to_vec());
        assert!(rig.key_frames().is_empty());
        assert_eq!(notices(), 1);
        // With the focus it waits for the touch and says so, once.
        rig.focus.set(true);
        assert_eq!(rig.send(&challenge).len(), 22);
        assert_eq!(notices(), 1);
    }

    fn notices() -> usize {
        crate::EMITTED.with(|e| {
            std::mem::take(&mut *e.borrow_mut())
                .into_iter()
                .filter(|m| matches!(m, rdp_proto::FromWorker::Notice { .. }))
                .count()
        })
    }

    #[test]
    fn a_challenge_that_waited_for_the_key_needs_the_focus_again() {
        let mut rig = Rig::new(FakeKey::new(None, Some(Touch::After(3))));
        rig.send(&select_otp());
        let bridge = Arc::clone(rig.bridge.bridge.as_ref().unwrap());
        let focus = Arc::clone(&rig.focus);
        // Another command holds the key until the grace after the lost focus is over.
        let busy = bridge.busy.lock().unwrap();
        let challenge = std::thread::spawn(move || {
            let response = rig.send(&keepassxc_challenge(0x38, &[0x33; 32]));
            (response, rig.key_frames())
        });
        focus.set(false);
        while focus.check().is_ok() {
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(busy);
        let (response, frames) = challenge.join().unwrap();
        assert_eq!(response, SW_CONDITIONS.to_vec());
        assert!(frames.is_empty(), "the challenge does not reach the key");
    }

    /// A key that waits for a touch as long as nobody touches it, and the limit of `TOUCH_AWAY`.
    fn waiting_rig(touch_away: Duration) -> Rig {
        let mut rig = Rig::new(FakeKey::new(None, Some(Touch::After(u32::MAX))));
        let keys = FakeKeys::new(Arc::clone(&rig.key));
        rig.bridge = CardBridge::new(Some(Arc::new(Bridge {
            touch_away,
            ..Bridge::new(Box::new(keys), Arc::clone(&rig.focus))
        })));
        rig.send(&select_otp());
        notices();
        rig
    }

    #[test]
    fn waiting_for_a_touch_goes_on_for_a_while_without_the_focus() {
        let mut rig = waiting_rig(TOUCH_AWAY * 10);
        let (focus, key) = (Arc::clone(&rig.focus), Arc::clone(&rig.key));
        let user = std::thread::spawn(move || {
            while key.lock().unwrap().frames.is_empty() {
                std::thread::sleep(Duration::from_millis(5));
            }
            // A click beside the remote desktop; the grace ends, and only then comes the touch.
            focus.set(false);
            while focus.check().is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
            std::thread::sleep(Duration::from_millis(50));
            key.lock().unwrap().touch();
        });
        let response = rig.send(&keepassxc_challenge(0x38, &[0x33; 32]));
        user.join().unwrap();
        assert_eq!(sw(&response), SW_OK);
        assert_eq!(response.len(), 22);
        assert_eq!(notices(), 1, "only to touch the key");
    }

    #[test]
    fn waiting_for_a_touch_ends_when_the_user_left_the_session() {
        let mut rig = waiting_rig(Duration::ZERO);
        rig.focus.set(false);
        let challenge = keepassxc_challenge(0x38, &[0x33; 32]);
        assert_eq!(rig.send(&challenge), SW_CONDITIONS.to_vec());
        assert_eq!(rig.key_frames(), [0x38]);
        assert_eq!(rig.key.lock().unwrap().resets, 1, "cancelled in the key");
        assert_eq!(notices(), 2, "to touch the key and that it was refused");
        // It is no missed touch: with the focus the next challenge goes to the key at once.
        rig.focus.set(true);
        rig.key.lock().unwrap().slot2 = Some(Touch::After(3));
        assert_eq!(rig.send(&challenge).len(), 22);
    }

    #[test]
    fn a_challenge_after_a_cancelled_operation_is_refused_without_a_notice() {
        let mut rig = Rig::new(FakeKey::new(None, Some(Touch::Never)));
        rig.send(&select_otp());
        rig.focus.operation_ended(true, true);
        notices();
        let challenge = keepassxc_challenge(0x38, &[0x33; 32]);
        assert_eq!(rig.send(&challenge), SW_CONDITIONS.to_vec());
        assert!(rig.key_frames().is_empty());
        assert_eq!(notices(), 0);
    }

    #[test]
    fn commands_that_change_the_key_never_reach_it() {
        let mut rig = Rig::new(FakeKey::new(None, Some(Touch::Never)));
        rig.send(&select_otp());
        // Writing the configuration of slot 1 (0x01), swapping the slots (0x06), NDEF (0x08).
        for p1 in [0x01, 0x03, 0x06, 0x08, 0x11, 0x12] {
            let mut apdu = vec![0x00, 0x01, p1, 0x00, 4];
            apdu.extend_from_slice(&[1, 2, 3, 4]);
            assert_eq!(
                rig.send(&apdu),
                SW_INS_NOT_SUPPORTED.to_vec(),
                "P1 {p1:#04x}"
            );
        }
        assert!(rig.key_frames().is_empty());
        assert_eq!(rig.card_commands(), 0);
    }

    #[test]
    fn other_applications_go_to_the_card() {
        let mut rig = Rig::new(FakeKey::new(None, Some(Touch::Never)));
        // PIV before and after the OTP application.
        let select_piv = [0x00, 0xA4, 0x04, 0x00, 5, 0xA0, 0x00, 0x00, 0x03, 0x08];
        rig.send(&select_piv);
        rig.send(&[0x00, 0xCB, 0x3F, 0xFF, 0x00]);
        rig.send(&select_otp());
        rig.send(&select_piv);
        rig.send(&[0x00, 0xCB, 0x3F, 0xFF, 0x00]);
        assert_eq!(rig.card_commands(), 4);
    }

    #[test]
    fn a_card_that_is_not_a_yubikey_is_left_alone() {
        let mut rig = Rig::with(
            FakeKey::new(None, Some(Touch::Never)),
            None,
            vec![0x3b, 0x80, 0x80, 0x01, 0x01],
        );
        rig.send(&select_otp());
        rig.send(&keepassxc_challenge(0x38, &[1]));
        assert_eq!(rig.card_commands(), 2);
        assert_eq!(rig.opened.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn without_a_single_key_the_card_answers() {
        for lookup in [Lookup::NoKey, Lookup::SeveralKeys(2)] {
            let mut rig = Rig::with(
                FakeKey::new(None, Some(Touch::Never)),
                Some(lookup),
                YUBIKEY_ATR.to_vec(),
            );
            rig.send(&select_otp());
            rig.send(&keepassxc_challenge(0x38, &[1]));
            assert_eq!(rig.card_commands(), 2);
        }
    }

    #[test]
    fn no_bridge_means_no_change() {
        let mut bridge = CardBridge::new(None);
        let card = FakeCard {
            atr: YUBIKEY_ATR.to_vec(),
            sent: Mutex::new(Vec::new()),
        };
        assert!(bridge.transmit(&card, &select_otp(), 258).is_none());
    }

    #[test]
    fn small_receive_buffer_gives_a_card_error() {
        let mut rig = Rig::new(FakeKey::new(None, Some(Touch::Never)));
        let result = rig.bridge.transmit(&rig.card, &select_otp(), 4);
        assert_eq!(result, Some(Err(E_INSUFFICIENT_BUFFER)));
    }

    #[test]
    fn parse_short_commands() {
        let apdu = Apdu::parse(&[0x00, 0x01, 0x10, 0x00, 0x06]).unwrap();
        assert_eq!((apdu.cla, apdu.ins, apdu.p1), (0x00, 0x01, 0x10));
        assert!(apdu.data.is_empty());
        let apdu = Apdu::parse(&[0x00, 0xA4, 0x04, 0x00, 2, 0xAA, 0xBB, 0x00]).unwrap();
        assert_eq!(apdu.data, [0xAA, 0xBB]);
        assert!(Apdu::parse(&[0x00, 0xA4, 0x04]).is_none());
        assert!(Apdu::parse(&[0x00, 0xA4, 0x04, 0x00, 3, 0xAA]).is_none());
        // Extended length.
        assert!(Apdu::parse(&[0x00, 0xA4, 0x04, 0x00, 0x00, 0x00, 0x01, 0xAA]).is_none());
    }

    #[test]
    fn padding_is_not_counted_in_the_challenge() {
        let mut data = vec![0x42];
        data.extend([63u8; 63]);
        assert_eq!(challenge_len(&data), 1);
        let mut data = vec![0x11; 32];
        data.extend([32u8; 32]);
        assert_eq!(challenge_len(&data), 32);
        assert_eq!(challenge_len(&[63u8; 64]), 0);
        assert_eq!(challenge_len(&[1, 2, 3]), 3);
    }
}
