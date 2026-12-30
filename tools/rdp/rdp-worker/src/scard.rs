//! Redirection of smart card readers to an RDP session ([MS-RDPESC] in the `rdpdr` channel). The
//! remote system sees the readers connected to this computer, so programs on the remote desktop can
//! talk to a card or a hardware key (PIV certificates, KeePassXC with a YubiKey).
//!
//! The IronRDP library decodes the server's calls and encodes the responses, but does not perform
//! the operations themselves. This module does:
//!
//! - `Engine` takes the calls in the session loop and blocks nothing in it: reader operations go to
//!   threads. A context has an operations thread (reader list, connecting) and a separate thread
//!   for waiting for a reader state change, and every connected card has its own thread (commands,
//!   state, transactions). Waiting for a card or for a key touch lasts arbitrarily long, and the
//!   image and the keyboard of the session keep working.
//! - Results come back through a channel as `Reply`; the session loop turns them into messages
//!   (`encode`).
//! - Access to the readers is behind the `Service`, `Ctx` and `CardDev` traits: the real
//!   implementation (the Windows card service) is in `scard_pcsc`, and tests use a stand-in.
//! - `Names` optionally shows the readers to the server under neutral names. KeePassXC skips
//!   readers with "yubikey" in the name, so otherwise it would not see a key connected over USB.
//! - In the neutral mode the OTP bridge (`otp_bridge`) answers the commands for the OTP
//!   application of a YubiKey through its HID interface, because a key connected over USB does
//!   not compute HMAC-SHA1 over the card interface (KeePassXC unlocking a database).
//!
//! The server is untrusted: the number of contexts, cards, reader states and the buffer sizes are
//! limited, an unknown identifier gives an error code, and a message the library cannot decode is
//! skipped, or answered with an error when it was a call, and does not end the session (`Channel`,
//! `Sound`). The content of card commands never
//! goes to the log. A server with redirection enabled can, however, send any command to the card,
//! which is why the feature is off by default.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ironrdp_core::{EncodeResult, ReadCursor, WriteCursor};
use ironrdp_pdu::PduResult;
use ironrdp_pdu::gcc::ChannelName;
use ironrdp_pdu::utils::{CharacterSet, encoded_multistring_len, write_multistring_to_cursor};
use ironrdp_rdpdr::pdu::efs::{
    DeviceControlRequest, DeviceControlResponse, DeviceIoRequest, MajorFunction, NtStatus,
    ServerDeviceAnnounceResponse, ServerDriveIoRequest,
};
use ironrdp_rdpdr::pdu::esc::{
    CardProtocol, CardState, CardStateFlags, ConnectReturn, EstablishContextReturn,
    GetDeviceTypeIdReturn, GetReaderIconReturn, GetStatusChangeReturn, ListReadersReturn,
    LongReturn, ReadCacheReturn, ReaderStateCommonCall, ReturnCode, ScardCall, ScardContext,
    ScardHandle, ScardIoCtlCode, StatusReturn, TransmitReturn, ndr, rpce,
};
use ironrdp_rdpdr::pdu::{PacketId, RdpdrPdu, SharedHeader};
use ironrdp_rdpdr::{Rdpdr, RdpdrBackend};
use ironrdp_svc::{CompressionCondition, SvcClientProcessor, SvcMessage, SvcProcessor};

use crate::log_cap::LogCap;
use crate::otp_bridge::{Bridge, CardBridge};

/// Return code of the card interface (`SCARD_*` values from WinSCard); zero means success.
pub(crate) type Code = u32;

pub(crate) const OK: Code = 0;
pub(crate) const E_INTERNAL: Code = 0x8010_0001;
pub(crate) const E_CANCELLED: Code = 0x8010_0002;
pub(crate) const E_INVALID_HANDLE: Code = 0x8010_0003;
pub(crate) const E_INVALID_PARAMETER: Code = 0x8010_0004;
pub(crate) const E_NO_MEMORY: Code = 0x8010_0006;
pub(crate) const E_UNKNOWN_READER: Code = 0x8010_0009;
pub(crate) const E_TIMEOUT: Code = 0x8010_000A;
pub(crate) const E_PROTO_MISMATCH: Code = 0x8010_000F;
pub(crate) const E_NOT_TRANSACTED: Code = 0x8010_0016;
pub(crate) const E_UNSUPPORTED_FEATURE: Code = 0x8010_0022;
pub(crate) const W_CACHE_ITEM_NOT_FOUND: Code = 0x8010_0070;
pub(crate) const W_CACHE_ITEM_STALE: Code = 0x8010_0071;
pub(crate) const W_CACHE_ITEM_TOO_BIG: Code = 0x8010_0072;

/// The way of ending a transaction and disconnecting that leaves the card alone
/// (`SCARD_LEAVE_CARD`).
pub(crate) const LEAVE_CARD: u32 = 0;
/// Waiting for a state change without a time limit (`INFINITE`).
pub(crate) const INFINITE: u32 = u32::MAX;

/// Reader type reported to the server (`SCARD_READER_TYPE_USB`); the card service does not provide
/// it.
const READER_TYPE_USB: u32 = 0x20;

const MAX_CONTEXTS: usize = 64;
/// Connected cards in one session. A program on the remote desktop can keep connecting without
/// disconnecting (the handles stay until it releases its context), so the limit is generous: a
/// handle costs one thread and one handle of the card service of this computer.
const MAX_CARDS: usize = 256;
const MAX_READER_STATES: usize = 16;
/// The biggest card command and the biggest response (extended APDU: 65535 bytes of data plus
/// extras).
const MAX_SEND: usize = 66 * 1024;
const MAX_RECV: usize = 66 * 1024;
const MAX_CACHE_ITEMS: usize = 256;
const MAX_CACHE_ITEM: usize = 64 * 1024;
/// The longest name of a cache entry (in bytes): the server does not limit it itself.
const MAX_CACHE_NAME: usize = 256;
/// This many readers get a neutral name and this many names go into one response.
const MAX_READERS: usize = 32;
/// Longest reader name accepted from the server, in bytes. Real names are short; a longer one would
/// only travel to the system and to the log.
const MAX_READER_NAME: usize = 256;
/// This many times a call the library does not support goes to the log (the server can be
/// insistent).
const MAX_UNSUPPORTED_LOGGED: u32 = 20;
/// A step of a card (waiting for its transaction, one command) that takes at least this long goes
/// to the log, at most this many times in a session. Windows resets a card whose transaction has no
/// operation for 5 seconds.
const SLOW_CARD_STEP: Duration = Duration::from_secs(2);
const MAX_SLOW_LOGGED: u32 = 40;
/// This many entries about connected and disconnected cards go to the log in one window of
/// `LogCap`.
const MAX_LOGGED: u32 = 60;
/// This many entries about answers longer than the server wanted go to the log in a session.
const MAX_OVERSIZED_LOGGED: u32 = 20;
/// How long the end of the session waits for the threads of the cards to disconnect them. One of
/// them may wait for a touch, and the application gives the process only a few seconds to end.
const DISCONNECT_WAIT: Duration = Duration::from_millis(300);
/// Waiting for a reader state change goes in slices of this length, so that the thread notices the
/// release of the context also when the cancellation missed the start of the wait.
const WAIT_SLICE_MS: u32 = 1000;

const NEUTRAL_PREFIX: &str = "Smart Card Reader ";

/// State of one reader in the "wait for a state change" call: the input (`current`) and the result.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct StateIo {
    pub reader: String,
    pub current: u32,
    pub event: u32,
    pub atr: Vec<u8>,
}

/// State of a connected card.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct CardInfo {
    pub readers: Vec<String>,
    /// Card state in the protocol's numbering (0 unknown ... 6 specific mode).
    pub state: u32,
    /// Active protocol in WinSCard numbering (T=0 is 1, T=1 is 2, raw is 0x10000).
    pub protocol: u32,
    pub atr: Vec<u8>,
}

/// The system's card service.
pub(crate) trait Service: Send + 'static {
    type Ctx: Ctx;
    fn establish(&self) -> Result<Self::Ctx, Code>;
}

/// A context of the card service. Different threads call the methods at the same time: `cancel` and
/// `is_valid` the session loop, and `connect` the operations thread while the waiting thread sits
/// in `status_change`.
pub(crate) trait Ctx: Send + Sync + 'static {
    type Card: CardDev;
    fn list_readers(&self) -> Result<Vec<String>, Code>;
    /// Waits for a reader state change at most `timeout_ms` and writes the result into `states`.
    fn status_change(&self, timeout_ms: u32, states: &mut [StateIo]) -> Result<(), Code>;
    fn cancel(&self) -> Result<(), Code>;
    fn is_valid(&self) -> Result<(), Code>;
    /// Connects to the card in a reader; returns the card and the active protocol.
    fn connect(
        &self,
        reader: &str,
        share_mode: u32,
        protocols: u32,
    ) -> Result<(Self::Card, u32), Code>;
}

/// Operations available on a card, also during a transaction.
pub(crate) trait CardOps {
    fn transmit(&self, send: &[u8], max_recv: usize) -> Result<Vec<u8>, Code>;
    fn status(&self) -> Result<CardInfo, Code>;
}

/// A connected card. A transaction borrows the card, so it lives on the stack of the card thread
/// (`in_transaction`).
pub(crate) trait CardDev: CardOps + Send + 'static {
    type Tx<'a>: CardOps
    where
        Self: 'a;
    fn begin(&mut self) -> Result<Self::Tx<'_>, Code>;
    fn end(tx: Self::Tx<'_>, disposition: u32) -> Result<(), Code>;
    fn disconnect(self, disposition: u32) -> Result<(), Code>;
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Reader names shown to the server. In neutral mode a reader gets the name "Smart Card Reader N",
/// fixed until the end of the session; otherwise names pass unchanged.
pub(crate) struct Names {
    neutral: bool,
    /// Real names in the order the numbers were given.
    real: Mutex<Vec<String>>,
    /// The last list written to the log, so that polling in a loop does not flood it.
    logged: Mutex<Option<String>>,
    /// Entries about slow steps written so far.
    slow_logged: AtomicU32,
    /// Entries about the cards, which the server can connect and disconnect all the time.
    log: LogCap,
}

impl Names {
    pub(crate) fn new(neutral: bool) -> Self {
        Self {
            neutral,
            real: Mutex::new(Vec::new()),
            logged: Mutex::new(None),
            slow_logged: AtomicU32::new(0),
            log: LogCap::new("cards", MAX_LOGGED),
        }
    }

    /// Reader name for the server.
    fn remote(&self, real: &str) -> String {
        if !self.neutral {
            return real.to_owned();
        }
        let mut list = lock(&self.real);
        let index = match list.iter().position(|name| name == real) {
            Some(index) => index,
            // Over the limit a reader stays under its own name.
            None if list.len() >= MAX_READERS => return real.to_owned(),
            None => {
                list.push(real.to_owned());
                list.len() - 1
            }
        };
        format!("{NEUTRAL_PREFIX}{}", index + 1)
    }

    /// Reader name in this system. A name we did not give (e.g. the Windows pseudo-reader for
    /// notifications about a reader being plugged in) passes unchanged.
    fn local(&self, remote: &str) -> String {
        if !self.neutral {
            return remote.to_owned();
        }
        remote
            .strip_prefix(NEUTRAL_PREFIX)
            .and_then(|number| number.parse::<usize>().ok())
            .and_then(|number| number.checked_sub(1))
            .and_then(|index| lock(&self.real).get(index).cloned())
            .unwrap_or_else(|| remote.to_owned())
    }

    /// Writes the result of listing the readers to the log if it differs from the previous one.
    fn log_listing(&self, listing: String) {
        let mut logged = lock(&self.logged);
        if logged.as_deref() != Some(listing.as_str()) {
            crate::log(format!("cards: reader list for the server: {listing}"));
            *logged = Some(listing);
        }
    }

    /// Writes a step of a card that took long to the log.
    fn log_slow(&self, step: &str, took: Duration) {
        if took >= SLOW_CARD_STEP
            && self.slow_logged.fetch_add(1, Ordering::Relaxed) < MAX_SLOW_LOGGED
        {
            crate::log(format!("cards: slow: {step} took {} ms", took.as_millis()));
        }
    }
}

/// What the thread of a card does now; the engine reads it, because a thread stuck in a call to the
/// card service or to the key writes nothing itself.
struct CardThread {
    /// The thread still works (connected, finishing a call or disconnecting).
    alive: AtomicBool,
    step: Mutex<Option<(&'static str, Instant)>>,
}

impl CardThread {
    fn new() -> Self {
        Self {
            alive: AtomicBool::new(true),
            step: Mutex::new(None),
        }
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    fn end(&self) {
        self.alive.store(false, Ordering::Release);
    }

    /// Runs a step that may take long and gives its time.
    fn during<T>(&self, step: &'static str, op: impl FnOnce() -> T) -> (T, Duration) {
        let started = Instant::now();
        *lock(&self.step) = Some((step, started));
        let result = op();
        *lock(&self.step) = None;
        (result, started.elapsed())
    }

    /// The step in progress, if it already takes long.
    fn stuck(&self) -> Option<(&'static str, Duration)> {
        let (step, started) = (*lock(&self.step))?;
        let took = started.elapsed();
        (took >= SLOW_CARD_STEP).then_some((step, took))
    }
}

type Req = DeviceControlRequest<ScardIoCtlCode>;

/// Result of a call to send back to the server.
struct Reply {
    req: Req,
    body: Body,
}

/// A `Reply` on its way to the session loop.
pub(crate) struct Answer {
    reply: Reply,
    /// The server started the channel anew after the call (`Engine::reset`).
    stale: Arc<AtomicBool>,
}

impl Answer {
    /// The message of the `rdpdr` channel. `None` for an answer to a call from before the channel
    /// started anew: its number may already belong to another call.
    pub(crate) fn into_message(self) -> Option<SvcMessage> {
        (!self.stale.load(Ordering::Acquire)).then(|| encode(self.reply))
    }
}

/// The way of the results to the session loop, shared by the threads of one start of the channel.
#[derive(Clone)]
struct Out {
    answers: Sender<Answer>,
    stale: Arc<AtomicBool>,
}

/// Nobody waits for the results any more: the session ended or the channel started anew.
struct Closed;

impl Out {
    fn new(answers: Sender<Answer>) -> Self {
        Self {
            answers,
            stale: Arc::default(),
        }
    }

    fn send(&self, reply: Reply) -> Result<(), Closed> {
        if self.stale.load(Ordering::Acquire) {
            return Err(Closed);
        }
        let stale = Arc::clone(&self.stale);
        self.answers
            .send(Answer { reply, stale })
            .map_err(|_| Closed)
    }
}

#[derive(Debug, PartialEq)]
enum Body {
    Long(Code),
    Context(Code, u32),
    Readers(Code, Vec<String>),
    States(Code, Vec<StateIo>),
    /// Code, context, card handle, active protocol.
    Connected(Code, u32, u32, u32),
    Transmitted(Code, Vec<u8>),
    Status(Code, Option<CardInfo>),
    DeviceType(Code, u32),
    Cache(Code, Vec<u8>),
    Icon(Code),
    /// A call we do not support.
    Unsupported(Box<ScardCall>),
}

/// Return code in the library's type; an unknown value gives an internal error.
fn return_code(code: Code) -> ReturnCode {
    const ALL: [ReturnCode; 67] = [
        ReturnCode::Success,
        ReturnCode::InternalError,
        ReturnCode::Cancelled,
        ReturnCode::InvalidHandle,
        ReturnCode::InvalidParameter,
        ReturnCode::InvalidTarget,
        ReturnCode::NoMemory,
        ReturnCode::WaitedTooLong,
        ReturnCode::InsufficientBuffer,
        ReturnCode::UnknownReader,
        ReturnCode::Timeout,
        ReturnCode::SharingViolation,
        ReturnCode::NoSmartcard,
        ReturnCode::UnknownCard,
        ReturnCode::CantDispose,
        ReturnCode::ProtoMismatch,
        ReturnCode::NotReady,
        ReturnCode::InvalidValue,
        ReturnCode::SystemCancelled,
        ReturnCode::CommError,
        ReturnCode::UnknownError,
        ReturnCode::InvalidAtr,
        ReturnCode::NotTransacted,
        ReturnCode::ReaderUnavailable,
        ReturnCode::Shutdown,
        ReturnCode::PciTooSmall,
        ReturnCode::IccInstallation,
        ReturnCode::IccCreateorder,
        ReturnCode::UnsupportedFeature,
        ReturnCode::DirNotFound,
        ReturnCode::FileNotFound,
        ReturnCode::NoDir,
        ReturnCode::ReaderUnsupported,
        ReturnCode::DuplicateReader,
        ReturnCode::CardUnsupported,
        ReturnCode::NoService,
        ReturnCode::ServiceStopped,
        ReturnCode::Unexpected,
        ReturnCode::NoFile,
        ReturnCode::NoAccess,
        ReturnCode::WriteTooMany,
        ReturnCode::BadSeek,
        ReturnCode::InvalidChv,
        ReturnCode::UnknownResMsg,
        ReturnCode::NoSuchCertificate,
        ReturnCode::CertificateUnavailable,
        ReturnCode::NoReadersAvailable,
        ReturnCode::CommDataLost,
        ReturnCode::NoKeyContainer,
        ReturnCode::ServerTooBusy,
        ReturnCode::PinCacheExpired,
        ReturnCode::NoPinCache,
        ReturnCode::ReadOnlyCard,
        ReturnCode::UnsupportedCard,
        ReturnCode::UnresponsiveCard,
        ReturnCode::UnpoweredCard,
        ReturnCode::ResetCard,
        ReturnCode::RemovedCard,
        ReturnCode::SecurityViolation,
        ReturnCode::WrongChv,
        ReturnCode::ChvBlocked,
        ReturnCode::Eof,
        ReturnCode::CancelledByUser,
        ReturnCode::CardNotAuthenticated,
        ReturnCode::CacheItemNotFound,
        ReturnCode::CacheItemStale,
        ReturnCode::CacheItemTooBig,
    ];
    ALL.into_iter()
        .find(|rc| u32::from(*rc) == code)
        .unwrap_or(ReturnCode::InternalError)
}

fn card_state(state: u32) -> CardState {
    match state {
        1 => CardState::Absent,
        2 => CardState::Present,
        3 => CardState::Swallowed,
        4 => CardState::Powered,
        5 => CardState::Negotiable,
        6 => CardState::SpecificMode,
        _ => CardState::Unknown,
    }
}

/// ATR in a fixed-length buffer, as in the protocol's structures; also returns the length used.
fn atr_buffer<const N: usize>(atr: &[u8]) -> ([u8; N], u32) {
    let mut out = [0u8; N];
    let len = atr.len().min(N);
    out[..len].copy_from_slice(&atr[..len]);
    (out, u32::try_from(len).unwrap_or(0))
}

/// Response to listing the readers in the ANSI version (`ListReadersA`). The library always encodes
/// the list in UTF-16, and programs calling the ANSI version (KeePassXC on Windows) read it byte by
/// byte, so they would get the first letter of the first name.
#[derive(Debug)]
struct ReadersAnsi {
    code: ReturnCode,
    readers: Vec<String>,
}

impl rpce::HeaderlessEncode for ReadersAnsi {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ironrdp_core::ensure_size!(ctx: "ListReadersA_Return", in: dst, size: self.size());
        dst.write_u32(self.code.into());
        let length: u32 = ironrdp_core::cast_length!(
            "ListReadersA_Return",
            "readers",
            encoded_multistring_len(&self.readers, CharacterSet::Ansi)
        )?;
        let mut index = 0;
        ndr::encode_ptr(Some(length), &mut index, dst)?;
        dst.write_u32(length);
        write_multistring_to_cursor(dst, &self.readers, CharacterSet::Ansi)
    }

    fn name(&self) -> &'static str {
        "ListReadersA_Return"
    }

    fn size(&self) -> usize {
        4 + ndr::ptr_size(true) + 4 + encoded_multistring_len(&self.readers, CharacterSet::Ansi)
    }
}

/// Turns a result into a message of the `rdpdr` channel.
fn encode(reply: Reply) -> SvcMessage {
    let Reply { req, body } = reply;
    let output: Box<dyn rpce::Encode> = match body {
        Body::Long(code) => Box::new(LongReturn::new(return_code(code))),
        Body::Context(code, id) => Box::new(EstablishContextReturn::new(
            return_code(code),
            ScardContext::new(id),
        )),
        Body::Readers(code, readers) => {
            if req.io_control_code == ScardIoCtlCode::ListReadersA {
                Box::new(rpce::Pdu(ReadersAnsi {
                    code: return_code(code),
                    readers,
                }))
            } else {
                Box::new(ListReadersReturn::new(
                    return_code(code),
                    readers,
                    CharacterSet::Unicode,
                ))
            }
        }
        Body::States(code, states) => Box::new(GetStatusChangeReturn::new(
            return_code(code),
            states
                .iter()
                .map(|s| {
                    let (atr, atr_length) = atr_buffer::<36>(&s.atr);
                    ReaderStateCommonCall {
                        current_state: CardStateFlags::from_bits_retain(s.current),
                        event_state: CardStateFlags::from_bits_retain(s.event),
                        atr_length,
                        atr,
                    }
                })
                .collect(),
        )),
        Body::Connected(code, context, handle, protocol) => Box::new(ConnectReturn::new(
            return_code(code),
            ScardHandle::new(ScardContext::new(context), handle),
            CardProtocol::from_bits_retain(protocol),
        )),
        Body::Transmitted(code, data) => {
            Box::new(TransmitReturn::new(return_code(code), None, data))
        }
        Body::Status(code, info) => {
            let info = info.unwrap_or(CardInfo {
                readers: Vec::new(),
                state: 0,
                protocol: 0,
                atr: Vec::new(),
            });
            let (atr, atr_length) = atr_buffer::<32>(&info.atr);
            // Reader names go back in the encoding in which the server asked for them.
            let encoding = if req.io_control_code == ScardIoCtlCode::StatusA {
                CharacterSet::Ansi
            } else {
                CharacterSet::Unicode
            };
            Box::new(StatusReturn::new(
                return_code(code),
                info.readers,
                card_state(info.state),
                CardProtocol::from_bits_retain(info.protocol),
                atr,
                atr_length,
                encoding,
            ))
        }
        Body::DeviceType(code, kind) => {
            Box::new(GetDeviceTypeIdReturn::new(return_code(code), kind))
        }
        Body::Cache(code, data) => Box::new(ReadCacheReturn::new(return_code(code), data)),
        Body::Icon(code) => Box::new(GetReaderIconReturn::new(return_code(code), Vec::new())),
        // The server decodes the structure of the call also when only the code matters, so a bare
        // code would look like a damaged answer.
        Body::Unsupported(call) => {
            return SvcMessage::from(RdpdrPdu::DeviceControlResponse(
                call.error_response(req, ReturnCode::UnsupportedFeature),
            ));
        }
    };
    note_oversized(&req, output.size());
    SvcMessage::from(RdpdrPdu::DeviceControlResponse(DeviceControlResponse::new(
        req,
        NtStatus::SUCCESS,
        Some(output),
    )))
}

/// An answer longer than the buffer of the server should go back as "buffer overflow"
/// ([MS-RDPESC] 3.2.5.1). It is sent whole, as always; the entry shows whether this ever happens.
fn note_oversized(req: &Req, size: usize) {
    static LOGGED: AtomicU32 = AtomicU32::new(0);
    if usize::try_from(req.output_buffer_length).is_ok_and(|limit| size > limit)
        && LOGGED.fetch_add(1, Ordering::Relaxed) < MAX_OVERSIZED_LOGGED
    {
        crate::log(format!(
            "cards: the answer to {:?} has {size} bytes, the server wanted at most {}",
            req.io_control_code, req.output_buffer_length
        ));
    }
}

/// Performs a reader operation so that a panic in the library (e.g. on an unknown system error
/// code) gives an error code instead of a thread that stopped answering.
fn guard<T>(op: impl FnOnce() -> Result<T, Code>) -> Result<T, Code> {
    catch_unwind(AssertUnwindSafe(op)).unwrap_or(Err(E_INTERNAL))
}

fn code_of(result: Result<(), Code>) -> Code {
    result.err().unwrap_or(OK)
}

enum CtxJob {
    ListReaders(Req),
    StatusChange {
        req: Req,
        timeout_ms: u32,
        states: Vec<StateIo>,
        /// The cancellations of the context before this call (`Shared::cancels`).
        cancels: u64,
    },
    Connect {
        req: Req,
        reader: String,
        share_mode: u32,
        protocols: u32,
        context: u32,
        handle: u32,
        jobs: Receiver<CardJob>,
        thread: Arc<CardThread>,
        /// Cards connected in the session together with this one, for the log: a number that keeps
        /// growing shows a program on the remote desktop that does not disconnect.
        open: usize,
    },
}

impl CtxJob {
    /// A response with an error code in the shape proper for the call.
    fn fail(self, code: Code) -> Reply {
        match self {
            CtxJob::ListReaders(req) => Reply {
                req,
                body: Body::Readers(code, Vec::new()),
            },
            CtxJob::StatusChange { req, states, .. } => Reply {
                req,
                body: Body::States(code, states),
            },
            CtxJob::Connect {
                req,
                context,
                thread,
                ..
            } => {
                thread.end();
                Reply {
                    req,
                    body: Body::Connected(code, context, 0, 0),
                }
            }
        }
    }
}

enum CardJob {
    Transmit(Req, Vec<u8>, usize),
    Status(Req),
    Begin(Req),
    End(Req, u32),
    Disconnect(Req, u32),
}

impl CardJob {
    fn fail(self, code: Code) -> Reply {
        match self {
            CardJob::Transmit(req, ..) => Reply {
                req,
                body: Body::Transmitted(code, Vec::new()),
            },
            CardJob::Status(req) => Reply {
                req,
                body: Body::Status(code, None),
            },
            CardJob::Begin(req) | CardJob::End(req, _) | CardJob::Disconnect(req, _) => Reply {
                req,
                body: Body::Long(code),
            },
        }
    }
}

/// What the context's threads share with the session loop.
struct Shared<X> {
    ctx: X,
    names: Arc<Names>,
    otp: Option<Arc<Bridge>>,
    /// The context was released: waiting for a state change should end.
    released: AtomicBool,
    /// Cancellations of the context so far. The card service cancels only a wait in progress, and
    /// ours may not have started yet, or may be between two slices.
    cancels: AtomicU64,
}

impl<X: Ctx> Shared<X> {
    /// Interrupts waiting for a state change, so that the context's threads can end.
    fn release(&self) {
        self.released.store(true, Ordering::Release);
        let _ = guard(|| self.ctx.cancel());
    }
}

/// Waits for a reader state change in slices of `WAIT_SLICE_MS`. Retrying with the same input state
/// means the same to the card service as one longer wait. `cancels` is the number of cancellations
/// when the server asked: a later one ends the wait.
fn wait_for_change<X: Ctx>(
    shared: &Shared<X>,
    timeout_ms: u32,
    states: &mut [StateIo],
    cancels: u64,
) -> Code {
    let deadline = (timeout_ms != INFINITE)
        .then(|| Instant::now() + Duration::from_millis(u64::from(timeout_ms)));
    loop {
        if shared.released.load(Ordering::Acquire)
            || shared.cancels.load(Ordering::Acquire) != cancels
        {
            return E_CANCELLED;
        }
        let left = deadline.map(|deadline| {
            // Up to a full millisecond, so as not to finish early.
            let left = deadline
                .saturating_duration_since(Instant::now())
                .as_micros()
                .div_ceil(1000);
            u32::try_from(left).unwrap_or(INFINITE)
        });
        let slice = left.map_or(WAIT_SLICE_MS, |left| left.min(WAIT_SLICE_MS));
        let code = code_of(guard(|| shared.ctx.status_change(slice, states)));
        if code != E_TIMEOUT || left.is_some_and(|left| left <= slice) {
            return code;
        }
    }
}

/// A context thread. A context has two of these: one for operations, the other for waiting for a
/// state change, so that a wait without a time limit does not hold up connecting to a card.
fn context_loop<X: Ctx>(shared: &Shared<X>, jobs: Receiver<CtxJob>, out: &Out) {
    for job in jobs {
        let reply = match job {
            CtxJob::ListReaders(req) => match guard(|| shared.ctx.list_readers()) {
                Ok(readers) => {
                    let readers: Vec<String> = readers
                        .iter()
                        .take(MAX_READERS)
                        .map(|name| shared.names.remote(name))
                        .collect();
                    shared.names.log_listing(if readers.is_empty() {
                        "empty".to_owned()
                    } else {
                        readers.join(", ")
                    });
                    Reply {
                        req,
                        body: Body::Readers(OK, readers),
                    }
                }
                Err(code) => {
                    shared
                        .names
                        .log_listing(format!("none (code {code:#010x})"));
                    Reply {
                        req,
                        body: Body::Readers(code, Vec::new()),
                    }
                }
            },
            CtxJob::StatusChange {
                req,
                timeout_ms,
                mut states,
                cancels,
            } => {
                for state in &mut states {
                    state.reader = shared.names.local(&state.reader);
                }
                let code = wait_for_change(shared, timeout_ms, &mut states, cancels);
                Reply {
                    req,
                    body: Body::States(code, states),
                }
            }
            CtxJob::Connect {
                req,
                reader,
                share_mode,
                protocols,
                context,
                handle,
                jobs,
                thread,
                open,
            } => {
                let local = shared.names.local(&reader);
                match guard(|| shared.ctx.connect(&local, share_mode, protocols)) {
                    Ok((card, protocol)) => {
                        let (card_out, card_thread) = (out.clone(), Arc::clone(&thread));
                        let names = Arc::clone(&shared.names);
                        let otp = CardBridge::new(shared.otp.clone());
                        let spawned = std::thread::Builder::new().name("scard-card".into()).spawn(
                            move || {
                                card_loop(card, &jobs, &card_out, &names, &card_thread, otp);
                            },
                        );
                        if spawned.is_ok() {
                            shared.names.log.log(format!(
                                "connected to the card in reader {reader} (connected cards: {open})"
                            ));
                            Reply {
                                req,
                                body: Body::Connected(OK, context, handle, protocol),
                            }
                        } else {
                            thread.end();
                            Reply {
                                req,
                                body: Body::Connected(E_INTERNAL, context, 0, 0),
                            }
                        }
                    }
                    Err(code) => {
                        thread.end();
                        shared.names.log.log(format!(
                            "no connection to the card in reader {reader} (code {code:#010x})"
                        ));
                        Reply {
                            req,
                            body: Body::Connected(code, context, 0, 0),
                        }
                    }
                }
            }
        };
        if out.send(reply).is_err() {
            return;
        }
    }
}

fn spawn_context<X: Ctx>(shared: &Arc<Shared<X>>, out: &Out) -> Option<Sender<CtxJob>> {
    let (jobs, jobs_rx) = channel();
    let (shared, out) = (Arc::clone(shared), out.clone());
    std::thread::Builder::new()
        .name("scard-context".into())
        .spawn(move || context_loop(&shared, jobs_rx, &out))
        .ok()
        .map(|_| jobs)
}

fn transmit_reply(
    card: &impl CardOps,
    otp: &mut CardBridge,
    (names, thread): (&Names, &CardThread),
    req: Req,
    send: &[u8],
    max_recv: usize,
) -> Reply {
    // A command for the OTP application of a YubiKey may be answered by the bridge, which writes
    // its slow steps itself.
    let bridged = thread
        .during(STEP_BRIDGE, || {
            guard(|| Ok(otp.transmit(card, send, max_recv)))
        })
        .0;
    let result = match bridged {
        Ok(Some(result)) => result,
        Ok(None) => {
            let (result, took) =
                thread.during(STEP_COMMAND, || guard(|| card.transmit(send, max_recv)));
            names.log_slow(STEP_COMMAND, took);
            result
        }
        Err(code) => Err(code),
    };
    match result {
        Ok(data) => Reply {
            req,
            body: Body::Transmitted(OK, data),
        },
        Err(code) => Reply {
            req,
            body: Body::Transmitted(code, Vec::new()),
        },
    }
}

fn status_reply(card: &impl CardOps, req: Req, names: &Names) -> Reply {
    match guard(|| card.status()) {
        Ok(mut info) => {
            info.readers.truncate(MAX_READERS);
            for reader in &mut info.readers {
                *reader = names.remote(reader);
            }
            Reply {
                req,
                body: Body::Status(OK, Some(info)),
            }
        }
        Err(code) => Reply {
            req,
            body: Body::Status(code, None),
        },
    }
}

/// Names of the steps of a card for the log.
const STEP_TRANSACTION: &str = "waiting for the transaction of the card";
const STEP_COMMAND: &str = "a command of the card";
const STEP_BRIDGE: &str = "a command of the OTP bridge";

/// How the transaction ended.
enum TxEnd {
    Ended,
    /// The server disconnected the card during the transaction.
    Disconnect(Req, u32),
    /// The session or the context no longer exists.
    Closed,
}

/// Serves card commands as long as the transaction lasts. A transaction borrows the card, so it
/// must live here, on the stack of the card thread, not in the handle table.
fn in_transaction<C: CardDev>(
    tx: C::Tx<'_>,
    jobs: &Receiver<CardJob>,
    out: &Out,
    (names, thread): (&Names, &CardThread),
    commands: &mut u64,
    otp: &mut CardBridge,
) -> TxEnd {
    // We count nested begins ourselves: the real transaction ends with the last end.
    let mut nested = 0u32;
    loop {
        let Ok(job) = jobs.recv() else {
            let _ = guard(move || C::end(tx, LEAVE_CARD));
            return TxEnd::Closed;
        };
        let reply = match job {
            CardJob::Begin(req) => {
                nested = nested.saturating_add(1);
                Reply {
                    req,
                    body: Body::Long(OK),
                }
            }
            CardJob::End(req, disposition) => {
                if nested > 0 {
                    nested -= 1;
                    Reply {
                        req,
                        body: Body::Long(OK),
                    }
                } else {
                    let code = code_of(guard(move || C::end(tx, disposition)));
                    let _ = out.send(Reply {
                        req,
                        body: Body::Long(code),
                    });
                    return TxEnd::Ended;
                }
            }
            CardJob::Transmit(req, send, max_recv) => {
                *commands += 1;
                transmit_reply(&tx, otp, (names, thread), req, &send, max_recv)
            }
            CardJob::Status(req) => status_reply(&tx, req, names),
            CardJob::Disconnect(req, disposition) => {
                let _ = guard(move || C::end(tx, LEAVE_CARD));
                return TxEnd::Disconnect(req, disposition);
            }
        };
        if out.send(reply).is_err() {
            let _ = guard(move || C::end(tx, LEAVE_CARD));
            return TxEnd::Closed;
        }
    }
}

/// Card thread: commands, state, transactions and disconnect, one after another.
fn card_loop<C: CardDev>(
    mut card: C,
    jobs: &Receiver<CardJob>,
    out: &Out,
    names: &Names,
    thread: &CardThread,
    mut otp: CardBridge,
) {
    // The number of commands goes to the log on disconnect: it shows whether the program talked to
    // the card at all.
    let mut commands = 0u64;
    let disconnect = loop {
        let Ok(job) = jobs.recv() else {
            break None;
        };
        let reply = match job {
            CardJob::Begin(req) => {
                let borrowed = &mut card;
                let (begun, took) =
                    thread.during(STEP_TRANSACTION, || guard(move || borrowed.begin()));
                names.log_slow(STEP_TRANSACTION, took);
                match begun {
                    Ok(tx) => {
                        if out
                            .send(Reply {
                                req,
                                body: Body::Long(OK),
                            })
                            .is_err()
                        {
                            let _ = guard(move || C::end(tx, LEAVE_CARD));
                            break None;
                        }
                        match in_transaction::<C>(
                            tx,
                            jobs,
                            out,
                            (names, thread),
                            &mut commands,
                            &mut otp,
                        ) {
                            TxEnd::Ended => continue,
                            TxEnd::Disconnect(req, disposition) => break Some((req, disposition)),
                            TxEnd::Closed => break None,
                        }
                    }
                    Err(code) => Reply {
                        req,
                        body: Body::Long(code),
                    },
                }
            }
            CardJob::End(req, _) => Reply {
                req,
                body: Body::Long(E_NOT_TRANSACTED),
            },
            CardJob::Transmit(req, send, max_recv) => {
                commands += 1;
                transmit_reply(&card, &mut otp, (names, thread), req, &send, max_recv)
            }
            CardJob::Status(req) => status_reply(&card, req, names),
            CardJob::Disconnect(req, disposition) => break Some((req, disposition)),
        };
        if out.send(reply).is_err() {
            break None;
        }
    };
    names.log.log(if disconnect.is_some() {
        format!("card disconnected by the server, commands: {commands}")
    } else {
        format!(
            "card disconnected by Keja, the server left it connected until it released the \
             context or the session ended, commands: {commands}"
        )
    });
    match disconnect {
        Some((req, disposition)) => {
            let code = code_of(guard(move || card.disconnect(disposition)));
            thread.end();
            let _ = out.send(Reply {
                req,
                body: Body::Long(code),
            });
        }
        // The server abandoned the card without disconnecting (released the context or the session
        // is ending): we leave it alone. Merely dropping the handle in the PC/SC library would
        // reset the card.
        None => {
            let _ = guard(move || card.disconnect(LEAVE_CARD));
            thread.end();
        }
    }
}

struct ContextEntry<X> {
    shared: Arc<Shared<X>>,
    jobs: Sender<CtxJob>,
    /// The thread waiting for a state change is created on the first such call.
    waits: Option<Sender<CtxJob>>,
}

struct CardEntry {
    jobs: Sender<CardJob>,
    context: u32,
    thread: Arc<CardThread>,
}

/// Distributes the server's calls among the threads and guards the identifier tables. It runs in
/// the session loop, so it does nothing on a reader apart from quickly opening and invalidating a
/// context.
pub(crate) struct Engine<S: Service> {
    service: S,
    out: Out,
    names: Arc<Names>,
    /// The OTP bridge, only in the neutral mode.
    otp: Option<Arc<Bridge>>,
    contexts: HashMap<u32, ContextEntry<S::Ctx>>,
    cards: HashMap<u32, CardEntry>,
    next_id: u32,
    /// Cache of card data that the remote system asks for: the key is the card identifier and the
    /// entry name, the value is the freshness counter and the data.
    cache: HashMap<(Vec<u8>, String), (u32, Vec<u8>)>,
    unsupported_logged: u32,
    establish_failed_logged: bool,
    context_limit_logged: bool,
    card_limit_logged: bool,
    /// `DISCONNECT_WAIT`, longer in tests.
    disconnect_wait: Duration,
}

impl<S: Service> Engine<S> {
    /// `neutral_names` shows the readers to the server under neutral names (`Names`).
    pub(crate) fn new(service: S, answers: Sender<Answer>, neutral_names: bool) -> Self {
        Self {
            service,
            out: Out::new(answers),
            names: Arc::new(Names::new(neutral_names)),
            otp: None,
            contexts: HashMap::new(),
            cards: HashMap::new(),
            next_id: 0,
            cache: HashMap::new(),
            unsupported_logged: 0,
            establish_failed_logged: false,
            context_limit_logged: false,
            card_limit_logged: false,
            disconnect_wait: DISCONNECT_WAIT,
        }
    }

    /// Commands for the OTP application of a YubiKey go to `bridge` (`otp_bridge`).
    pub(crate) fn with_otp_bridge(mut self, bridge: Arc<Bridge>) -> Self {
        self.otp = Some(bridge);
        self
    }

    /// A new context or card identifier; never zero and never one in use.
    fn allocate(&mut self) -> u32 {
        loop {
            self.next_id = self.next_id.wrapping_add(1);
            let id = self.next_id;
            if id != 0 && !self.contexts.contains_key(&id) && !self.cards.contains_key(&id) {
                return id;
            }
        }
    }

    /// The server starts the channel anew, e.g. after it moved the connection to another session of
    /// the user: its contexts and cards no longer exist there, so nobody would release them, and a
    /// transaction left on a card would keep every other program away from it. Answers to the
    /// earlier calls are dropped, because the numbers of the calls start over.
    fn reset(&mut self) {
        self.out.stale.store(true, Ordering::Release);
        self.out = Out::new(self.out.answers.clone());
        self.cache.clear();
        let contexts = std::mem::take(&mut self.contexts);
        for entry in contexts.values() {
            entry.shared.release();
        }
        log_stuck(self.cards.values(), |entry| self.names.log.log(entry));
        let cards = self.live_cards();
        // Without the senders every thread ends its transaction and disconnects its card.
        self.cards.clear();
        if !contexts.is_empty() {
            self.names.log.log(format!(
                "the server started the channel anew; contexts released: {}, cards still \
                 connected: {cards}",
                contexts.len()
            ));
        }
    }

    fn reply(&self, req: Req, body: Body) {
        // No receiver means the end of the session.
        let _ = self.out.send(Reply { req, body });
    }

    fn send_to_context(&self, context: u32, job: CtxJob) {
        let reply = match self.contexts.get(&context) {
            Some(entry) => match entry.jobs.send(job) {
                Ok(()) => return,
                Err(failed) => failed.0.fail(E_INTERNAL),
            },
            None => job.fail(E_INVALID_HANDLE),
        };
        let _ = self.out.send(reply);
    }

    /// Waiting for a state change goes to the context's separate thread.
    fn send_to_waiter(&mut self, context: u32, job: CtxJob) {
        let reply = match self.contexts.get_mut(&context) {
            Some(entry) => {
                if entry.waits.is_none() {
                    entry.waits = spawn_context(&entry.shared, &self.out);
                }
                match &entry.waits {
                    Some(waits) => match waits.send(job) {
                        Ok(()) => return,
                        Err(failed) => failed.0.fail(E_INTERNAL),
                    },
                    None => job.fail(E_INTERNAL),
                }
            }
            None => job.fail(E_INVALID_HANDLE),
        };
        let _ = self.out.send(reply);
    }

    fn send_to_card(&self, handle: u32, job: CardJob) {
        let reply = match self.cards.get(&handle) {
            Some(entry) => match entry.jobs.send(job) {
                Ok(()) => return,
                Err(failed) => failed.0.fail(E_INVALID_HANDLE),
            },
            None => job.fail(E_INVALID_HANDLE),
        };
        let _ = self.out.send(reply);
    }

    /// Handles one call from the server; the response comes through the `Reply` channel, right away
    /// or later.
    pub(crate) fn handle(&mut self, req: Req, call: ScardCall) {
        match call {
            ScardCall::AccessStartedEventCall(_) => self.reply(req, Body::Long(OK)),
            ScardCall::EstablishContextCall(_) => self.establish(req),
            ScardCall::ContextCall(call) => self.context_call(req, call.context.value()),
            ScardCall::ListReadersCall(call) => {
                self.send_to_context(call.context.value(), CtxJob::ListReaders(req));
            }
            ScardCall::GetStatusChangeCall(call) => {
                if call.states.len() > MAX_READER_STATES
                    || call.states.iter().any(|s| s.reader.len() > MAX_READER_NAME)
                {
                    self.reply(req, Body::States(E_INVALID_PARAMETER, Vec::new()));
                    return;
                }
                let states = call
                    .states
                    .into_iter()
                    .map(|s| StateIo {
                        reader: s.reader,
                        current: s.common.current_state.bits(),
                        event: s.common.current_state.bits(),
                        atr: Vec::new(),
                    })
                    .collect();
                let context = call.context.value();
                let cancels = self
                    .contexts
                    .get(&context)
                    .map_or(0, |entry| entry.shared.cancels.load(Ordering::Acquire));
                self.send_to_waiter(
                    context,
                    CtxJob::StatusChange {
                        req,
                        timeout_ms: call.timeout,
                        states,
                        cancels,
                    },
                );
            }
            ScardCall::ConnectCall(call) => {
                self.connect(
                    req,
                    call.common.context.value(),
                    call.reader,
                    call.common.share_mode,
                    call.common.preferred_protocols.bits(),
                );
            }
            ScardCall::HCardAndDispositionCall(call) => {
                let handle = call.handle.value();
                match req.io_control_code {
                    ScardIoCtlCode::BeginTransaction => {
                        self.send_to_card(handle, CardJob::Begin(req))
                    }
                    ScardIoCtlCode::EndTransaction => {
                        self.send_to_card(handle, CardJob::End(req, call.disposition));
                    }
                    ScardIoCtlCode::Disconnect => {
                        self.send_to_card(handle, CardJob::Disconnect(req, call.disposition));
                        // The card thread will finish the disconnect; the handle ceases to exist
                        // right away.
                        self.cards.remove(&handle);
                    }
                    _ => self.reply(req, Body::Long(E_UNSUPPORTED_FEATURE)),
                }
            }
            ScardCall::TransmitCall(call) => {
                if call.send_buffer.len() > MAX_SEND {
                    self.reply(req, Body::Transmitted(E_INVALID_PARAMETER, Vec::new()));
                    return;
                }
                let wanted = usize::try_from(call.recv_length).unwrap_or(MAX_RECV);
                let max_recv = if wanted == 0 {
                    MAX_RECV
                } else {
                    wanted.min(MAX_RECV)
                };
                self.send_to_card(
                    call.handle.value(),
                    CardJob::Transmit(req, call.send_buffer, max_recv),
                );
            }
            ScardCall::StatusCall(call) => {
                self.send_to_card(call.handle.value(), CardJob::Status(req))
            }
            ScardCall::GetDeviceTypeIdCall(call) => {
                let body = if self.contexts.contains_key(&call.context.value()) {
                    Body::DeviceType(OK, READER_TYPE_USB)
                } else {
                    Body::DeviceType(E_INVALID_HANDLE, 0)
                };
                self.reply(req, body);
            }
            ScardCall::ReadCacheCall(call) => {
                let key = (call.common.card_uuid, call.lookup_name);
                let body = match self.cache.get(&key) {
                    _ if key.1.len() > MAX_CACHE_NAME => {
                        Body::Cache(E_INVALID_PARAMETER, Vec::new())
                    }
                    None => Body::Cache(W_CACHE_ITEM_NOT_FOUND, Vec::new()),
                    Some((freshness, _)) if *freshness != call.common.freshness_counter => {
                        Body::Cache(W_CACHE_ITEM_STALE, Vec::new())
                    }
                    Some((_, data)) => Body::Cache(OK, data.clone()),
                };
                self.reply(req, body);
            }
            ScardCall::WriteCacheCall(call) => {
                let key = (call.common.card_uuid, call.lookup_name);
                let code = if key.1.len() > MAX_CACHE_NAME {
                    E_INVALID_PARAMETER
                } else if call.common.data.len() > MAX_CACHE_ITEM {
                    W_CACHE_ITEM_TOO_BIG
                } else if self.cache.len() >= MAX_CACHE_ITEMS && !self.cache.contains_key(&key) {
                    E_NO_MEMORY
                } else {
                    self.cache
                        .insert(key, (call.common.freshness_counter, call.common.data));
                    OK
                };
                self.reply(req, Body::Long(code));
            }
            ScardCall::GetReaderIconCall(_) => self.reply(req, Body::Icon(E_UNSUPPORTED_FEATURE)),
            // Calls that the library decodes since version 0.9 and that we do not support.
            call @ (ScardCall::ListReaderGroupsCall(_)
            | ScardCall::LocateCardsCall(_)
            | ScardCall::LocateCardsByAtrCall(_)
            | ScardCall::ReconnectCall(_)
            | ScardCall::StateCall(_)
            | ScardCall::ControlCall(_)
            | ScardCall::GetAttribCall(_)
            | ScardCall::SetAttribCall(_)
            | ScardCall::GetTransmitCountCall(_)
            | ScardCall::ContextAndStringCall(_)
            | ScardCall::ContextAndTwoStringCall(_)
            | ScardCall::Unsupported) => {
                if self.unsupported_logged < MAX_UNSUPPORTED_LOGGED {
                    self.unsupported_logged += 1;
                    crate::log(format!("cards: unsupported call {:?}", req.io_control_code));
                }
                self.reply(req, Body::Unsupported(Box::new(call)));
            }
        }
    }

    /// Windows stops its card service when the last reader is pulled out, and every context from
    /// before is dead then. A program that finds its context invalid may open another one without
    /// releasing it, so in a long session the dead ones alone could take all the slots.
    fn drop_dead_contexts(&mut self) {
        let dead: Vec<u32> = self
            .contexts
            .iter()
            .filter(|(_, entry)| guard(|| entry.shared.ctx.is_valid()).is_err())
            .map(|(id, _)| *id)
            .collect();
        for id in &dead {
            self.release_context(*id);
        }
        if !dead.is_empty() {
            self.names.log.log(format!(
                "contexts that ended with the card service of this computer: {}",
                dead.len()
            ));
        }
    }

    fn establish(&mut self, req: Req) {
        if self.contexts.len() >= MAX_CONTEXTS {
            self.drop_dead_contexts();
        }
        if self.contexts.len() >= MAX_CONTEXTS {
            if !self.context_limit_logged {
                self.context_limit_logged = true;
                crate::log(format!(
                    "cards: {MAX_CONTEXTS} contexts open, the server did not release them; \
                     further ones refused (code {E_NO_MEMORY:#010x})"
                ));
            }
            self.reply(req, Body::Context(E_NO_MEMORY, 0));
            return;
        }
        let ctx = match guard(|| self.service.establish()) {
            Ok(ctx) => ctx,
            Err(code) => {
                if !self.establish_failed_logged {
                    self.establish_failed_logged = true;
                    crate::log(format!(
                        "cards: the card service of this computer refused (code {code:#010x})"
                    ));
                }
                self.reply(req, Body::Context(code, 0));
                return;
            }
        };
        let shared = Arc::new(Shared {
            ctx,
            names: Arc::clone(&self.names),
            otp: self.otp.clone(),
            released: AtomicBool::new(false),
            cancels: AtomicU64::new(0),
        });
        let Some(jobs) = spawn_context(&shared, &self.out) else {
            self.reply(req, Body::Context(E_INTERNAL, 0));
            return;
        };
        let id = self.allocate();
        self.contexts.insert(
            id,
            ContextEntry {
                shared,
                jobs,
                waits: None,
            },
        );
        self.reply(req, Body::Context(OK, id));
    }

    /// Releases a context with the cards connected in it; false when there is none.
    fn release_context(&mut self, context: u32) -> bool {
        let Some(entry) = self.contexts.remove(&context) else {
            return false;
        };
        entry.shared.release();
        log_stuck(
            self.cards.values().filter(|card| card.context == context),
            |entry| self.names.log.log(entry),
        );
        let before = self.live_cards();
        self.cards.retain(|_, card| card.context != context);
        let left = before - self.live_cards();
        if left > 0 {
            self.names.log.log(format!(
                "a context was released with cards still connected: {left}"
            ));
        }
        true
    }

    /// Releasing, checking and cancelling a context: the call code tells them apart.
    fn context_call(&mut self, req: Req, context: u32) {
        let code = match req.io_control_code {
            ScardIoCtlCode::ReleaseContext => {
                if self.release_context(context) {
                    OK
                } else {
                    E_INVALID_HANDLE
                }
            }
            ScardIoCtlCode::IsValidContext => match self.contexts.get(&context) {
                Some(entry) => code_of(guard(|| entry.shared.ctx.is_valid())),
                None => E_INVALID_HANDLE,
            },
            ScardIoCtlCode::Cancel => match self.contexts.get(&context) {
                Some(entry) => {
                    // First the counter: a wait that starts now sees it.
                    entry.shared.cancels.fetch_add(1, Ordering::AcqRel);
                    code_of(guard(|| entry.shared.ctx.cancel()))
                }
                None => E_INVALID_HANDLE,
            },
            _ => E_UNSUPPORTED_FEATURE,
        };
        self.reply(req, Body::Long(code));
    }

    fn connect(&mut self, req: Req, context: u32, reader: String, share_mode: u32, protocols: u32) {
        // Card handles whose thread has already ended free their slots.
        self.cards.retain(|_, card| card.thread.is_alive());
        if !self.contexts.contains_key(&context) {
            self.reply(req, Body::Connected(E_INVALID_HANDLE, context, 0, 0));
            return;
        }
        if reader.len() > MAX_READER_NAME {
            self.reply(req, Body::Connected(E_INVALID_PARAMETER, context, 0, 0));
            return;
        }
        if self.cards.len() >= MAX_CARDS {
            if !self.card_limit_logged {
                self.card_limit_logged = true;
                crate::log(format!(
                    "cards: {MAX_CARDS} cards connected, the server did not disconnect them; \
                     further connections refused (code {E_NO_MEMORY:#010x})"
                ));
            }
            self.reply(req, Body::Connected(E_NO_MEMORY, context, 0, 0));
            return;
        }
        let handle = self.allocate();
        let (jobs, jobs_rx) = channel();
        let thread = Arc::new(CardThread::new());
        self.cards.insert(
            handle,
            CardEntry {
                jobs,
                context,
                thread: Arc::clone(&thread),
            },
        );
        self.send_to_context(
            context,
            CtxJob::Connect {
                req,
                reader,
                share_mode,
                protocols,
                context,
                handle,
                jobs: jobs_rx,
                thread,
                open: self.cards.len(),
            },
        );
    }

    /// Cards whose thread still works (connected or finishing a call).
    fn live_cards(&self) -> usize {
        self.cards
            .values()
            .filter(|card| card.thread.is_alive())
            .count()
    }
}

/// Writes to the log the cards whose thread is still stuck in a step: they show only a number of
/// commands, or nothing, when the session ends first.
fn log_stuck<'a>(cards: impl Iterator<Item = &'a CardEntry>, log: impl Fn(String)) {
    for (step, took) in cards.filter_map(|card| card.thread.stuck()) {
        log(format!(
            "a card left by the server is still busy: {step}, for {} ms so far",
            took.as_millis()
        ));
    }
}

impl<S: Service> Drop for Engine<S> {
    /// At the end of the session: how many cards the server left connected (each card thread also
    /// writes its own entry). The process ends right after the session, and the card service resets
    /// a card whose program ended without disconnecting it, so the threads get a moment for that.
    fn drop(&mut self) {
        let left = self.live_cards();
        if left > 0 {
            crate::log(format!(
                "cards: the session ends with cards the server did not disconnect: {left}"
            ));
            log_stuck(self.cards.values(), |entry| {
                crate::log(format!("cards: {entry}"));
            });
        }
        // Without the senders every thread ends its transaction and disconnects its card.
        let threads: Vec<_> = self.cards.drain().map(|(_, card)| card.thread).collect();
        let deadline = Instant::now() + self.disconnect_wait;
        while threads.iter().any(|thread| thread.is_alive()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// What the channel needs from `Engine`, whatever its card service.
trait Calls: Send {
    fn handle(&mut self, req: Req, call: ScardCall);
    fn reset(&mut self);
}

impl<S: Service> Calls for Engine<S> {
    fn handle(&mut self, req: Req, call: ScardCall) {
        Engine::handle(self, req, call);
    }

    fn reset(&mut self) {
        Engine::reset(self);
    }
}

/// Backend of the `rdpdr` channel: passes card calls to `Engine`. We do not redirect drives.
pub(crate) struct Backend {
    engine: Box<dyn Calls>,
}

impl Backend {
    pub(crate) fn new<S: Service>(engine: Engine<S>) -> Self {
        Self {
            engine: Box::new(engine),
        }
    }
}

impl std::fmt::Debug for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("scard::Backend")
    }
}

ironrdp_core::impl_as_any!(Backend);

impl RdpdrBackend for Backend {
    /// A Server Announce Request: the first one of the session or a new start of the channel.
    fn reset(&mut self) -> PduResult<()> {
        self.engine.reset();
        Ok(())
    }

    fn handle_server_device_announce_response(
        &mut self,
        pdu: ServerDeviceAnnounceResponse,
    ) -> PduResult<()> {
        crate::log(format!(
            "cards: the server answered the reader announcement ({:?})",
            pdu.result_code
        ));
        Ok(())
    }

    fn handle_scard_call(&mut self, req: Req, call: ScardCall) -> PduResult<Vec<SvcMessage>> {
        // Responses go later through the `Reply` channel (card calls can be long), never right
        // away.
        self.engine.handle(req, call);
        Ok(Vec::new())
    }

    fn handle_drive_io_request(
        &mut self,
        _req: ServerDriveIoRequest,
    ) -> PduResult<Vec<SvcMessage>> {
        Ok(Vec::new())
    }
}

/// The identifier of the only device we announce: the card readers.
const DEVICE_ID: u32 = 1;

/// The answer to a call for our device that the library could not decode: without one the remote
/// program would wait for the call for good. `None` for any other message.
fn undecoded_call(payload: &[u8]) -> Option<SvcMessage> {
    let mut src = ReadCursor::new(payload);
    let header = SharedHeader::decode(&mut src).ok()?;
    if !matches!(header.packet_id, PacketId::CoreDeviceIoRequest) {
        return None;
    }
    let request = DeviceIoRequest::decode(&mut src).ok()?;
    (request.device_id == DEVICE_ID && request.major_function == MajorFunction::DeviceControl).then(
        || {
            SvcMessage::from(RdpdrPdu::DeviceControlResponse(
                DeviceControlResponse::with_raw_output(request, NtStatus::UNSUCCESSFUL, Vec::new()),
            ))
        },
    )
}

/// The library's `rdpdr` channel reporting one device to the server: card readers.
#[derive(Debug)]
pub(crate) struct Channel {
    rdpdr: Rdpdr,
    log: LogCap,
}

impl Channel {
    pub(crate) fn new(backend: Backend, computer_name: String) -> Self {
        Self {
            rdpdr: Rdpdr::new(Box::new(backend), computer_name).with_smartcard(DEVICE_ID),
            log: LogCap::new("cards", MAX_LOGGED),
        }
    }
}

ironrdp_core::impl_as_any!(Channel);

impl SvcProcessor for Channel {
    fn channel_name(&self) -> ChannelName {
        self.rdpdr.channel_name()
    }

    fn compression_condition(&self) -> CompressionCondition {
        self.rdpdr.compression_condition()
    }

    fn start(&mut self) -> PduResult<Vec<SvcMessage>> {
        self.rdpdr.start()
    }

    fn process(&mut self, payload: &[u8]) -> PduResult<Vec<SvcMessage>> {
        // A server message the library cannot decode does not end the whole session.
        Ok(self.rdpdr.process(payload).unwrap_or_else(|e| {
            self.log
                .log(format!("channel rdpdr skipped a server message: {e}"));
            undecoded_call(payload).into_iter().collect()
        }))
    }
}

impl SvcClientProcessor for Channel {}

#[cfg(test)]
mod tests {
    use std::sync::Condvar;
    use std::sync::mpsc::RecvTimeoutError;

    use ironrdp_rdpdr::pdu::efs::MinorFunction;
    use ironrdp_rdpdr::pdu::esc::{
        ConnectCall, ConnectCommon, ContextCall, EstablishContextCall, GetAttribCall,
        GetAttribReturn, GetDeviceTypeIdCall, GetStatusChangeCall, HCardAndDispositionCall,
        ListReadersCall, ReadCacheCall, ReadCacheCommon, ReaderState, SCardIORequest, Scope,
        StatusCall, TransmitCall, WriteCacheCall, WriteCacheCommon,
    };

    use super::*;
    use crate::otp_bridge::tests::{FakeKeys, YUBIKEY_ATR, keepassxc_challenge, select_otp};
    use crate::otp_hid::tests::{FakeKey, Touch};

    const WAIT: Duration = Duration::from_secs(5);
    const E_SERVICE_STOPPED: Code = 0x8010_001E;
    const YUBI: &str = "Yubico YubiKey OTP+FIDO+CCID 0";
    const ATR: [u8; 23] = YUBIKEY_ATR;

    /// Stand-in card service: records what happened to it and lets the wait be controlled.
    #[derive(Default)]
    struct World {
        readers: Vec<String>,
        events: Mutex<Vec<String>>,
        cancelled: Mutex<bool>,
        wake: Condvar,
        establish_error: Option<Code>,
        panic_on_list: bool,
        /// How many times the card service stopped; the contexts from before are dead.
        stops: AtomicU32,
        /// How long disconnecting a card takes.
        disconnect_time: Duration,
    }

    impl World {
        fn note(&self, event: impl Into<String>) {
            lock(&self.events).push(event.into());
        }

        fn events(&self) -> Vec<String> {
            lock(&self.events).clone()
        }
    }

    struct MockService(Arc<World>);
    struct MockCtx(Arc<World>, u32);
    struct MockCard(Arc<World>);
    struct MockTx<'a>(&'a MockCard);

    impl Service for MockService {
        type Ctx = MockCtx;
        fn establish(&self) -> Result<MockCtx, Code> {
            match self.0.establish_error {
                Some(code) => Err(code),
                None => Ok(MockCtx(
                    Arc::clone(&self.0),
                    self.0.stops.load(Ordering::Relaxed),
                )),
            }
        }
    }

    impl Ctx for MockCtx {
        type Card = MockCard;

        fn list_readers(&self) -> Result<Vec<String>, Code> {
            assert!(!self.0.panic_on_list, "stand-in: panic in the library");
            Ok(self.0.readers.clone())
        }

        fn status_change(&self, timeout_ms: u32, states: &mut [StateIo]) -> Result<(), Code> {
            for state in states.iter() {
                self.0.note(format!("wait {} {timeout_ms}", state.reader));
            }
            // The "unknown" state (zero) gets a response right away, as in the real service.
            if states.iter().any(|state| state.current == 0) {
                for state in states.iter_mut() {
                    state.event = 0x22;
                    state.atr = ATR.to_vec();
                }
                return Ok(());
            }
            let cancelled = lock(&self.0.cancelled);
            let (mut cancelled, _) = self
                .0
                .wake
                .wait_timeout_while(
                    cancelled,
                    Duration::from_millis(u64::from(timeout_ms)),
                    |c| !*c,
                )
                .unwrap_or_else(PoisonError::into_inner);
            if *cancelled {
                *cancelled = false;
                Err(E_CANCELLED)
            } else {
                Err(E_TIMEOUT)
            }
        }

        fn cancel(&self) -> Result<(), Code> {
            *lock(&self.0.cancelled) = true;
            self.0.wake.notify_all();
            Ok(())
        }

        fn is_valid(&self) -> Result<(), Code> {
            if self.0.stops.load(Ordering::Relaxed) == self.1 {
                Ok(())
            } else {
                Err(E_SERVICE_STOPPED)
            }
        }

        fn connect(
            &self,
            reader: &str,
            share_mode: u32,
            protocols: u32,
        ) -> Result<(MockCard, u32), Code> {
            self.0
                .note(format!("connect {reader} {share_mode} {protocols}"));
            if self.0.readers.iter().any(|name| name == reader) {
                Ok((MockCard(Arc::clone(&self.0)), 2))
            } else {
                Err(E_UNKNOWN_READER)
            }
        }
    }

    fn mock_transmit(world: &World, prefix: &str, send: &[u8], max_recv: usize) -> Vec<u8> {
        world.note(format!("{prefix}transmit {} {max_recv}", send.len()));
        let mut data: Vec<u8> = send.iter().rev().copied().collect();
        data.extend([0x90, 0x00]);
        data
    }

    fn mock_status(world: &World) -> CardInfo {
        CardInfo {
            readers: world.readers.clone(),
            state: 6,
            protocol: 2,
            atr: ATR.to_vec(),
        }
    }

    impl CardOps for MockCard {
        fn transmit(&self, send: &[u8], max_recv: usize) -> Result<Vec<u8>, Code> {
            Ok(mock_transmit(&self.0, "", send, max_recv))
        }
        fn status(&self) -> Result<CardInfo, Code> {
            Ok(mock_status(&self.0))
        }
    }

    impl CardOps for MockTx<'_> {
        fn transmit(&self, send: &[u8], max_recv: usize) -> Result<Vec<u8>, Code> {
            Ok(mock_transmit(&self.0.0, "tx ", send, max_recv))
        }
        fn status(&self) -> Result<CardInfo, Code> {
            Ok(mock_status(&self.0.0))
        }
    }

    impl CardDev for MockCard {
        type Tx<'a> = MockTx<'a>;
        fn begin(&mut self) -> Result<MockTx<'_>, Code> {
            self.0.note("begin");
            Ok(MockTx(self))
        }
        fn end(tx: MockTx<'_>, disposition: u32) -> Result<(), Code> {
            tx.0.0.note(format!("end {disposition}"));
            Ok(())
        }
        fn disconnect(self, disposition: u32) -> Result<(), Code> {
            std::thread::sleep(self.0.disconnect_time);
            self.0.note(format!("disconnect {disposition}"));
            Ok(())
        }
    }

    struct Rig {
        engine: Engine<MockService>,
        replies: Receiver<Answer>,
        world: Arc<World>,
        next: u32,
    }

    impl Rig {
        fn new(world: World, neutral: bool) -> Self {
            let world = Arc::new(world);
            let (tx, replies) = channel();
            Self {
                engine: Engine::new(MockService(Arc::clone(&world)), tx, neutral),
                replies,
                world,
                next: 0,
            }
        }

        /// A key in neutral mode with the OTP bridge to a stand-in HID interface.
        fn with_otp_bridge(key: Arc<Mutex<FakeKey>>) -> Self {
            let world = Arc::new(World {
                readers: vec![YUBI.to_owned()],
                ..World::default()
            });
            let (tx, replies) = channel();
            let bridge = Arc::new(Bridge::new(
                Box::new(FakeKeys::new(key)),
                crate::otp_bridge::tests::focused(),
            ));
            Self {
                engine: Engine::new(MockService(Arc::clone(&world)), tx, true)
                    .with_otp_bridge(bridge),
                replies,
                world,
                next: 0,
            }
        }

        fn with_key(neutral: bool) -> Self {
            Self::new(
                World {
                    readers: vec![YUBI.to_owned()],
                    ..World::default()
                },
                neutral,
            )
        }

        /// Sends a call and returns the number under which the response will come.
        fn send(&mut self, code: ScardIoCtlCode, call: ScardCall) -> u32 {
            self.next += 1;
            self.engine.handle(request(code, self.next), call);
            self.next
        }

        fn recv(&self) -> (u32, Body) {
            let reply = self.replies.recv_timeout(WAIT).expect("no response").reply;
            (reply.req.header.completion_id, reply.body)
        }

        fn call(&mut self, code: ScardIoCtlCode, call: ScardCall) -> Body {
            let id = self.send(code, call);
            let (got, body) = self.recv();
            assert_eq!(got, id, "a response to another call");
            body
        }

        fn establish(&mut self) -> u32 {
            let call = ScardCall::EstablishContextCall(EstablishContextCall { scope: Scope::User });
            match self.call(ScardIoCtlCode::EstablishContext, call) {
                Body::Context(OK, id) => id,
                other => panic!("context: {other:?}"),
            }
        }

        fn connect(&mut self, context: u32, reader: &str) -> Body {
            self.call(
                ScardIoCtlCode::ConnectA,
                ScardCall::ConnectCall(ConnectCall {
                    reader: reader.to_owned(),
                    common: ConnectCommon {
                        context: ScardContext::new(context),
                        share_mode: 2,
                        preferred_protocols: CardProtocol::from_bits_retain(3),
                    },
                }),
            )
        }

        fn connected(&mut self, context: u32, reader: &str) -> u32 {
            match self.connect(context, reader) {
                Body::Connected(OK, got_context, handle, 2) => {
                    assert_eq!(got_context, context);
                    handle
                }
                other => panic!("connection: {other:?}"),
            }
        }

        fn list(&mut self, context: u32) -> Body {
            self.call(ScardIoCtlCode::ListReadersA, list_call(context))
        }

        fn release(&mut self, context: u32) -> Body {
            self.call(ScardIoCtlCode::ReleaseContext, context_call(context))
        }

        fn wait_for_event(&self, event: &str) {
            let deadline = Instant::now() + WAIT;
            while !self.world.events().iter().any(|e| e == event) {
                assert!(Instant::now() < deadline, "no event {event}");
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    fn request(code: ScardIoCtlCode, id: u32) -> Req {
        DeviceControlRequest {
            header: DeviceIoRequest {
                device_id: DEVICE_ID,
                file_id: 1,
                completion_id: id,
                major_function: MajorFunction::DeviceControl,
                minor_function: MinorFunction::from(0),
            },
            output_buffer_length: 2048,
            input_buffer_length: 0,
            io_control_code: code,
        }
    }

    fn list_call(context: u32) -> ScardCall {
        ScardCall::ListReadersCall(ListReadersCall {
            context: ScardContext::new(context),
            groups_ptr_length: 0,
            groups_length: 0,
            groups_ptr: 0,
            groups: Vec::new(),
            readers_is_null: true,
            readers_size: 0,
        })
    }

    fn context_call(context: u32) -> ScardCall {
        ScardCall::ContextCall(ContextCall {
            context: ScardContext::new(context),
        })
    }

    fn card_call(context: u32, handle: u32, disposition: u32) -> ScardCall {
        ScardCall::HCardAndDispositionCall(HCardAndDispositionCall {
            handle: ScardHandle::new(ScardContext::new(context), handle),
            disposition,
        })
    }

    fn transmit_call(context: u32, handle: u32, send: Vec<u8>, recv_length: u32) -> ScardCall {
        ScardCall::TransmitCall(TransmitCall {
            handle: ScardHandle::new(ScardContext::new(context), handle),
            send_pci: SCardIORequest {
                protocol: CardProtocol::from_bits_retain(2),
                extra_bytes_length: 0,
                extra_bytes: Vec::new(),
            },
            send_length: u32::try_from(send.len()).unwrap(),
            send_buffer: send,
            recv_pci: None,
            recv_buffer_is_null: false,
            recv_length,
        })
    }

    fn status_call(context: u32, handle: u32) -> ScardCall {
        ScardCall::StatusCall(StatusCall {
            handle: ScardHandle::new(ScardContext::new(context), handle),
            reader_names_is_null: false,
            reader_length: 128,
            atr_length: 32,
        })
    }

    fn wait_call(context: u32, timeout: u32, reader: &str, current: u32) -> ScardCall {
        ScardCall::GetStatusChangeCall(GetStatusChangeCall {
            context: ScardContext::new(context),
            timeout,
            states_ptr_length: 1,
            states_ptr: 0,
            states_length: 1,
            states: vec![ReaderState {
                reader: reader.to_owned(),
                common: ReaderStateCommonCall {
                    current_state: CardStateFlags::from_bits_retain(current),
                    event_state: CardStateFlags::from_bits_retain(0),
                    atr_length: 0,
                    atr: [0; 36],
                },
            }],
        })
    }

    #[test]
    fn readers_keep_real_names_by_default() {
        let mut rig = Rig::with_key(false);
        let context = rig.establish();
        assert_eq!(rig.list(context), Body::Readers(OK, vec![YUBI.to_owned()]));
        let handle = rig.connected(context, YUBI);
        match rig.call(ScardIoCtlCode::StatusA, status_call(context, handle)) {
            Body::Status(OK, Some(info)) => {
                assert_eq!(info.readers, vec![YUBI.to_owned()]);
                assert_eq!((info.state, info.protocol, info.atr), (6, 2, ATR.to_vec()));
            }
            other => panic!("state: {other:?}"),
        }
        assert!(rig.world.events().contains(&format!("connect {YUBI} 2 3")));
    }

    #[test]
    fn neutral_names_hide_the_reader_name_in_both_directions() {
        let mut rig = Rig::with_key(true);
        let context = rig.establish();
        let neutral = "Smart Card Reader 1".to_owned();
        assert_eq!(rig.list(context), Body::Readers(OK, vec![neutral.clone()]));
        // The server connects by the neutral name, the card service gets the real one.
        let handle = rig.connected(context, &neutral);
        assert!(rig.world.events().contains(&format!("connect {YUBI} 2 3")));
        match rig.call(ScardIoCtlCode::StatusA, status_call(context, handle)) {
            Body::Status(OK, Some(info)) => assert_eq!(info.readers, vec![neutral.clone()]),
            other => panic!("state: {other:?}"),
        }
        // Waiting for a state change translates the name too, and a foreign name passes unchanged.
        let body = rig.call(
            ScardIoCtlCode::GetStatusChangeA,
            wait_call(context, 0, &neutral, 0),
        );
        match body {
            Body::States(OK, states) => {
                assert_eq!(
                    (states[0].event, states[0].atr.clone()),
                    (0x22, ATR.to_vec())
                );
            }
            other => panic!("states: {other:?}"),
        }
        assert!(rig.world.events().contains(&format!("wait {YUBI} 0")));
        let pnp = r"\\?PnP?\Notification";
        rig.call(
            ScardIoCtlCode::GetStatusChangeA,
            wait_call(context, 0, pnp, 0),
        );
        assert!(rig.world.events().contains(&format!("wait {pnp} 0")));
        // A neutral name outside the list points at no reader.
        assert_eq!(
            rig.connect(context, "Smart Card Reader 7"),
            Body::Connected(E_UNKNOWN_READER, context, 0, 0)
        );
    }

    #[test]
    fn names_are_stable_and_bounded() {
        let names = Names::new(true);
        assert_eq!(names.remote("b"), "Smart Card Reader 1");
        assert_eq!(names.remote("a"), "Smart Card Reader 2");
        assert_eq!(names.remote("b"), "Smart Card Reader 1");
        assert_eq!(names.local("Smart Card Reader 2"), "a");
        assert_eq!(names.local("Smart Card Reader 0"), "Smart Card Reader 0");
        assert_eq!(names.local("Smart Card Reader x"), "Smart Card Reader x");
        for i in 0..MAX_READERS {
            names.remote(&format!("r{i}"));
        }
        assert_eq!(names.remote("over limit"), "over limit");
        let plain = Names::new(false);
        assert_eq!(plain.remote(YUBI), YUBI);
        assert_eq!(plain.local("Smart Card Reader 1"), "Smart Card Reader 1");
    }

    #[test]
    fn otp_bridge_answers_the_otp_application_and_passes_the_rest() {
        let key = Arc::new(Mutex::new(FakeKey::new(None, Some(Touch::Never))));
        let mut rig = Rig::with_otp_bridge(Arc::clone(&key));
        let context = rig.establish();
        // Neutral names are given when the server lists the readers.
        rig.list(context);
        let handle = rig.connected(context, "Smart Card Reader 1");
        let transmit = |rig: &mut Rig, apdu: Vec<u8>| match rig.call(
            ScardIoCtlCode::Transmit,
            transmit_call(context, handle, apdu, 258),
        ) {
            Body::Transmitted(OK, data) => data,
            other => panic!("transmit: {other:?}"),
        };
        // Outside a transaction: the selection is answered with the status of the key.
        assert_eq!(
            transmit(&mut rig, select_otp()),
            [5, 4, 3, 7, 0x03, 0, 0x90, 0x00]
        );
        // Inside a transaction, as KeePassXC sends it: selection and challenge.
        assert_eq!(
            rig.call(
                ScardIoCtlCode::BeginTransaction,
                card_call(context, handle, 0)
            ),
            Body::Long(OK)
        );
        transmit(&mut rig, select_otp());
        let apdu = keepassxc_challenge(0x38, &[0x5A; 32]);
        let response = transmit(&mut rig, apdu.clone());
        assert_eq!(&response[..20], FakeKey::fake_hmac(0x38, &apdu[5..]));
        assert_eq!(&response[20..], [0x90, 0x00]);
        // Another application goes to the card.
        let piv = vec![0x00, 0xA4, 0x04, 0x00, 5, 0xA0, 0x00, 0x00, 0x03, 0x08];
        transmit(&mut rig, piv);
        assert_eq!(
            rig.call(
                ScardIoCtlCode::EndTransaction,
                card_call(context, handle, 0)
            ),
            Body::Long(OK)
        );
        let sent: Vec<String> = rig
            .world
            .events()
            .into_iter()
            .filter(|event| event.contains("transmit"))
            .collect();
        assert_eq!(sent, ["tx transmit 10 258"]);
        assert_eq!(key.lock().unwrap().frames, [0x38]);
    }

    #[test]
    fn card_commands_and_transactions_go_in_order() {
        let mut rig = Rig::with_key(false);
        let context = rig.establish();
        let handle = rig.connected(context, YUBI);
        assert_eq!(
            rig.call(
                ScardIoCtlCode::Transmit,
                transmit_call(context, handle, vec![1, 2, 3], 0)
            ),
            Body::Transmitted(OK, vec![3, 2, 1, 0x90, 0x00])
        );
        // An end without a begin does not reach the card.
        assert_eq!(
            rig.call(
                ScardIoCtlCode::EndTransaction,
                card_call(context, handle, 0)
            ),
            Body::Long(E_NOT_TRANSACTED)
        );
        for code in [
            ScardIoCtlCode::BeginTransaction,
            ScardIoCtlCode::BeginTransaction,
        ] {
            assert_eq!(
                rig.call(code, card_call(context, handle, 0)),
                Body::Long(OK)
            );
        }
        assert_eq!(
            rig.call(
                ScardIoCtlCode::Transmit,
                transmit_call(context, handle, vec![9; 70], 22)
            ),
            Body::Transmitted(OK, {
                let mut data = vec![9; 70];
                data.extend([0x90, 0x00]);
                data
            })
        );
        assert!(matches!(
            rig.call(ScardIoCtlCode::StatusW, status_call(context, handle)),
            Body::Status(OK, Some(_))
        ));
        // Two ends: the first closes the nested begin, the second the real transaction.
        for _ in 0..2 {
            assert_eq!(
                rig.call(
                    ScardIoCtlCode::EndTransaction,
                    card_call(context, handle, 1)
                ),
                Body::Long(OK)
            );
        }
        assert_eq!(
            rig.call(ScardIoCtlCode::Disconnect, card_call(context, handle, 0)),
            Body::Long(OK)
        );
        let events = rig.world.events();
        assert_eq!(
            events[1..],
            [
                format!("transmit 3 {MAX_RECV}"),
                "begin".to_owned(),
                "tx transmit 70 22".to_owned(),
                "end 1".to_owned(),
                "disconnect 0".to_owned(),
            ]
        );
        // After the disconnect the handle does not exist.
        assert_eq!(
            rig.call(
                ScardIoCtlCode::Transmit,
                transmit_call(context, handle, vec![0], 0)
            ),
            Body::Transmitted(E_INVALID_HANDLE, Vec::new())
        );
    }

    #[test]
    fn disconnect_inside_transaction_ends_it_first() {
        let mut rig = Rig::with_key(false);
        let context = rig.establish();
        let handle = rig.connected(context, YUBI);
        rig.call(
            ScardIoCtlCode::BeginTransaction,
            card_call(context, handle, 0),
        );
        assert_eq!(
            rig.call(ScardIoCtlCode::Disconnect, card_call(context, handle, 1)),
            Body::Long(OK)
        );
        assert_eq!(rig.world.events()[1..], ["begin", "end 0", "disconnect 1"]);
    }

    #[test]
    fn waiting_does_not_block_connect_and_cancel_ends_it() {
        let mut rig = Rig::with_key(false);
        let context = rig.establish();
        // An input state other than zero: the stand-in waits until cancelled.
        let waiting = rig.send(
            ScardIoCtlCode::GetStatusChangeA,
            wait_call(context, INFINITE, YUBI, 0x10),
        );
        rig.wait_for_event(&format!("wait {YUBI} {WAIT_SLICE_MS}"));
        // During the wait the same context connects to the card and lists the readers.
        let handle = rig.connected(context, YUBI);
        assert_eq!(rig.list(context), Body::Readers(OK, vec![YUBI.to_owned()]));
        // The cancellation wakes the waiting thread before the session loop sends its own response,
        // so both responses come in any order; the server tells them apart by number anyway.
        let cancel = rig.send(ScardIoCtlCode::Cancel, context_call(context));
        let mut seen = Vec::new();
        for _ in 0..2 {
            let (id, body) = rig.recv();
            seen.push(id);
            if id == waiting {
                assert!(matches!(body, Body::States(E_CANCELLED, states) if states.len() == 1));
            } else {
                assert_eq!(body, Body::Long(OK));
            }
        }
        seen.sort_unstable();
        assert_eq!(seen, [waiting, cancel]);
        assert_eq!(
            rig.call(ScardIoCtlCode::Disconnect, card_call(context, handle, 0)),
            Body::Long(OK)
        );
    }

    #[test]
    fn finite_wait_times_out_after_the_requested_time() {
        let mut rig = Rig::with_key(false);
        let context = rig.establish();
        let started = Instant::now();
        let body = rig.call(
            ScardIoCtlCode::GetStatusChangeW,
            wait_call(context, 60, YUBI, 0x10),
        );
        assert!(matches!(body, Body::States(E_TIMEOUT, _)));
        assert!(started.elapsed() >= Duration::from_millis(60));
        // The time asked of the system, not the time that passed: a loaded machine may be late.
        let prefix = format!("wait {YUBI} ");
        let events = rig.world.events();
        let waits: Vec<u32> = events
            .iter()
            .filter_map(|e| e.strip_prefix(&prefix)?.parse().ok())
            .collect();
        assert!(
            !waits.is_empty() && waits.iter().all(|&ms| ms <= 60),
            "{events:?}"
        );
    }

    #[test]
    fn release_ends_waiting_and_leaves_abandoned_cards_alone() {
        let mut rig = Rig::with_key(false);
        let context = rig.establish();
        let handle = rig.connected(context, YUBI);
        rig.call(
            ScardIoCtlCode::BeginTransaction,
            card_call(context, handle, 0),
        );
        let waiting = rig.send(
            ScardIoCtlCode::GetStatusChangeA,
            wait_call(context, INFINITE, YUBI, 0x10),
        );
        rig.wait_for_event(&format!("wait {YUBI} {WAIT_SLICE_MS}"));
        let released = rig.send(ScardIoCtlCode::ReleaseContext, context_call(context));
        let mut seen = Vec::new();
        for _ in 0..2 {
            let (id, body) = rig.recv();
            seen.push(id);
            if id == waiting {
                assert!(matches!(body, Body::States(E_CANCELLED, _)));
            } else {
                assert_eq!(body, Body::Long(OK));
            }
        }
        seen.sort_unstable();
        assert_eq!(seen, [waiting, released]);
        // An abandoned card ends the transaction and disconnects without a reset.
        rig.wait_for_event("disconnect 0");
        let events = rig.world.events();
        assert!(events.contains(&"end 0".to_owned()), "{events:?}");
        // The context and the card ceased to exist.
        assert_eq!(rig.release(context), Body::Long(E_INVALID_HANDLE));
        assert_eq!(
            rig.list(context),
            Body::Readers(E_INVALID_HANDLE, Vec::new())
        );
        assert_eq!(
            rig.call(ScardIoCtlCode::StatusA, status_call(context, handle)),
            Body::Status(E_INVALID_HANDLE, None)
        );
    }

    /// Log entries written on this thread (the engine runs on the test thread; card threads write
    /// their own entries elsewhere).
    fn logs() -> Vec<String> {
        crate::EMITTED
            .with(|e| std::mem::take(&mut *e.borrow_mut()))
            .into_iter()
            .filter_map(|event| match event {
                rdp_proto::FromWorker::Log { message } => Some(message),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn cards_left_connected_go_to_the_log() {
        let mut rig = Rig::with_key(false);
        let context = rig.establish();
        let kept = rig.connected(context, YUBI);
        let disconnected = rig.connected(context, YUBI);
        rig.connected(context, YUBI);
        assert_eq!(
            rig.call(
                ScardIoCtlCode::Disconnect,
                card_call(context, disconnected, 0)
            ),
            Body::Long(OK)
        );
        let other = rig.establish();
        rig.connected(other, YUBI);
        logs();
        assert_eq!(rig.release(context), Body::Long(OK));
        assert!(
            logs().contains(
                &"cards: a context was released with cards still connected: 2".to_owned()
            )
        );
        // The card of the released context no longer exists.
        assert_eq!(
            rig.call(ScardIoCtlCode::StatusA, status_call(context, kept)),
            Body::Status(E_INVALID_HANDLE, None)
        );
        // At the end of the session the card of the other context is still connected.
        drop(rig);
        assert!(logs().contains(
            &"cards: the session ends with cards the server did not disconnect: 1".to_owned()
        ));
    }

    #[test]
    fn a_card_stuck_in_a_step_goes_to_the_log_at_the_end() {
        let mut rig = Rig::with_key(false);
        let context = rig.establish();
        let handle = rig.connected(context, YUBI);
        let ago = Instant::now().checked_sub(SLOW_CARD_STEP).unwrap();
        *lock(&rig.engine.cards[&handle].thread.step) = Some((STEP_TRANSACTION, ago));
        logs();
        drop(rig);
        assert!(logs().iter().any(|entry| entry.starts_with(
            "cards: a card left by the server is still busy: waiting for the transaction of the \
             card, for 2"
        )));
    }

    #[test]
    fn slow_steps_are_logged_up_to_a_limit() {
        let names = Names::new(true);
        logs();
        names.log_slow(STEP_COMMAND, Duration::from_millis(500));
        assert!(logs().is_empty());
        for _ in 0..MAX_SLOW_LOGGED + 5 {
            names.log_slow(STEP_COMMAND, Duration::from_millis(2500));
        }
        let entries = logs();
        assert_eq!(entries.len(), MAX_SLOW_LOGGED as usize);
        assert_eq!(
            entries[0],
            "cards: slow: a command of the card took 2500 ms"
        );
    }

    #[test]
    fn unknown_ids_and_oversized_requests_get_error_codes() {
        let mut rig = Rig::with_key(false);
        assert_eq!(rig.list(77), Body::Readers(E_INVALID_HANDLE, Vec::new()));
        assert_eq!(
            rig.connect(77, YUBI),
            Body::Connected(E_INVALID_HANDLE, 77, 0, 0)
        );
        assert_eq!(
            rig.call(ScardIoCtlCode::GetStatusChangeA, wait_call(77, 0, YUBI, 0)),
            Body::States(
                E_INVALID_HANDLE,
                vec![StateIo {
                    reader: YUBI.to_owned(),
                    current: 0,
                    event: 0,
                    atr: Vec::new()
                }]
            )
        );
        for code in [ScardIoCtlCode::IsValidContext, ScardIoCtlCode::Cancel] {
            assert_eq!(
                rig.call(code, context_call(77)),
                Body::Long(E_INVALID_HANDLE)
            );
        }
        assert_eq!(
            rig.call(ScardIoCtlCode::BeginTransaction, card_call(1, 77, 0)),
            Body::Long(E_INVALID_HANDLE)
        );
        let context = rig.establish();
        assert_eq!(
            rig.call(ScardIoCtlCode::IsValidContext, context_call(context)),
            Body::Long(OK)
        );
        assert_eq!(
            rig.connect(context, "no such reader"),
            Body::Connected(E_UNKNOWN_READER, context, 0, 0)
        );
        let handle = rig.connected(context, YUBI);
        assert_eq!(
            rig.call(
                ScardIoCtlCode::Transmit,
                transmit_call(context, handle, vec![0; MAX_SEND + 1], 0)
            ),
            Body::Transmitted(E_INVALID_PARAMETER, Vec::new())
        );
        let mut many = wait_call(context, 0, YUBI, 0);
        if let ScardCall::GetStatusChangeCall(call) = &mut many {
            let state = call.states[0].clone();
            call.states = vec![state; MAX_READER_STATES + 1];
        }
        assert_eq!(
            rig.call(ScardIoCtlCode::GetStatusChangeA, many),
            Body::States(E_INVALID_PARAMETER, Vec::new())
        );
        // Reader names longer than any real one.
        let long = "R".repeat(MAX_READER_NAME + 1);
        assert_eq!(
            rig.connect(context, &long),
            Body::Connected(E_INVALID_PARAMETER, context, 0, 0)
        );
        assert_eq!(
            rig.call(
                ScardIoCtlCode::GetStatusChangeA,
                wait_call(context, 0, &long, 0)
            ),
            Body::States(E_INVALID_PARAMETER, Vec::new())
        );
        assert_eq!(
            rig.call(ScardIoCtlCode::GetAttrib, ScardCall::Unsupported),
            Body::Unsupported(Box::new(ScardCall::Unsupported))
        );
        assert_eq!(
            rig.call(
                ScardIoCtlCode::GetDeviceTypeId,
                ScardCall::GetDeviceTypeIdCall(GetDeviceTypeIdCall {
                    context: ScardContext::new(context),
                    reader_ptr: 0,
                    reader_name: YUBI.to_owned(),
                })
            ),
            Body::DeviceType(OK, READER_TYPE_USB)
        );
    }

    #[test]
    fn limits_on_contexts_and_cards() {
        let mut rig = Rig::with_key(false);
        let contexts: Vec<u32> = (0..MAX_CONTEXTS).map(|_| rig.establish()).collect();
        let call = ScardCall::EstablishContextCall(EstablishContextCall { scope: Scope::User });
        assert_eq!(
            rig.call(ScardIoCtlCode::EstablishContext, call),
            Body::Context(E_NO_MEMORY, 0)
        );
        let context = contexts[0];
        let cards: Vec<u32> = (0..MAX_CARDS)
            .map(|_| rig.connected(context, YUBI))
            .collect();
        logs();
        assert_eq!(
            rig.connect(context, YUBI),
            Body::Connected(E_NO_MEMORY, context, 0, 0)
        );
        assert_eq!(
            rig.connect(context, YUBI),
            Body::Connected(E_NO_MEMORY, context, 0, 0)
        );
        // The limit goes to the log once, not on every refused connection.
        let limit: Vec<String> = logs()
            .into_iter()
            .filter(|line| line.contains("further connections refused"))
            .collect();
        assert_eq!(limit.len(), 1, "{limit:?}");
        // A disconnected card frees its slot.
        rig.call(ScardIoCtlCode::Disconnect, card_call(context, cards[0], 0));
        rig.connected(context, YUBI);
        // Identifiers do not repeat.
        let mut ids: Vec<u32> = contexts.iter().chain(&cards).copied().collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), MAX_CONTEXTS + MAX_CARDS);
        assert!(!ids.contains(&0));
    }

    #[test]
    fn contexts_that_ended_with_the_card_service_free_their_slots() {
        logs();
        let mut rig = Rig::with_key(false);
        // The key is pulled out and put back again and again, and a program opens a new context
        // each time without releasing the dead one.
        for _ in 0..MAX_CONTEXTS * 3 {
            let context = rig.establish();
            rig.connected(context, YUBI);
            rig.world.stops.fetch_add(1, Ordering::Relaxed);
        }
        assert!(rig.engine.contexts.len() <= MAX_CONTEXTS);
        assert_eq!(rig.engine.cards.len(), rig.engine.contexts.len());

        // Contexts that work are never taken away; the limit goes to the log once.
        let alive: Vec<u32> = std::iter::repeat_with(|| {
            let call = ScardCall::EstablishContextCall(EstablishContextCall { scope: Scope::User });
            rig.call(ScardIoCtlCode::EstablishContext, call)
        })
        .take(MAX_CONTEXTS + 2)
        .filter_map(|body| match body {
            Body::Context(OK, id) => Some(id),
            _ => None,
        })
        .collect();
        assert_eq!(alive.len(), MAX_CONTEXTS);
        for id in alive {
            assert_eq!(
                rig.call(ScardIoCtlCode::IsValidContext, context_call(id)),
                Body::Long(OK)
            );
        }
        let limit = |entry: &&String| entry.contains("contexts open");
        assert_eq!(logs().iter().filter(limit).count(), 1);
    }

    #[test]
    fn service_errors_and_panics_become_codes() {
        let mut refused = Rig::new(
            World {
                establish_error: Some(0x8010_001D),
                ..World::default()
            },
            false,
        );
        let call = ScardCall::EstablishContextCall(EstablishContextCall { scope: Scope::User });
        assert_eq!(
            refused.call(ScardIoCtlCode::EstablishContext, call),
            Body::Context(0x8010_001D, 0)
        );
        let mut panicking = Rig::new(
            World {
                panic_on_list: true,
                ..World::default()
            },
            false,
        );
        let context = panicking.establish();
        assert_eq!(
            panicking.list(context),
            Body::Readers(E_INTERNAL, Vec::new())
        );
        // The context thread survived a panic and keeps answering.
        assert_eq!(
            panicking.list(context),
            Body::Readers(E_INTERNAL, Vec::new())
        );
    }

    #[test]
    fn cache_keeps_items_per_card_with_freshness() {
        let mut rig = Rig::with_key(false);
        let context = rig.establish();
        let read = |name: &str, freshness: u32| {
            ScardCall::ReadCacheCall(ReadCacheCall {
                lookup_name: name.to_owned(),
                common: ReadCacheCommon {
                    context: ScardContext::new(context),
                    card_uuid: vec![7; 16],
                    freshness_counter: freshness,
                    data_is_null: false,
                    data_len: 0,
                },
            })
        };
        let write = |name: &str, freshness: u32, data: Vec<u8>| {
            ScardCall::WriteCacheCall(WriteCacheCall {
                lookup_name: name.to_owned(),
                common: WriteCacheCommon {
                    context: ScardContext::new(context),
                    card_uuid: vec![7; 16],
                    freshness_counter: freshness,
                    data,
                },
            })
        };
        assert_eq!(
            rig.call(ScardIoCtlCode::ReadCacheW, read("a", 1)),
            Body::Cache(W_CACHE_ITEM_NOT_FOUND, Vec::new())
        );
        assert_eq!(
            rig.call(ScardIoCtlCode::WriteCacheW, write("a", 1, vec![1, 2])),
            Body::Long(OK)
        );
        assert_eq!(
            rig.call(ScardIoCtlCode::ReadCacheW, read("a", 1)),
            Body::Cache(OK, vec![1, 2])
        );
        assert_eq!(
            rig.call(ScardIoCtlCode::ReadCacheW, read("a", 2)),
            Body::Cache(W_CACHE_ITEM_STALE, Vec::new())
        );
        assert_eq!(
            rig.call(
                ScardIoCtlCode::WriteCacheW,
                write("b", 1, vec![0; MAX_CACHE_ITEM + 1])
            ),
            Body::Long(W_CACHE_ITEM_TOO_BIG)
        );
        let long = "n".repeat(MAX_CACHE_NAME + 1);
        assert_eq!(
            rig.call(ScardIoCtlCode::WriteCacheW, write(&long, 1, vec![1])),
            Body::Long(E_INVALID_PARAMETER)
        );
        assert_eq!(
            rig.call(ScardIoCtlCode::ReadCacheW, read(&long, 1)),
            Body::Cache(E_INVALID_PARAMETER, Vec::new())
        );
    }

    #[test]
    fn return_codes_round_trip_and_unknown_is_internal_error() {
        for code in [
            OK,
            E_INTERNAL,
            E_CANCELLED,
            E_INVALID_HANDLE,
            E_INVALID_PARAMETER,
            E_NO_MEMORY,
            E_UNKNOWN_READER,
            E_TIMEOUT,
            E_PROTO_MISMATCH,
            E_NOT_TRANSACTED,
            E_UNSUPPORTED_FEATURE,
            W_CACHE_ITEM_NOT_FOUND,
            W_CACHE_ITEM_STALE,
            W_CACHE_ITEM_TOO_BIG,
            0x8010_002E,
            0x8010_0069,
        ] {
            assert_eq!(u32::from(return_code(code)), code, "{code:#010x}");
        }
        assert_eq!(return_code(0x1234_5678), ReturnCode::InternalError);
    }

    #[test]
    fn ansi_reader_list_is_one_byte_per_character() {
        let pdu = rpce::Pdu(ReadersAnsi {
            code: ReturnCode::Success,
            readers: vec!["Ab".to_owned(), "C".to_owned()],
        });
        let bytes = ironrdp_core::encode_vec(&pdu).unwrap();
        // 16 bytes of RPCE headers, then the code, the length, the pointer, the length and the
        // names with zeros.
        assert_eq!(bytes.len() % 8, 0);
        assert_eq!(
            bytes[16..34],
            [
                0, 0, 0, 0, // return code
                6, 0, 0, 0, // cBytes
                0, 0, 2, 0, // pointer
                6, 0, 0, 0, // number of elements
                b'A', b'b',
            ]
        );
        assert_eq!(bytes[34..38], [0, b'C', 0, 0]);
    }

    #[test]
    fn every_reply_shape_encodes() {
        let mut rig = Rig::with_key(false);
        let context = rig.establish();
        let handle = rig.connected(context, YUBI);
        let calls = vec![
            (ScardIoCtlCode::ListReadersA, list_call(context)),
            (ScardIoCtlCode::ListReadersW, list_call(context)),
            (
                ScardIoCtlCode::GetStatusChangeA,
                wait_call(context, 0, YUBI, 0),
            ),
            (
                ScardIoCtlCode::Transmit,
                transmit_call(context, handle, vec![1], 0),
            ),
            (ScardIoCtlCode::StatusA, status_call(context, handle)),
            (ScardIoCtlCode::StatusW, status_call(context, handle)),
            (ScardIoCtlCode::IsValidContext, context_call(context)),
            (ScardIoCtlCode::Disconnect, card_call(context, handle, 0)),
        ];
        for (code, call) in calls {
            let id = rig.send(code, call);
            let reply = rig.replies.recv_timeout(WAIT).expect("no response").reply;
            assert_eq!(reply.req.header.completion_id, id);
            // The encoding must not fall over on any response shape.
            let _message = encode(reply);
        }
        assert!(matches!(
            rig.replies.recv_timeout(Duration::from_millis(50)),
            Err(RecvTimeoutError::Timeout)
        ));
    }

    #[test]
    fn undecodable_server_messages_do_not_end_the_session() {
        let (tx, _replies) = channel();
        let engine = Engine::new(MockService(Arc::new(World::default())), tx, false);
        let mut channel = Channel::new(Backend::new(engine), "test".to_owned());
        assert_eq!(channel.channel_name().as_str(), Some("rdpdr"));
        assert!(channel.process(&[0xff; 3]).unwrap().is_empty());

        let call = |device: u32, code: u32, input: &[u8]| {
            let words = [
                device,
                1,
                77,
                0x0E,
                0,
                2048,
                u32::try_from(input.len()).unwrap(),
            ];
            let mut bytes = vec![0x72, 0x44, 0x52, 0x49];
            for word in words.into_iter().chain([code]) {
                bytes.extend_from_slice(&word.to_le_bytes());
            }
            bytes.extend_from_slice(&[0; 20]);
            bytes.extend_from_slice(input);
            bytes
        };
        // A code outside the protocol and a damaged call to connect: both end with an error, so
        // that the remote program does not wait for them.
        for (code, input) in [(0x0009_FFFC, &[][..]), (0x0009_00B0, &[1, 2, 3][..])] {
            let answer = channel.process(&call(DEVICE_ID, code, input)).unwrap();
            let [answer] = answer.as_slice() else {
                panic!("no answer to {code:#x}");
            };
            assert_eq!(
                answer.encode_unframed_pdu().unwrap(),
                [
                    0x72, 0x44, 0x43, 0x49, 1, 0, 0, 0, 77, 0, 0, 0, 0x01, 0, 0, 0xC0, 0, 0, 0, 0
                ]
            );
        }
        // A device we did not announce gets nothing.
        assert!(
            channel
                .process(&call(2, 0x0009_FFFC, &[]))
                .unwrap()
                .is_empty()
        );
    }

    /// [MS-RDPEFS] 2.2.2.2: the server announces itself, version 1.12, with the given client.
    fn server_announce(client: u32) -> Vec<u8> {
        let mut bytes = vec![0x72, 0x44, 0x6E, 0x49, 1, 0, 0x0C, 0];
        bytes.extend(client.to_le_bytes());
        bytes
    }

    #[test]
    fn a_channel_started_anew_lets_go_of_the_cards_and_drops_old_answers() {
        let mut rig = Rig::with_key(false);
        let context = rig.establish();
        let card = rig.connected(context, YUBI);
        assert_eq!(
            rig.call(
                ScardIoCtlCode::BeginTransaction,
                card_call(context, card, LEAVE_CARD)
            ),
            Body::Long(OK)
        );
        // A program that waits for a key without end, and an answer the session loop did not take
        // yet.
        rig.send(
            ScardIoCtlCode::GetStatusChangeW,
            wait_call(context, INFINITE, YUBI, 0x22),
        );
        rig.wait_for_event(&format!("wait {YUBI} {WAIT_SLICE_MS}"));
        let waiting = rig.send(ScardIoCtlCode::IsValidContext, context_call(context));

        let Rig {
            engine,
            replies,
            world,
            ..
        } = rig;
        let mut channel = Channel::new(Backend::new(engine), "test".to_owned());
        assert_eq!(channel.process(&server_announce(7)).unwrap().len(), 2);

        // The transaction ends and the card is free for other programs.
        let deadline = Instant::now() + WAIT;
        while world.events().last().map(String::as_str) != Some("disconnect 0") {
            assert!(Instant::now() < deadline, "{:?}", world.events());
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(world.events().contains(&"end 0".to_owned()));
        // The answer from before does not go to the server, and the wait gives none.
        let old = replies.recv_timeout(WAIT).expect("the queued answer");
        assert_eq!(old.reply.req.header.completion_id, waiting);
        assert!(old.into_message().is_none());
        assert!(
            replies.recv_timeout(Duration::from_millis(1500)).is_err(),
            "an answer to a call of the earlier start"
        );
    }

    #[test]
    fn calls_work_after_a_new_start_of_the_channel() {
        let mut rig = Rig::with_key(true);
        let old = rig.establish();
        // The number of the reader comes from the list.
        rig.list(old);
        rig.connected(old, "Smart Card Reader 1");
        rig.engine.reset();
        assert_eq!(rig.list(old), Body::Readers(E_INVALID_HANDLE, Vec::new()));
        let context = rig.establish();
        assert_eq!(
            rig.list(context),
            Body::Readers(OK, vec!["Smart Card Reader 1".to_owned()])
        );
        rig.connected(context, "Smart Card Reader 1");
        rig.send(ScardIoCtlCode::IsValidContext, context_call(context));
        let answer = rig.replies.recv_timeout(WAIT).expect("no response");
        assert!(answer.into_message().is_some());
    }

    /// Like WinSCard: a cancellation ends only a wait in progress.
    #[derive(Default)]
    struct StrictWait {
        waiting: u32,
        cancels: u64,
    }
    struct StrictService;
    struct StrictCtx(Mutex<StrictWait>, Condvar);

    impl Service for StrictService {
        type Ctx = StrictCtx;
        fn establish(&self) -> Result<StrictCtx, Code> {
            Ok(StrictCtx(Mutex::default(), Condvar::new()))
        }
    }

    impl Ctx for StrictCtx {
        type Card = MockCard;
        fn list_readers(&self) -> Result<Vec<String>, Code> {
            Ok(Vec::new())
        }
        fn status_change(&self, timeout_ms: u32, _states: &mut [StateIo]) -> Result<(), Code> {
            let mut wait = lock(&self.0);
            wait.waiting += 1;
            let before = wait.cancels;
            let time = Duration::from_millis(timeout_ms.into());
            let (mut wait, _) = self
                .1
                .wait_timeout_while(wait, time, |wait| wait.cancels == before)
                .unwrap();
            wait.waiting -= 1;
            Err(if wait.cancels == before {
                E_TIMEOUT
            } else {
                E_CANCELLED
            })
        }
        fn cancel(&self) -> Result<(), Code> {
            let mut wait = lock(&self.0);
            if wait.waiting > 0 {
                wait.cancels += 1;
            }
            self.1.notify_all();
            Ok(())
        }
        fn is_valid(&self) -> Result<(), Code> {
            Ok(())
        }
        fn connect(&self, _: &str, _: u32, _: u32) -> Result<(MockCard, u32), Code> {
            Err(E_UNKNOWN_READER)
        }
    }

    #[test]
    fn a_cancellation_right_after_the_wait_is_not_lost() {
        let (tx, replies) = channel();
        let mut engine = Engine::new(StrictService, tx, false);
        engine.handle(
            request(ScardIoCtlCode::EstablishContext, 1),
            ScardCall::EstablishContextCall(EstablishContextCall { scope: Scope::User }),
        );
        let Body::Context(OK, context) = replies.recv_timeout(WAIT).unwrap().reply.body else {
            panic!("no context");
        };
        let mut wait = |id, timeout| {
            engine.handle(
                request(ScardIoCtlCode::GetStatusChangeA, id),
                wait_call(context, timeout, YUBI, 0x10),
            );
            id
        };
        // The second wait is still in the queue behind the first one.
        let (first, second) = (wait(2, INFINITE), wait(3, INFINITE));
        engine.handle(request(ScardIoCtlCode::Cancel, 4), context_call(context));
        let mut codes: Vec<_> = (0..3)
            .map(|_| {
                let reply = replies.recv_timeout(WAIT).expect("the wait goes on").reply;
                let code = match reply.body {
                    Body::Long(code) | Body::States(code, _) => code,
                    other => panic!("{other:?}"),
                };
                (reply.req.header.completion_id, code)
            })
            .collect();
        codes.sort_unstable();
        assert_eq!(
            codes,
            [(first, E_CANCELLED), (second, E_CANCELLED), (4, OK)]
        );
        // A wait after the cancellation is a new one.
        engine.handle(
            request(ScardIoCtlCode::GetStatusChangeA, 5),
            wait_call(context, 20, YUBI, 0x10),
        );
        assert!(matches!(
            replies.recv_timeout(WAIT).unwrap().reply.body,
            Body::States(E_TIMEOUT, _)
        ));
    }

    #[test]
    fn an_unsupported_call_is_answered_in_its_own_shape() {
        let mut rig = Rig::with_key(false);
        let context = rig.establish();
        let handle = rig.connected(context, YUBI);
        let call = ScardCall::GetAttribCall(GetAttribCall {
            handle: ScardHandle::new(ScardContext::new(context), handle),
            attr_id: 0x0009_0303,
            attr_is_null: false,
            attr_length: 32,
        });
        let id = rig.send(ScardIoCtlCode::GetAttrib, call);
        let answer = encode(rig.replies.recv_timeout(WAIT).unwrap().reply);
        let expected =
            SvcMessage::from(RdpdrPdu::DeviceControlResponse(DeviceControlResponse::new(
                request(ScardIoCtlCode::GetAttrib, id),
                NtStatus::SUCCESS,
                Some(Box::new(GetAttribReturn::attr_probe(
                    ReturnCode::UnsupportedFeature,
                    0,
                ))),
            )));
        assert_eq!(
            answer.encode_unframed_pdu().unwrap(),
            expected.encode_unframed_pdu().unwrap()
        );
    }

    #[test]
    fn an_answer_longer_than_the_server_wanted_goes_to_the_log() {
        let reply = |len| Reply {
            req: request(ScardIoCtlCode::Transmit, 1),
            body: Body::Transmitted(OK, vec![7; len]),
        };
        logs();
        let _short = encode(reply(258));
        assert!(logs().is_empty());
        let _long = encode(reply(3000));
        let entries = logs();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(entries[0].contains("the server wanted at most 2048"));
    }

    #[test]
    fn the_end_of_the_session_waits_for_the_cards_to_disconnect() {
        let mut rig = Rig::new(
            World {
                readers: vec![YUBI.to_owned()],
                disconnect_time: Duration::from_millis(100),
                ..World::default()
            },
            false,
        );
        rig.engine.disconnect_wait = WAIT;
        let context = rig.establish();
        let handle = rig.connected(context, YUBI);
        assert_eq!(
            rig.call(
                ScardIoCtlCode::BeginTransaction,
                card_call(context, handle, 0)
            ),
            Body::Long(OK)
        );
        let Rig { engine, world, .. } = rig;
        drop(engine);
        assert_eq!(world.events()[1..], ["begin", "end 0", "disconnect 0"]);
    }
}
