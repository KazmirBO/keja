//! Redirection of security keys to an RDP session (WebAuthn, [MS-RDPEWA]): the `WebAuthN_Channel`
//! dynamic channel, through which the remote desktop asks for an operation on a key connected to
//! this computer (e.g. a YubiKey) and gets its result.
//!
//! The channel protocol and performing the operations through the Windows system API come from the
//! `ironrdp-rdpewa` and `ironrdp-rdpewa-native` crates, except for operations with the hmac-secret
//! extension, which they do not carry (`webauthn_hmac`, `webauthn_win`). This module wraps the
//! channel client for two reasons: a request decoding error must not end the session, and a response
//! ready after a while (the user confirms the operation in the system window) must come back through
//! the session loop. The channel is registered only for hosts with the setting enabled; without it
//! the session works exactly as before.
//!
//! The server is untrusted: an invalid request gets an error answer and a log entry and does not
//! end the session, and the user confirms every key operation in the system window. The window looks the
//! same as for a program of this computer, so an operation starts only while the session has the
//! focus (`focus`).

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use ironrdp_core::{Encode, EncodeResult, WriteCursor};
use ironrdp_dvc::{
    DvcChannelListener, DvcClientProcessor, DvcEncode, DvcMessage, DvcProcessor, DynamicChannelId,
};
use ironrdp_pdu::PduResult;
use ironrdp_rdpewa::pdu::{CborKey, decode_all};
use ironrdp_rdpewa::{
    CHANNEL_NAME, E_ABORT, E_INVALIDARG, E_NOTIMPL, RdpewaClient, RdpewaClientHandler,
    RdpewaRequest, RdpewaResponse, RdpewaResponseSender, RpcCommand, WebAuthnSubcommand,
};
use ironrdp_svc::{ChannelFlags, SvcMessage};

use crate::focus::{Focus, Notice, Refusal};
use crate::log_cap::LogCap;
use crate::webauthn_hmac::{Registration, SignIn};

/// A response ready after a while: the user confirmed or rejected the operation in the system
/// window. The session loop sends it through the channel with the given identifier
/// (`encode_reply`).
pub(crate) struct Reply {
    channel_id: u32,
    data: Vec<u8>,
    /// The channel that got the request is gone. Its identifier may already belong to another one.
    closed: Arc<AtomicBool>,
}

/// This many entries go to the log in one window of `LogCap`. A key operation writes two.
const MAX_LOGGED: u32 = 60;

/// Creates the executor of operations for a newly opened channel.
pub(crate) type HandlerFactory = Box<dyn FnMut() -> Box<dyn RdpewaClientHandler> + Send>;

/// Channel listener. Windows opens and closes `WebAuthN_Channel` for every operation, so every
/// opening gets a fresh client.
pub(crate) struct Listener {
    replies: Sender<Reply>,
    handler: HandlerFactory,
    /// The first query of the session went to the log (later ones do not: see `Channel::process`).
    query_logged: Arc<AtomicBool>,
    running: Arc<Running>,
    focus: Arc<Focus>,
    log: Arc<LogCap>,
}

/// A key operation from its request to the answer. The sender of the answer holds it, so an
/// operation the handler rejected or answered is gone by itself.
struct Operation {
    /// The name for the log.
    name: &'static str,
    /// The identifier the server gave the operation.
    id: Option<Vec<u8>>,
    /// Whether it leaves a grace for the focus after it (`Focus::begin_operation`).
    grace: bool,
    cancelled_by_server: AtomicBool,
    answered: AtomicBool,
}

impl Operation {
    /// Whether a result means that the user closed the system window. A browser that cancels its
    /// own operation usually starts the next one at once, so that must not count.
    fn cancelled_by_user(&self, hresult: u32) -> bool {
        is_cancelled(hresult) && !self.cancelled_by_server.load(Ordering::Acquire)
    }
}

/// The key operations in progress, shared by all the openings of the channel: the server may cancel
/// one through another opening, and start the next one before the cancelled one answers.
#[derive(Default)]
struct Running(Mutex<Vec<Weak<Operation>>>);

impl Running {
    fn with<R>(&self, f: impl FnOnce(&mut Vec<Weak<Operation>>) -> R) -> R {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn add(&self, operation: Weak<Operation>) {
        self.with(|running| {
            running.retain(|other| other.strong_count() > 0);
            running.push(operation);
        });
    }

    /// The server cancels an operation; one with another identifier goes on.
    fn cancel(&self, id: &[u8]) {
        self.with(|running| {
            for operation in running.iter().filter_map(Weak::upgrade) {
                if operation.id.as_deref() == Some(id) {
                    operation.cancelled_by_server.store(true, Ordering::Release);
                }
            }
        });
    }
}

impl Listener {
    pub(crate) fn new(replies: Sender<Reply>, handler: HandlerFactory, focus: Arc<Focus>) -> Self {
        Self {
            replies,
            handler,
            focus,
            query_logged: Arc::new(AtomicBool::new(false)),
            running: Arc::default(),
            log: Arc::new(LogCap::new("WebAuthn", MAX_LOGGED)),
        }
    }
}

impl DvcChannelListener for Listener {
    fn channel_name(&self) -> &str {
        CHANNEL_NAME
    }

    fn create(&mut self, _channel_id: DynamicChannelId) -> Option<Box<dyn DvcClientProcessor>> {
        Some(Box::new(Channel::new(
            (self.handler)(),
            self.replies.clone(),
            Arc::clone(&self.query_logged),
            Arc::clone(&self.running),
            Arc::clone(&self.focus),
            Arc::clone(&self.log),
        )))
    }
}

/// One open channel: a WebAuthn channel client whose errors do not end the session.
struct Channel {
    client: RdpewaClient,
    /// Channel identifier, known since `start`; needed by responses sent after a while.
    id: Arc<AtomicU32>,
    query_logged: Arc<AtomicBool>,
    /// The operation the handler is about to get; the sender of its answer takes it from here.
    starting: Arc<Mutex<Option<Arc<Operation>>>>,
    /// The last operation of this channel the handler took, for the log entry at closing.
    pending: Weak<Operation>,
    closed: Arc<AtomicBool>,
    running: Arc<Running>,
    focus: Arc<Focus>,
    log: Arc<LogCap>,
}

impl Channel {
    fn new(
        handler: Box<dyn RdpewaClientHandler>,
        replies: Sender<Reply>,
        query_logged: Arc<AtomicBool>,
        running: Arc<Running>,
        focus: Arc<Focus>,
        log: Arc<LogCap>,
    ) -> Self {
        let id = Arc::new(AtomicU32::new(0));
        let starting = Arc::new(Mutex::new(None));
        let closed = Arc::new(AtomicBool::new(false));
        let (reply_id, reply_starting) = (Arc::clone(&id), Arc::clone(&starting));
        let (reply_closed, reply_focus) = (Arc::clone(&closed), Arc::clone(&focus));
        let reply_log = Arc::clone(&log);
        let client = RdpewaClient::new(handler).with_response_sender_factory(move || {
            let (id, replies) = (Arc::clone(&reply_id), replies.clone());
            let (closed, focus) = (Arc::clone(&reply_closed), Arc::clone(&reply_focus));
            let log = Arc::clone(&reply_log);
            let operation = take_starting(&reply_starting);
            RdpewaResponseSender::new(move |data| {
                if let Some(operation) = &operation
                    && !operation.answered.swap(true, Ordering::AcqRel)
                {
                    log_result(&log, operation.name, &data);
                    focus.operation_ended(
                        operation.grace,
                        RdpewaResponse::decode(&data)
                            .is_ok_and(|r| operation.cancelled_by_user(r.hresult)),
                    );
                }
                // The session may have ended before the user answered: the response is dropped.
                let _ = replies.send(Reply {
                    channel_id: id.load(Ordering::Acquire),
                    data,
                    closed: Arc::clone(&closed),
                });
            })
        });
        Self {
            client,
            id,
            query_logged,
            starting,
            pending: Weak::new(),
            closed,
            running,
            focus,
            log,
        }
    }

    /// The answer to a key operation the user could take for one of another program, or that comes
    /// right after a cancelled one: refused, like an operation cancelled in the system window.
    /// One that may start says whether it leaves a grace for the focus.
    fn begin(&self, name: &str) -> Result<bool, Vec<DvcMessage>> {
        let why = match self.focus.begin_operation() {
            Ok(grace) => return Ok(grace),
            Err(Refusal::NoFocus) => {
                self.focus.notify(Notice::Refused);
                "the session has no focus"
            }
            Err(Refusal::JustCancelled) => "the previous operation was cancelled a moment ago",
        };
        self.log.log(format!("{name}: refused, {why}"));
        Err(answer(CANCELLED))
    }

    /// The server closed the channel, or the session ended: an answer that comes now has nowhere to
    /// go. The operation itself goes on until the user ends it.
    fn closed(&self) {
        if !self.closed.swap(true, Ordering::AcqRel)
            && let Some(operation) = self.pending.upgrade()
            && !operation.answered.load(Ordering::Acquire)
        {
            self.log.log(format!(
                "the channel closed before the answer to {}",
                operation.name
            ));
        }
    }
}

/// The listener of dynamic channels drops a channel closed by the server without calling `close`.
impl Drop for Channel {
    fn drop(&mut self) {
        self.closed();
    }
}

fn take_starting(starting: &Mutex<Option<Arc<Operation>>>) -> Option<Arc<Operation>> {
    starting
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
}

/// An answer made only of a result code.
fn answer(hresult: u32) -> Vec<DvcMessage> {
    vec![Box::new(Raw(
        RdpewaResponse::from_hresult(hresult).to_bytes()
    ))]
}

/// What a request means for the user.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// An operation on a key: a window on this computer.
    Operation,
    /// The end of such an operation, asked for by the server.
    Cancel,
    /// A query that browsers repeat on many pages.
    Query,
}

/// What the server asks for, for the log: the name and the kind. Never the content of the request
/// (the site, the user, the challenge). `None` for a request the library will not decode either: it
/// logs that itself (`convert`).
fn describe(payload: &[u8]) -> Option<(&'static str, Kind)> {
    let request = RdpewaRequest::decode(payload).ok()?;
    Some(match request.command {
        RpcCommand::WebAuthn => match request.webauthn_body().map(|body| body.subcommand) {
            Ok(WebAuthnSubcommand::MakeCredential) => {
                ("registering a key (MakeCredential)", Kind::Operation)
            }
            Ok(WebAuthnSubcommand::GetAssertion) => {
                ("signing in with a key (GetAssertion)", Kind::Operation)
            }
            Err(_) => ("a key operation", Kind::Operation),
        },
        RpcCommand::CancelCurOp => ("cancelling the key operation", Kind::Cancel),
        RpcCommand::ApiVersion => ("the API version", Kind::Query),
        RpcCommand::Iuvpaa => ("whether Windows Hello is available", Kind::Query),
        RpcCommand::GetCredentials => ("the list of credentials", Kind::Query),
        RpcCommand::GetAuthenticatorList => ("the list of authenticators", Kind::Query),
    })
}

/// `HRESULT_FROM_WIN32(ERROR_CANCELLED)`.
const CANCELLED: u32 = 0x8007_04C7;
/// `NTE_USER_CANCELLED`.
const USER_CANCELLED: u32 = 0x8009_0036;

/// Whether the operation was cancelled, by the user in the system window or by the server.
/// `ironrdp-rdpewa-native` turns both codes of Windows into `E_ABORT`.
fn is_cancelled(hresult: u32) -> bool {
    matches!(hresult, CANCELLED | USER_CANCELLED | E_ABORT)
}

/// The identifier of the operation a request is about: a cancellation has it in the body, an
/// operation in its parameters.
fn cancellation_id(payload: &[u8]) -> Option<Vec<u8>> {
    let request = RdpewaRequest::decode(payload).ok()?;
    if request.command == RpcCommand::CancelCurOp && !request.request_body.is_empty() {
        return Some(request.request_body);
    }
    request.webauthn_para?.cancellation_id
}

/// A readable result of a response (`HRESULT`).
fn outcome(hresult: u32) -> String {
    match hresult {
        0 => "done".to_owned(),
        code if is_cancelled(code) => format!("cancelled (code {hresult:#010x})"),
        _ => format!("error (code {hresult:#010x})"),
    }
}

/// Writes the result of a key operation or of its cancellation to the log.
fn log_result(log: &LogCap, name: &str, response: &[u8]) {
    let result = RdpewaResponse::decode(response).map_or_else(
        |_| "an answer the log cannot read".to_owned(),
        |r| outcome(r.hresult),
    );
    log.log(format!("{name}: {result}"));
}

/// The result code for a request the library could not decode: a command newer than the library is
/// told from a damaged request. Without any answer the remote system would wait for its time limit.
fn undecoded(payload: &[u8]) -> u32 {
    let command = decode_all(payload)
        .ok()
        .and_then(|request| request.into_map().ok())
        .and_then(|map| map.get(&CborKey::text("command"))?.as_u32().ok());
    match command {
        Some(command) if RpcCommand::from_u32(command).is_none() => E_NOTIMPL,
        _ => E_INVALIDARG,
    }
}

ironrdp_core::impl_as_any!(Channel);

impl DvcProcessor for Channel {
    fn channel_name(&self) -> &str {
        CHANNEL_NAME
    }

    fn start(&mut self, channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        self.id.store(channel_id, Ordering::Release);
        Ok(self.client.start(channel_id).unwrap_or_default())
    }

    fn process(&mut self, channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        // The name of a request whose result goes to the log.
        let mut logged = None;
        match describe(payload) {
            Some((name, kind @ (Kind::Operation | Kind::Cancel))) => {
                let details = SignIn::parse(payload)
                    .map(|sign_in| sign_in.summary())
                    .or_else(|| Registration::parse(payload).map(|r| r.summary().to_owned()))
                    .map(|summary| format!(", {summary}"))
                    .unwrap_or_default();
                self.log.log(format!("the server asks for {name}{details}"));
                logged = Some(name);
                let id = cancellation_id(payload);
                if kind == Kind::Operation {
                    let grace = match self.begin(name) {
                        Ok(grace) => grace,
                        Err(refusal) => return Ok(refusal),
                    };
                    let operation = Arc::new(Operation {
                        name,
                        id,
                        grace,
                        cancelled_by_server: AtomicBool::new(false),
                        answered: AtomicBool::new(false),
                    });
                    let weak = Arc::downgrade(&operation);
                    *self.starting.lock().unwrap_or_else(PoisonError::into_inner) = Some(operation);
                    self.running.add(Weak::clone(&weak));
                    self.pending = weak;
                } else if let Some(id) = id {
                    self.running.cancel(&id);
                }
            }
            // Windows opens the channel for every query, so only the first one in the session
            // goes to the log: it shows that the remote system uses the redirection at all.
            Some((name, Kind::Query)) if !self.query_logged.swap(true, Ordering::AcqRel) => {
                crate::log(format!(
                    "WebAuthn: the server uses the channel (first query: {name})"
                ));
            }
            Some(_) | None => {}
        }
        // A client error (a server request that could not be decoded) does not end the session: it
        // goes to the log, without the request content.
        let out = self
            .client
            .process(channel_id, payload)
            .unwrap_or_else(|e| {
                self.log
                    .log(format!("a server request could not be read: {e}"));
                answer(undecoded(payload))
            });
        // An operation answered before it needed a sender.
        drop(take_starting(&self.starting));
        // An answer right away (usually an error); otherwise it comes later through the sender.
        if let Some(name) = logged
            && let Some(first) = out.first()
            && let Ok(bytes) = ironrdp_core::encode_vec(first.as_ref())
        {
            log_result(&self.log, name, &bytes);
        }
        Ok(out)
    }

    fn close(&mut self, channel_id: u32) {
        self.closed();
        self.client.close(channel_id);
    }
}

impl DvcClientProcessor for Channel {}

/// A response sent after a while as dynamic channel messages. `None` when its channel is closed:
/// another channel with the same identifier would take the response for its own.
pub(crate) fn encode_reply(reply: Reply) -> EncodeResult<Option<Vec<SvcMessage>>> {
    if reply.closed.load(Ordering::Acquire) {
        return Ok(None);
    }
    ironrdp_dvc::encode_dvc_messages(
        reply.channel_id,
        vec![Box::new(Raw(reply.data))],
        ChannelFlags::empty(),
    )
    .map(Some)
}

/// Ready bytes of a channel message.
struct Raw(Vec<u8>);

impl Encode for Raw {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ironrdp_core::ensure_size!(in: dst, size: self.0.len());
        dst.write_slice(&self.0);
        Ok(())
    }

    fn name(&self) -> &'static str {
        "WebAuthnRaw"
    }

    fn size(&self) -> usize {
        self.0.len()
    }
}

impl DvcEncode for Raw {}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::channel;

    use ironrdp_rdpewa::{
        RdpewaResult, S_OK, StubRdpewaHandler, WebAuthnDispatch, WebAuthnOperationRequest,
    };

    use super::*;

    fn bytes(message: &DvcMessage) -> Vec<u8> {
        ironrdp_core::encode_vec(message.as_ref()).expect("encoding")
    }

    fn listener() -> Listener {
        let focus = Focus::default();
        focus.set(true);
        listener_with(Arc::new(focus))
    }

    fn listener_with(focus: Arc<Focus>) -> Listener {
        let (tx, _rx) = channel();
        Listener::new(
            tx,
            Box::new(|| {
                Box::new(StubRdpewaHandler {
                    api_version: 7,
                    uvpaa: true,
                })
            }),
            focus,
        )
    }

    #[test]
    fn channel_answers_api_version() {
        let mut listener = listener();
        assert_eq!(listener.channel_name(), "WebAuthN_Channel");
        let mut channel = listener.create(5).expect("channel");
        assert!(channel.start(5).expect("start").is_empty());

        let request = RdpewaRequest {
            command: RpcCommand::ApiVersion,
            flags: 0,
            rp_id: None,
            timeout_ms: 0,
            transaction_id: Vec::new(),
            client_data_json: None,
            webauthn_para: None,
            request_body: Vec::new(),
            raw: Default::default(),
        }
        .encode()
        .expect("request");
        let out = channel.process(5, &request).expect("response");
        assert_eq!(out.len(), 1);
        let response = RdpewaResponse::decode(&bytes(&out[0])).expect("decoding");
        assert_eq!(response.hresult, S_OK);
        assert_eq!(response.payload_u32().expect("version"), 7);
    }

    fn request(command: RpcCommand, request_body: Vec<u8>) -> Vec<u8> {
        RdpewaRequest {
            command,
            flags: 0,
            rp_id: None,
            timeout_ms: 0,
            transaction_id: Vec::new(),
            client_data_json: None,
            webauthn_para: None,
            request_body,
            raw: Default::default(),
        }
        .encode()
        .expect("request")
    }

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
    fn queries_go_to_the_log_once_and_operations_with_their_result() {
        logs();
        let mut listener = listener();
        // Windows opens the channel for every query: only the first one in the session is logged.
        for id in [1, 2] {
            let mut channel = listener.create(id).expect("channel");
            channel.start(id).expect("start");
            channel
                .process(id, &request(RpcCommand::ApiVersion, Vec::new()))
                .expect("response");
        }
        assert_eq!(
            logs(),
            ["WebAuthn: the server uses the channel (first query: the API version)"]
        );
        // A key operation is always logged, with its result (the stub refuses at once), but
        // without the content of the request.
        let mut channel = listener.create(3).expect("channel");
        channel.start(3).expect("start");
        channel
            .process(3, &request(RpcCommand::WebAuthn, vec![0x02, 0xA0]))
            .expect("response");
        let lines = logs();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(
            lines[0],
            "WebAuthn: the server asks for signing in with a key (GetAssertion)"
        );
        assert!(
            lines[1].starts_with("WebAuthn: signing in with a key (GetAssertion): error (code 0x"),
            "{lines:?}"
        );
        // The answer was given, so closing the channel adds nothing.
        channel.close(3);
        assert!(logs().is_empty());
    }

    #[test]
    fn a_key_operation_without_focus_is_refused_and_queries_are_not() {
        logs();
        let focus = Arc::new(Focus::default());
        let mut listener = listener_with(Arc::clone(&focus));
        let mut channel = listener.create(4).expect("channel");
        channel.start(4).expect("start");
        let sign = request(RpcCommand::WebAuthn, vec![0x02, 0xA0]);
        let mut answer = |payload: &[u8]| {
            let out = channel.process(4, payload).expect("response");
            RdpewaResponse::decode(&bytes(&out[0]))
                .expect("decoding")
                .hresult
        };
        assert_eq!(answer(&sign), CANCELLED);
        assert_eq!(
            logs(),
            [
                "WebAuthn: the server asks for signing in with a key (GetAssertion)",
                "WebAuthn: signing in with a key (GetAssertion): refused, the session has no focus"
            ]
        );
        assert_eq!(answer(&request(RpcCommand::ApiVersion, Vec::new())), S_OK);
        // With the focus the request reaches the handler (the stub refuses with its own code).
        focus.set(true);
        assert_ne!(answer(&sign), CANCELLED);
        // The user closed the window: the server does not open it again at once.
        focus.operation_ended(true, true);
        assert_eq!(answer(&sign), CANCELLED);
    }

    #[test]
    fn late_answer_and_closing_without_an_answer_are_logged() {
        logs();
        let (mut listener, sender, _replies) = late(&focus_now());
        const ASKED: &str =
            "WebAuthn: the server asks for signing in with a key (GetAssertion), credentials: 1";
        let mut channel = operation(&mut listener, 1, 1);
        let mut reply = sender.lock().expect("sender").take().expect("operation");
        // A query on the same channel does not take the place of the result.
        channel
            .process(1, &request(RpcCommand::ApiVersion, Vec::new()))
            .expect("response");
        reply.send(RdpewaResponse::from_hresult(USER_CANCELLED));
        assert_eq!(
            logs(),
            [
                ASKED,
                "WebAuthn: the server uses the channel (first query: the API version)",
                "WebAuthn: signing in with a key (GetAssertion): cancelled (code 0x80090036)"
            ]
        );
        // The answer was given, so closing the channel adds nothing.
        drop(channel);
        assert!(logs().is_empty());
        assert_eq!(outcome(0), "done");

        // The library drops a closed channel without calling `close`.
        let (mut listener, _sender, _replies) = late(&focus_now());
        drop(operation(&mut listener, 2, 1));
        assert_eq!(
            logs(),
            [
                ASKED,
                "WebAuthn: the channel closed before the answer to signing in with a key \
                 (GetAssertion)"
            ]
        );
    }

    /// Answers a key operation only when the test says so.
    struct Late(Arc<Mutex<Option<RdpewaResponseSender>>>);

    impl RdpewaClientHandler for Late {
        fn api_version(&mut self) -> RdpewaResult<u32> {
            Ok(7)
        }

        fn is_uvpaa(&mut self) -> RdpewaResult<bool> {
            Ok(false)
        }

        fn cancel_current_operation(&mut self, _id: &[u8]) -> RdpewaResult<()> {
            Ok(())
        }

        fn begin_webauthn(
            &mut self,
            _request: WebAuthnOperationRequest,
            reply: RdpewaResponseSender,
        ) -> RdpewaResult<WebAuthnDispatch> {
            *self.0.lock().expect("sender") = Some(reply);
            Ok(WebAuthnDispatch::Async)
        }
    }

    type Slot = Arc<Mutex<Option<RdpewaResponseSender>>>;

    /// A listener whose operations wait in the slot for their answer.
    fn late(focus: &Arc<Focus>) -> (Listener, Slot, std::sync::mpsc::Receiver<Reply>) {
        let sender: Slot = Arc::default();
        let (tx, rx) = channel();
        let handler = Arc::clone(&sender);
        let listener = Listener::new(
            tx,
            Box::new(move || Box::new(Late(Arc::clone(&handler)))),
            Arc::clone(focus),
        );
        (listener, sender, rx)
    }

    fn focus_now() -> Arc<Focus> {
        let focus = Focus::default();
        focus.set(true);
        Arc::new(focus)
    }

    /// A channel with a sign-in; `op` is the identifier the server gave it.
    fn operation(listener: &mut Listener, id: u32, op: u8) -> Box<dyn DvcClientProcessor> {
        use crate::webauthn_hmac::tests::request as sign_in;
        let mut channel = listener.create(id).expect("channel");
        channel.start(id).expect("start");
        channel
            .process(id, &sign_in(None, Some(vec![op; 16])))
            .expect("request");
        channel
    }

    fn cancel(listener: &mut Listener, id: u32, op: u8) {
        let mut channel = listener.create(id).expect("channel");
        channel.start(id).expect("start");
        channel
            .process(id, &request(RpcCommand::CancelCurOp, vec![op; 16]))
            .expect("cancellation");
    }

    #[test]
    fn a_cancelled_operation_is_told_from_the_next_one() {
        let focus = focus_now();
        let (mut listener, sender, _replies) = late(&focus);
        let _first = operation(&mut listener, 1, 1);
        let mut reply = sender.lock().expect("sender").take().expect("operation");
        cancel(&mut listener, 2, 1);
        // The browser starts the next operation before the cancelled one answers.
        let _second = operation(&mut listener, 3, 2);
        let mut next = sender.lock().expect("sender").take().expect("operation");
        reply.send(RdpewaResponse::from_hresult(E_ABORT));
        assert_eq!(focus.check(), Ok(()));
        // The user closes the window of the second one.
        next.send(RdpewaResponse::from_hresult(E_ABORT));
        assert_eq!(focus.check(), Err(Refusal::JustCancelled));
    }

    /// Takes one operation at a time, like the handlers of Windows.
    struct OneAtATime(Slot);

    impl RdpewaClientHandler for OneAtATime {
        fn api_version(&mut self) -> RdpewaResult<u32> {
            Ok(7)
        }

        fn is_uvpaa(&mut self) -> RdpewaResult<bool> {
            Ok(false)
        }

        fn cancel_current_operation(&mut self, _id: &[u8]) -> RdpewaResult<()> {
            Ok(())
        }

        fn begin_webauthn(
            &mut self,
            _request: WebAuthnOperationRequest,
            reply: RdpewaResponseSender,
        ) -> RdpewaResult<WebAuthnDispatch> {
            let mut slot = self.0.lock().expect("sender");
            if slot.is_some() {
                return Err(ironrdp_rdpewa::RdpewaHandlerError::new(
                    ironrdp_rdpewa::E_BUSY,
                    "busy",
                ));
            }
            *slot = Some(reply);
            Ok(WebAuthnDispatch::Async)
        }
    }

    #[test]
    fn a_rejected_operation_does_not_hide_the_one_in_progress() {
        let focus = focus_now();
        let sender: Slot = Arc::default();
        let (tx, _rx) = channel();
        let handler = Arc::clone(&sender);
        let mut listener = Listener::new(
            tx,
            Box::new(move || Box::new(OneAtATime(Arc::clone(&handler)))),
            Arc::clone(&focus),
        );
        let _first = operation(&mut listener, 1, 1);
        logs();
        let rejected = operation(&mut listener, 2, 2);
        assert!(
            logs()
                .iter()
                .any(|line| line.contains("error (code 0x800700aa)"))
        );
        drop(rejected);
        assert!(logs().is_empty(), "the rejected operation has its answer");
        cancel(&mut listener, 3, 1);
        let mut reply = sender.lock().expect("sender").take().expect("operation");
        reply.send(RdpewaResponse::from_hresult(E_ABORT));
        assert_eq!(focus.check(), Ok(()));
    }

    #[test]
    fn the_answer_of_a_closed_channel_does_not_go_to_the_next_one() {
        let focus = focus_now();
        let (mut listener, sender, replies) = late(&focus);
        let first = operation(&mut listener, 5, 1);
        let mut reply = sender.lock().expect("sender").take().expect("operation");
        drop(first);
        // The server gives the same identifier to the next channel.
        let _second = operation(&mut listener, 5, 2);
        logs();
        reply.send(RdpewaResponse::from_hresult(0));
        let late = replies.try_recv().expect("reply");
        assert!(encode_reply(late).expect("encoding").is_none());
        // The result still goes to the log.
        assert_eq!(
            logs(),
            ["WebAuthn: signing in with a key (GetAssertion): done"]
        );
        let mut reply = sender.lock().expect("sender").take().expect("operation");
        reply.send(RdpewaResponse::from_hresult(0));
        let current = replies.try_recv().expect("reply");
        assert!(encode_reply(current).expect("encoding").is_some());
    }

    #[test]
    fn requests_that_fail_do_not_keep_the_key_open_without_focus() {
        let focus = focus_now();
        let (mut listener, sender, _replies) = late(&focus);
        focus.set(false);
        // The first two leave a grace of their own; a longer series of steps needs the focus.
        for id in 1..=2 {
            let _channel = operation(&mut listener, id, 1);
            let mut reply = sender.lock().expect("sender").take().expect("operation");
            reply.send(RdpewaResponse::from_hresult(E_INVALIDARG));
        }
        let _channel = operation(&mut listener, 3, 1);
        let mut reply = sender.lock().expect("sender").take().expect("operation");
        std::thread::sleep(std::time::Duration::from_millis(2100));
        reply.send(RdpewaResponse::from_hresult(E_INVALIDARG));
        assert_eq!(focus.check(), Err(Refusal::NoFocus));
    }

    #[test]
    fn a_flood_of_operations_does_not_fill_the_log() {
        logs();
        let mut listener = listener_with(Arc::new(Focus::default()));
        for id in 1..=2 * MAX_LOGGED {
            drop(operation(&mut listener, id, 1));
        }
        assert_eq!(logs().len(), MAX_LOGGED as usize + 1);
    }

    #[test]
    fn only_a_window_closed_by_the_user_pauses_further_operations() {
        use crate::webauthn_hmac::tests::{global, request as sign_in};

        for (cancelled, pause) in [
            (None, Err(Refusal::JustCancelled)),
            // The identifier of another operation does not count.
            (Some(vec![9; 16]), Err(Refusal::JustCancelled)),
            (Some(vec![1; 16]), Ok(())),
        ] {
            logs();
            let focus = Arc::new(Focus::default());
            focus.set(true);
            let sender = Arc::new(Mutex::new(None));
            let (tx, _rx) = channel();
            let handler = Arc::clone(&sender);
            let mut listener = Listener::new(
                tx,
                Box::new(move || Box::new(Late(Arc::clone(&handler)))),
                Arc::clone(&focus),
            );
            let mut operation = listener.create(1).expect("channel");
            operation.start(1).expect("start");
            let payload = sign_in(Some(global(1, None)), Some(vec![1; 16]));
            assert!(operation.process(1, &payload).expect("request").is_empty());
            assert_eq!(
                logs(),
                [
                    "WebAuthn: the server asks for signing in with a key (GetAssertion), credentials: 1, with hmac-secret"
                ]
            );
            if let Some(id) = cancelled {
                // Through another opening of the channel, like Windows does.
                let mut other = listener.create(2).expect("channel");
                other.start(2).expect("start");
                other
                    .process(2, &request(RpcCommand::CancelCurOp, id))
                    .expect("cancellation");
                logs();
            }
            let mut reply = sender.lock().expect("sender").take().expect("operation");
            reply.send(RdpewaResponse::from_hresult(E_ABORT));
            assert_eq!(
                logs(),
                ["WebAuthn: signing in with a key (GetAssertion): cancelled (code 0x80004004)"]
            );
            assert_eq!(focus.check(), pause);
        }
    }

    #[test]
    fn a_request_that_cannot_be_read_gets_an_error_without_ending_the_session() {
        let mut listener = listener();
        let mut channel = listener.create(1).expect("channel");
        let mut answer = |payload: &[u8]| {
            let out = channel
                .process(1, payload)
                .expect("without a session error");
            assert_eq!(out.len(), 1);
            let response = RdpewaResponse::decode(&bytes(&out[0])).expect("decoding");
            response.hresult
        };
        assert_eq!(answer(&[0xFF, 0x00, 0x13]), E_INVALIDARG);
        // {"command": 200}, a command the library does not know.
        assert_eq!(answer(b"\xa1\x67command\x18\xc8"), E_NOTIMPL);
        // {"command": "x"}
        assert_eq!(answer(b"\xa1\x67command\x61x"), E_INVALIDARG);
    }

    #[test]
    fn late_reply_is_encoded_for_its_channel() {
        let messages = encode_reply(Reply {
            channel_id: 9,
            data: vec![1, 2, 3],
            closed: Arc::default(),
        })
        .expect("encoding")
        .expect("an open channel");
        assert_eq!(messages.len(), 1);
    }
}
