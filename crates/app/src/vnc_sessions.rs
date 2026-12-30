//! VNC sessions: the `rfb` client in the application process, the image to the frontend through
//! `ipc::Channel` in the same frames as RDP, with the same flow control (`Flow`).
//!
//! One task owns the client: it sends the input from the interface, asks the server for updates and
//! hands them over. The server sends an update only when asked, and the loop asks after the last
//! one is decoded, only while the interface keeps up and shows the session (`Requests`). The changes
//! gather in the client and go to the interface together, at most once per `FRAME`, however many
//! rectangles the server splits them into. An idle session wakes the loop once per second.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use model::{Id, Protocol, Source};
use serde::Deserialize;
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::{AppHandle, Manager, State};
use tokio::sync::mpsc;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::attempt::Attempt;
use crate::flow::Flow;
use crate::sessions::Peer;
use crate::sessions::{CLOSED_IN_PROGRAM, ask_trust, duration_text, session_tag};
use crate::state::AppState;

/// Time for the TCP connection to the server.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// The shortest time between two update requests and between two images for the interface.
const FRAME: Duration = Duration::from_millis(16);
/// With the answers of the server at least this far away the loop keeps two requests on the way.
/// With one the image would change at most once per round trip (20 times per second at 50 ms).
const FAR: Duration = Duration::from_millis(30);
/// The time between requests to a server that answers at once also when nothing changed.
const EMPTY: Duration = Duration::from_millis(100);
/// A request the server has not answered for this long is sent again (a server that drops an
/// incremental request would otherwise freeze the image).
const REFRESH_AGAIN: Duration = Duration::from_secs(1);
/// Time after which a connection without any answer from the other end is broken.
const TCP_TIMEOUT: Duration = Duration::from_secs(30);
/// Keepalive of a quiet connection on Linux (a hidden view asks for nothing). There the first check after
/// `TCP_TIMEOUT` of silence with an unanswered probe breaks the connection, so several probes have to
/// fit before it: with the first one at `TCP_TIMEOUT` one lost packet ended the session.
const TCP_PROBE_AFTER: Duration = Duration::from_secs(10);
const TCP_PROBE_EVERY: Duration = Duration::from_secs(3);
const NO_INTERFACE: &str = "the interface no longer receives the session";

/// A running VNC session in `AppState::vnc`. Taking it out of the map drops the sender, which ends
/// the session loop.
pub struct VncLive {
    commands: mpsc::UnboundedSender<Command>,
}

#[cfg(test)]
impl VncLive {
    /// A session without a server; the returned future ends when the session is told to end.
    pub fn for_test() -> (Self, impl Future<Output = ()>) {
        let (commands, mut rx) = mpsc::unbounded_channel();
        (Self { commands }, async move {
            while rx.recv().await.is_some() {}
        })
    }
}

enum Command {
    Input(rfb::Input),
    /// The interface lost its image (a lost WebGL context): the whole framebuffer again.
    Redraw,
    /// Whether the interface shows the session. A hidden one is not asked for its changes: the
    /// server gathers them and sends them together after the session is shown again.
    Visible(bool),
}

/// Input from the interface.
#[derive(Debug, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum VncInput {
    Key { keysym: u32, down: bool },
    Pointer { x: u16, y: u16, buttons: u8 },
    Refresh,
    Visible { visible: bool },
}

/// Connects a VNC host: directly or through an SSH tunnel of its bastions. A server that requires
/// a password, when none is saved or the saved one is rejected, gives `NEEDS_PASSWORD:`; the
/// password given then is not saved.
///
/// VNC does not prove who the server is, and a login with an account (Apple Remote Desktop) hands
/// it the whole password. So the user name counts only when it is set on the host itself, and a
/// password from a folder goes to an address only after the user accepts that address once.
#[tauri::command]
pub async fn connect_vnc(
    app: AppHandle,
    state: State<'_, AppState>,
    host_id: Id,
    password: Option<String>,
    attempt: Option<Uuid>,
    on_event: Channel<InvokeResponseBody>,
) -> Result<Uuid, String> {
    // Read before the first `await`, as for SSH and RDP: a reload or a lock during connecting
    // closes the new session below.
    let (attempt, _running) = Attempt::begin(&state, attempt);
    let locks = state.locks.load(Ordering::SeqCst);
    let asked = password.as_deref().is_some_and(|p| !p.is_empty());
    let (host, port, peer, creds, inherited, bastions, keepalive_secs) = state
        .read(|doc| {
            let host = doc
                .tree
                .host(host_id)
                .ok_or(lang::pick("No such host", "Nie ma takiego hosta"))?;
            if host.protocol != Protocol::Vnc {
                return Err(
                    lang::pick("This host does not use VNC.", "Ten host nie używa VNC.")
                        .to_string(),
                );
            }
            let r = doc.tree.resolve(host_id).map_err(|e| e.to_string())?;
            let typed = password.clone().filter(|p| !p.is_empty());
            let own = |s: Option<Source>| s == Some(Source::Host);
            let inherited = Inherited {
                password: typed.is_none()
                    && r.fields.password.is_some()
                    && !own(r.sources.password),
                username: r.fields.username.is_some() && !own(r.sources.username),
            };
            let creds = rfb::Credentials {
                password: typed
                    .or_else(|| r.fields.password.as_deref().map(str::to_owned))
                    .map(Zeroizing::new),
                username: r.fields.username.clone().filter(|_| !inherited.username),
            };
            let bastions = crate::sessions::bastion_plans(doc, host_id)?;
            Ok((
                host.address.clone(),
                r.port,
                Peer::new(host.name.clone(), host.address.clone(), r.port, &bastions),
                creds,
                inherited,
                bastions,
                doc.settings.ssh_keepalive_secs,
            ))
        })
        .await?;
    let id = Uuid::new_v4();
    let who = format!("{host} [{}]", session_tag(id));
    state.log(format!("VNC: connecting to {who}, port {port}"));
    if inherited.password
        && !ask_trust(
            app.clone(),
            Protocol::Vnc,
            peer,
            model::VNC_ADDRESS.into(),
            model::VNC_NO_KEY.into(),
            attempt.ended(app.clone()),
        )
        .await
    {
        return Err(lang::pick(
            "Not connected: the password of the folder was not sent to this VNC server.",
            "Nie połączono: hasło z katalogu nie zostało wysłane do tego serwera VNC.",
        )
        .into());
    }
    let through =
        crate::sessions::open_direct(&app, bastions, keepalive_secs, &who, attempt, &host, port)
            .await?;
    let had_password = creds.password.is_some();
    let started = Instant::now();
    // The SSH session of the bastions lives as long as the VNC session.
    let (tunnel, connecting) = match through {
        Some(ssh::Direct { session, stream }) => (
            Some(session),
            attempt
                .run(&state, &who, rfb::Client::connect(stream, creds))
                .await?,
        ),
        None => {
            let tcp = attempt.run(&state, &who, dial(&host, port)).await?;
            let tcp = tcp.map_err(|(entry, message)| {
                state.log(format!("VNC: {who}: {entry}"));
                message
            })?;
            let connecting = rfb::Client::connect(tcp, creds);
            (None, attempt.run(&state, &who, connecting).await?)
        }
    };
    let mut client = match connecting {
        Ok(c) => c,
        Err(e) => {
            state.log(format!("VNC: {who}: {e}"));
            if let Some(s) = tunnel {
                s.disconnect().await;
            }
            return Err(if e.password_may_help() && !asked {
                if !had_password {
                    state.log(format!(
                        "VNC: {who}: no saved password, the program asks for one and will connect again"
                    ));
                }
                format!("NEEDS_PASSWORD:{e}")
            } else if matches!(e, rfb::Error::NeedsAccount) && inherited.username {
                lang::tr!(
                    "{}. A macOS or system account works only with the user name set on the host itself, not in the folder.",
                    "{}. Logowanie kontem macOS albo kontem systemowym działa tylko z nazwą użytkownika wpisaną w samym hoście, nie w katalogu.",
                    e
                )
            } else {
                e.to_string()
            });
        }
    };
    let (width, height) = client.size();
    state.log(format!(
        "VNC: connected to {who} in {}, desktop {width}x{height}",
        duration_text(started.elapsed())
    ));
    let (commands, mut rx) = mpsc::unbounded_channel();
    state
        .vnc
        .lock()
        .expect("vnc")
        .insert(id, VncLive { commands });
    let flow = Arc::new(Flow::for_desktop(width, height));
    state
        .vnc_flow
        .lock()
        .expect("flow")
        .insert(id, flow.clone());
    let locked = state.inner.lock().await.is_none();
    if locked || state.locks.load(Ordering::SeqCst) != locks || attempt.over(&state) {
        state.vnc.lock().expect("vnc").remove(&id);
        state.vnc_flow.lock().expect("flow").remove(&id);
        client.close().await;
        if let Some(s) = tunnel {
            s.disconnect().await;
        }
        return Err(crate::sessions::interrupted_message(locked).into());
    }
    let _ = on_event.send(InvokeResponseBody::Json(control_size(
        "connected",
        width,
        height,
    )));

    let opened_at = Instant::now();
    tokio::spawn(async move {
        let alive = || {
            app.state::<AppState>()
                .vnc
                .lock()
                .expect("vnc")
                .contains_key(&id)
        };
        // The client asked for the first image itself.
        let mut requests = Requests::started(opened_at);
        let mut visible = true;
        // When the changes were last handed to the interface.
        let mut handed = opened_at;
        let mut end_reason = CLOSED_IN_PROGRAM.to_owned();
        let mut failed = None;
        loop {
            let congested = flow.congested();
            let mut wake = None;
            if !congested {
                let now = Instant::now();
                if client.has_updates() {
                    if now >= handed + FRAME {
                        handed = now;
                        if !hand_over(client.take_updates(), &on_event, &flow) {
                            end_reason = NO_INTERFACE.to_owned();
                            break;
                        }
                        continue;
                    }
                    wake = Some(handed + FRAME);
                }
                if visible {
                    if now >= requests.next() {
                        if let Err(e) = client.input(rfb::Input::Refresh) {
                            failed = Some(e);
                            break;
                        }
                        requests.sent(now);
                    }
                    let next = requests.next();
                    wake = Some(wake.map_or(next, |w: Instant| w.min(next)));
                }
            }
            tokio::select! {
                biased;
                cmd = rx.recv() => match cmd {
                    // The entry in `AppState::vnc` is gone: the session is closed.
                    None => break,
                    Some(Command::Input(input)) => {
                        if let Err(e) = client.input(input) {
                            failed = Some(e);
                            break;
                        }
                    }
                    Some(Command::Redraw) => {
                        if !hand_over(client.whole(), &on_event, &flow) {
                            end_reason = NO_INTERFACE.to_owned();
                            break;
                        }
                    }
                    Some(Command::Visible(v)) => visible = v,
                },
                _ = flow.wait(|| true), if congested => {}
                () = until(wake), if wake.is_some() => {}
                got = client.next(), if !congested => match got {
                    Ok(rfb::Progress::Started) => {}
                    Ok(rfb::Progress::Answered { changed }) => {
                        requests.answered(Instant::now(), changed);
                    }
                    Err(e) => {
                        failed = Some(e);
                        break;
                    }
                },
            }
        }
        let st = app.state::<AppState>();
        if let Some(e) = failed {
            // Closing the tab drops the sender first; the end then is not the server's.
            if alive() {
                end_reason = e.to_string();
                let msg = serde_json::json!({ "t": "closed", "reason": end_reason }).to_string();
                let _ = on_event.send(InvokeResponseBody::Json(msg));
            }
        }
        st.log(format!(
            "VNC: {who}: session ended after {}: {end_reason}",
            duration_text(opened_at.elapsed())
        ));
        st.vnc.lock().expect("vnc").remove(&id);
        st.vnc_flow.lock().expect("flow").remove(&id);
        client.close().await;
        if let Some(s) = tunnel {
            s.disconnect().await;
            st.log(format!("SSH tunnel: {who}: closed"));
        }
    });
    Ok(id)
}

/// Opens the TCP connection to the server. The error is an entry for the log and a message for the
/// user.
async fn dial(host: &str, port: u16) -> Result<tokio::net::TcpStream, (String, String)> {
    let connecting = tokio::net::TcpStream::connect((host, port));
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, connecting)
        .await
        .map_err(|_| {
            (
                "no connection in time".to_owned(),
                lang::tr!(
                    "Connecting to {}:{} timed out.",
                    "Czas na połączenie z {}:{} minął.",
                    host,
                    port
                ),
            )
        })?
        .map_err(|e| {
            (
                format!("cannot connect: {e}"),
                lang::tr!(
                    "Cannot connect to {}:{}: {}",
                    "Nie można połączyć się z {}:{}: {}",
                    host,
                    port,
                    e
                ),
            )
        })?;
    let _ = tcp.set_nodelay(true);
    watch_connection(&tcp);
    Ok(tcp)
}

/// The update requests on the way to the server and back.
///
/// Nothing in an answer says which request it is for. A server that has two of them when something
/// changes answers both at once, and without that being noticed the second one would be waited for
/// without end, with one request on the way instead of two. A slow server that reads one message
/// per update answers each one, so an answer is counted for a second request only with care
/// (`doubtful`): taking too many for answered would fill the queue of such a server, and the keys
/// and the mouse wait in the same queue.
struct Requests {
    /// When the unanswered ones were sent, at most two.
    waiting: VecDeque<Instant>,
    /// Those taken for answered together with an earlier one; an answer of their own may still come.
    doubtful: u32,
    /// The time to the last answer.
    latest: Duration,
    last: Instant,
    /// The shortest time to an answer. The rest of it is the time without changes on the screen
    /// and the work of the server, so only the minimum says how far the server is.
    nearest: Duration,
    /// The time from the last request to the next one.
    gap: Duration,
}

impl Requests {
    /// One request sent.
    fn started(now: Instant) -> Self {
        Self {
            waiting: VecDeque::from([now]),
            doubtful: 0,
            latest: Duration::ZERO,
            last: now,
            nearest: Duration::MAX,
            gap: FRAME,
        }
    }

    fn far(&self) -> bool {
        self.nearest >= FAR && self.nearest != Duration::MAX
    }

    /// When the next one may be sent, unless an answer comes earlier.
    fn next(&self) -> Instant {
        if self.waiting.len() > usize::from(self.far()) {
            self.last + REFRESH_AGAIN
        } else {
            self.last + self.gap
        }
    }

    fn sent(&mut self, now: Instant) {
        // Not answered for so long: nothing changes on the screen, or the request is lost. The
        // oldest one stays, because a change right after this moment is the answer to it, and
        // measured from the new one the server would look near.
        if now >= self.last + REFRESH_AGAIN {
            self.waiting.truncate(1);
            self.doubtful = 0;
        }
        self.waiting.push_back(now);
        self.last = now;
    }

    fn answered(&mut self, now: Instant, changes: bool) {
        self.gap = if changes { FRAME } else { EMPTY };
        let Some(time) = self.waiting.front().map(|sent| now.duration_since(*sent)) else {
            return;
        };
        // Too early for the oldest one here, so this is the own answer of a doubtful one.
        if self.doubtful > 0 && time < self.nearest {
            self.doubtful -= 1;
            return;
        }
        self.waiting.pop_front();
        self.nearest = self.nearest.min(time);
        if !self.far() {
            self.waiting.clear();
            self.doubtful = 0;
        }
        // The others had reached the server before it answered when they were sent long enough ago.
        // A slow answer looks the same, so with one already in doubt it takes a longer silence.
        while let Some(sent) = self.waiting.front() {
            let age = now.duration_since(*sent);
            let quiet = age >= self.latest.saturating_mul(2);
            if age < self.nearest || (self.doubtful > 0 && !quiet) {
                break;
            }
            self.waiting.pop_front();
            self.doubtful += 1;
        }
        self.latest = time;
    }
}

/// Waits until the moment, when there is one.
async fn until(moment: Option<Instant>) {
    if let Some(at) = moment {
        tokio::time::sleep_until(at.into()).await;
    }
}

/// Which login data comes from a folder instead of the host.
struct Inherited {
    password: bool,
    username: bool,
}

/// Makes a silent loss of the network end the session: without it the image freezes and the
/// keys go nowhere until the system gives up, about 15 minutes on Linux.
fn watch_connection(tcp: &tokio::net::TcpStream) {
    let socket = socket2::SockRef::from(tcp);
    // Elsewhere only the number of lost probes counts, so more of them would end a session sooner.
    let (first, next) = if cfg!(target_os = "linux") {
        (TCP_PROBE_AFTER, TCP_PROBE_EVERY)
    } else {
        (TCP_TIMEOUT, TCP_TIMEOUT / 3)
    };
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(first)
        .with_interval(next);
    let _ = socket.set_tcp_keepalive(&keepalive);
    // Keepalive does not work while sent data waits for a confirmation, and the loop sends a
    // request every second.
    #[cfg(target_os = "linux")]
    let _ = socket.set_tcp_user_timeout(Some(TCP_TIMEOUT));
}

/// Sends the changes; `false` when the interface no longer receives the session.
fn hand_over(
    updates: Vec<rfb::Update>,
    on_event: &Channel<InvokeResponseBody>,
    flow: &Flow,
) -> bool {
    updates.into_iter().all(|u| send_update(u, on_event, flow))
}

fn control_size(kind: &str, width: u16, height: u16) -> String {
    serde_json::json!({ "t": kind, "width": width, "height": height }).to_string()
}

/// Image frame for the interface: `x, y, width, height` as little endian `u16`, then RGBA (the
/// same frame as an RDP image, see `connectRdp` in `api.ts`).
fn frame(x: u16, y: u16, width: u16, height: u16, rgba: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(8 + rgba.len());
    for v in [x, y, width, height] {
        body.extend_from_slice(&v.to_le_bytes());
    }
    body.extend_from_slice(rgba);
    body
}

/// Sends one change; `false` when the interface no longer receives the session.
fn send_update(u: rfb::Update, on_event: &Channel<InvokeResponseBody>, flow: &Flow) -> bool {
    let sent = match u {
        rfb::Update::Resized { width, height } => {
            flow.fit_desktop(width, height);
            on_event.send(InvokeResponseBody::Json(control_size(
                "resized", width, height,
            )))
        }
        rfb::Update::Image {
            x,
            y,
            width,
            height,
            rgba,
        } => {
            let body = frame(x, y, width, height, &rgba);
            // Counted before sending, as for RDP: the acknowledgment may come back first.
            flow.sent(body.len() as u64);
            on_event.send(InvokeResponseBody::Raw(body))
        }
        rfb::Update::Cursor {
            hot_x,
            hot_y,
            width,
            height,
            rgba,
        } => {
            let msg = serde_json::json!({
                "t": "pointer", "width": width, "height": height,
                "hot_x": hot_x, "hot_y": hot_y, "rgba": rgba,
            });
            on_event.send(InvokeResponseBody::Json(msg.to_string()))
        }
        rfb::Update::CursorDefault => on_event.send(InvokeResponseBody::Json(
            r#"{"t":"pointer_default"}"#.into(),
        )),
    };
    sent.is_ok()
}

/// Input from the interface, in order (a synchronous command, like `rdp_send`, so that events do
/// not overtake each other).
#[tauri::command]
pub fn vnc_send(state: State<'_, AppState>, id: Uuid, input: VncInput) -> Result<(), String> {
    let cmd = match input {
        VncInput::Key { keysym, down } => Command::Input(rfb::Input::Key { keysym, down }),
        VncInput::Pointer { x, y, buttons } => {
            Command::Input(rfb::Input::Pointer { x, y, buttons })
        }
        VncInput::Refresh => Command::Redraw,
        VncInput::Visible { visible } => Command::Visible(visible),
    };
    let map = state.vnc.lock().expect("vnc");
    let live = map.get(&id).ok_or(lang::pick(
        "The VNC session has ended.",
        "Sesja VNC się zakończyła.",
    ))?;
    live.commands.send(cmd).map_err(|_| {
        lang::pick("The VNC session has ended.", "Sesja VNC się zakończyła.").to_string()
    })
}

/// The interface received `bytes` bytes of the image.
#[tauri::command]
pub fn vnc_ack(state: State<'_, AppState>, id: Uuid, bytes: u64) {
    let flow = state.vnc_flow.lock().expect("flow").get(&id).cloned();
    if let Some(flow) = flow {
        flow.ack(bytes);
    }
}

/// Closes a VNC session: its loop ends when the entry is gone.
#[tauri::command]
pub fn vnc_close(state: State<'_, AppState>, id: Uuid) {
    state.vnc.lock().expect("vnc").remove(&id);
    state.vnc_flow.lock().expect("flow").remove(&id);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_from_the_interface_is_tagged() {
        let key: VncInput =
            serde_json::from_str(r#"{"t":"key","keysym":65307,"down":true}"#).unwrap();
        assert!(matches!(
            key,
            VncInput::Key {
                keysym: 0xff1b,
                down: true
            }
        ));
        let ptr: VncInput =
            serde_json::from_str(r#"{"t":"pointer","x":10,"y":20,"buttons":1}"#).unwrap();
        assert!(matches!(
            ptr,
            VncInput::Pointer {
                x: 10,
                y: 20,
                buttons: 1
            }
        ));
        let hidden: VncInput = serde_json::from_str(r#"{"t":"visible","visible":false}"#).unwrap();
        assert!(matches!(hidden, VncInput::Visible { visible: false }));
        assert!(serde_json::from_str::<VncInput>(r#"{"t":"clip","text":"x"}"#).is_err());
    }

    #[test]
    fn a_far_server_has_two_requests_on_the_way() {
        let ms = Duration::from_millis;
        let start = Instant::now();
        // A near one: the next request only after the answer and not before a frame passes.
        let mut near = Requests::started(start);
        assert_eq!(near.next(), start + REFRESH_AGAIN);
        near.answered(start + ms(5), true);
        assert_eq!(near.next(), start + FRAME);
        near.sent(start + FRAME);
        assert_eq!(near.next(), start + FRAME + REFRESH_AGAIN);
        // The first answer of 50 ms allows the second request.
        let mut far = Requests::started(start);
        far.answered(start + ms(50), true);
        far.sent(start + ms(50));
        assert_eq!(far.next(), start + ms(50) + FRAME);
        far.sent(start + ms(66));
        assert_eq!(far.next(), start + ms(66) + REFRESH_AGAIN);
        far.answered(start + ms(100), true);
        assert_eq!(far.next(), start + ms(66) + FRAME);
        // A fast answer shows that the server is near after all.
        far.answered(start + ms(70), true);
        far.sent(start + ms(110));
        assert_eq!(far.next(), start + ms(110) + REFRESH_AGAIN);
        // One that answers without any change is asked less often.
        near.answered(start + ms(20), false);
        assert_eq!(near.next(), start + FRAME + EMPTY);
        // Lost requests do not block the next ones.
        far.sent(start + ms(1110));
        assert_eq!(far.next(), start + ms(1110) + REFRESH_AGAIN);
        far.answered(start + ms(1115), true);
        assert_eq!(far.next(), start + ms(1110) + FRAME);
    }

    /// A server 100 ms away with two requests on the way, sent at 100 and 116 ms.
    fn far_server(start: Instant) -> Requests {
        let ms = Duration::from_millis;
        let mut requests = Requests::started(start);
        requests.answered(start + ms(100), true);
        requests.sent(start + ms(100));
        requests.sent(start + ms(116));
        requests
    }

    #[test]
    fn one_answer_to_two_requests_leaves_none_waiting() {
        let ms = Duration::from_millis;
        let start = Instant::now();
        let mut far = far_server(start);
        // Nothing changed for a while, then one answer for both.
        far.answered(start + ms(500), true);
        assert!(far.waiting.is_empty());
        // Then changes all the time: an answer for each.
        far.sent(start + ms(500));
        assert_eq!(far.next(), start + ms(516));
        far.sent(start + ms(516));
        far.answered(start + ms(600), true);
        far.sent(start + ms(600));
        far.answered(start + ms(616), true);
        far.sent(start + ms(616));
        assert_eq!(far.waiting.len(), 2);
        // Another silence.
        far.answered(start + ms(1000), true);
        assert!(far.waiting.is_empty());
        // The second request had its own answer after all, delayed on the way: it answers none of
        // the later ones and does not make the server look near.
        let mut far = far_server(start);
        far.answered(start + ms(230), true);
        assert!(far.waiting.is_empty());
        far.sent(start + ms(230));
        far.answered(start + ms(232), true);
        assert_eq!(far.waiting.len(), 1);
        assert_eq!(far.nearest, ms(100));
    }

    #[test]
    fn a_change_right_after_a_repeated_request_does_not_make_the_server_near() {
        let ms = Duration::from_millis;
        let start = Instant::now();
        let mut far = far_server(start);
        assert_eq!(far.next(), start + ms(1116));
        far.sent(start + ms(1116));
        far.answered(start + ms(1121), true);
        assert_eq!(far.nearest, ms(100));
        // The repeated one was still on the way, so there is room for one more.
        assert_eq!(far.next(), start + ms(1116) + FRAME);
    }

    #[test]
    fn a_slow_server_gets_no_queue_of_requests() {
        let ms = Duration::from_millis;
        let start = Instant::now();
        // Answers in 40 ms at first, and then every request on its own, one in 100 ms.
        let mut requests = Requests::started(start);
        requests.answered(start + ms(40), true);
        let mut queued = 0;
        for at in 40..60_000 {
            let now = start + ms(at);
            if at % 100 == 0 && queued > 0 {
                queued -= 1;
                requests.answered(now, true);
            }
            if now >= requests.next() {
                requests.sent(now);
                queued += 1;
            }
            assert!(queued <= 3, "{queued} requests after {at} ms");
        }
        assert!(queued > 0);
    }

    #[tokio::test]
    async fn a_silent_connection_is_watched() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        watch_connection(&tcp);
        let socket = socket2::SockRef::from(&tcp);
        assert!(socket.keepalive().unwrap());
        #[cfg(target_os = "linux")]
        {
            let limit = socket.tcp_user_timeout().unwrap().unwrap();
            assert_eq!(limit, TCP_TIMEOUT);
            // One lost probe is not a lost connection.
            let first = socket.tcp_keepalive_time().unwrap();
            let next = socket.tcp_keepalive_interval().unwrap();
            assert!(first + next * 3 < limit, "{first:?}, then every {next:?}");
        }
    }

    #[test]
    fn frames_match_the_rdp_layout() {
        let f = frame(1, 2, 1, 1, &[9, 8, 7, 255]);
        assert_eq!(f, vec![1, 0, 2, 0, 1, 0, 1, 0, 9, 8, 7, 255]);
    }
}
