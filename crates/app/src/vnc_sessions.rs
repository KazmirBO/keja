//! VNC sessions: the `rfb` client in the application process, the image to the frontend through
//! `ipc::Channel` in the same frames as RDP, with the same flow control (`Flow`).
//!
//! One task owns the client: it waits for the server's events and, between them, sends the input
//! from the interface (`vnc-rs` would make input from another task wait for the next event). The
//! server sends an update only when asked, and the loop asks only while the interface keeps up and
//! shows the session. The changes gather in the client and go to the interface together, at most
//! once per `REFRESH_EVERY`, however many messages the server splits them into.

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
/// How often the loop asks for the changes of the screen (at most one request at a time) and hands
/// them to the interface.
const REFRESH_EVERY: Duration = Duration::from_millis(33);
/// A request the server has not answered for this long is sent again (a server that drops an
/// incremental request would otherwise freeze the image).
const REFRESH_AGAIN: Duration = Duration::from_secs(1);
/// Time after which a connection without any answer from the other end is broken.
const TCP_TIMEOUT: Duration = Duration::from_secs(30);
const NO_INTERFACE: &str = "the interface no longer receives the session";

/// A running VNC session in `AppState::vnc`. Taking it out of the map drops the sender, which ends
/// the session loop.
pub struct VncLive {
    commands: mpsc::UnboundedSender<Command>,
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
                    .or_else(|| r.fields.password.clone())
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
            } else if matches!(e, rfb::Error::Unsupported) && inherited.username {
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
        let mut tick = tokio::time::interval(REFRESH_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // The time of the unanswered update request; `None` when none is pending.
        let mut requested: Option<Instant> = None;
        let mut visible = true;
        // When the changes were last handed to the interface.
        let mut handed = opened_at;
        let mut end_reason = CLOSED_IN_PROGRAM.to_owned();
        let mut failed = None;
        loop {
            let congested = flow.congested();
            tokio::select! {
                biased;
                cmd = rx.recv() => match cmd {
                    None => break,
                    Some(Command::Input(input)) => {
                        if let Err(e) = client.input(input).await {
                            failed = Some(e);
                            break;
                        }
                    }
                    Some(Command::Redraw) => {
                        if !send_whole(&client, &on_event, &flow) {
                            end_reason = NO_INTERFACE.to_owned();
                            break;
                        }
                    }
                    Some(Command::Visible(v)) => visible = v,
                },
                _ = tick.tick() => {
                    if !alive() {
                        break;
                    }
                    if !congested && client.has_updates() {
                        handed = Instant::now();
                        if !hand_over(&mut client, &on_event, &flow) {
                            end_reason = NO_INTERFACE.to_owned();
                            break;
                        }
                    }
                    let due = requested.is_none_or(|t| t.elapsed() >= REFRESH_AGAIN);
                    if visible && !congested && due {
                        if let Err(e) = client.input(rfb::Input::Refresh).await {
                            failed = Some(e);
                            break;
                        }
                        requested = Some(Instant::now());
                    }
                }
                got = client.next(), if !congested => match got {
                    Ok(answer) => {
                        if answer {
                            requested = None;
                        }
                        // A single change (a typed letter) does not wait for the tick, the rest
                        // of a larger one gathers until it.
                        if client.has_updates() && handed.elapsed() >= REFRESH_EVERY {
                            handed = Instant::now();
                            if !hand_over(&mut client, &on_event, &flow) {
                                end_reason = NO_INTERFACE.to_owned();
                                break;
                            }
                        }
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

/// Which login data comes from a folder instead of the host.
struct Inherited {
    password: bool,
    username: bool,
}

/// Makes a silent loss of the network end the session: without it the image freezes and the
/// keys go nowhere until the system gives up, about 15 minutes on Linux.
fn watch_connection(tcp: &tokio::net::TcpStream) {
    let socket = socket2::SockRef::from(tcp);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(TCP_TIMEOUT)
        .with_interval(TCP_TIMEOUT / 3);
    let _ = socket.set_tcp_keepalive(&keepalive);
    // Keepalive does not work while sent data waits for a confirmation, and the loop sends a
    // request every second.
    #[cfg(target_os = "linux")]
    let _ = socket.set_tcp_user_timeout(Some(TCP_TIMEOUT));
}

/// Sends the gathered changes; `false` when the interface no longer receives the session.
fn hand_over(
    client: &mut rfb::Client,
    on_event: &Channel<InvokeResponseBody>,
    flow: &Flow,
) -> bool {
    client
        .take_updates()
        .into_iter()
        .all(|u| send_update(u, on_event, flow))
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

fn send_whole(client: &rfb::Client, on_event: &Channel<InvokeResponseBody>, flow: &Flow) -> bool {
    let (width, height) = client.size();
    let body = frame(0, 0, width, height, client.image());
    flow.sent(body.len() as u64);
    on_event.send(InvokeResponseBody::Raw(body)).is_ok()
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
        assert_eq!(socket.tcp_user_timeout().unwrap(), Some(TCP_TIMEOUT));
    }

    #[test]
    fn frames_match_the_rdp_layout() {
        let f = frame(1, 2, 1, 1, &[9, 8, 7, 255]);
        assert_eq!(f, vec![1, 0, 2, 0, 1, 0, 1, 0, 9, 8, 7, 255]);
    }
}
