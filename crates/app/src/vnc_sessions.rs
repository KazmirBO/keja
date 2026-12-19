//! VNC sessions: the `rfb` client in the application process, the image to the frontend through
//! `ipc::Channel` in the same frames as RDP, with the same flow control (`Flow`).
//!
//! One task owns the client: it waits for the server's events and, between them, sends the input
//! from the interface (`vnc-rs` would make input from another task wait for the next event). The
//! server sends an update only when asked, and the loop asks only while the interface keeps up.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use model::{Id, Protocol};
use serde::Deserialize;
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::{AppHandle, Manager, State};
use tokio::sync::mpsc;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::flow::{Flow, RDP_WINDOW};
use crate::sessions::{CLOSED_IN_PROGRAM, duration_text, session_tag};
use crate::state::AppState;

/// Time for the TCP connection to the server (or to the local end of the tunnel).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// How often the loop asks for the changes of the screen (at most one request at a time).
const REFRESH_EVERY: Duration = Duration::from_millis(33);
/// A request the server has not answered for this long is sent again (a server that drops an
/// incremental request would otherwise freeze the image).
const REFRESH_AGAIN: Duration = Duration::from_secs(1);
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
}

/// Input from the interface.
#[derive(Debug, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum VncInput {
    Key { keysym: u32, down: bool },
    Pointer { x: u16, y: u16, buttons: u8 },
    Refresh,
}

/// Connects a VNC host: directly or through an SSH tunnel of its bastions. A server that requires
/// a password, when none is saved or the saved one is rejected, gives `NEEDS_PASSWORD:`; the
/// password given then is not saved.
#[tauri::command]
pub async fn connect_vnc(
    app: AppHandle,
    state: State<'_, AppState>,
    host_id: Id,
    password: Option<String>,
    on_event: Channel<InvokeResponseBody>,
) -> Result<Uuid, String> {
    // Read before the first `await`, as for SSH and RDP: a reload or a lock during connecting
    // closes the new session below.
    let reloads = state.reloads.load(Ordering::SeqCst);
    let locks = state.locks.load(Ordering::SeqCst);
    let asked = password.as_deref().is_some_and(|p| !p.is_empty());
    let (host, port, creds, bastions, keepalive_secs) = state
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
            let password = password
                .clone()
                .filter(|p| !p.is_empty())
                .or_else(|| r.fields.password.clone())
                .map(Zeroizing::new);
            let creds = rfb::Credentials {
                password,
                username: r.fields.username.clone(),
            };
            let bastions = crate::sessions::bastion_plans(doc, host_id)?;
            Ok((
                host.address.clone(),
                r.port,
                creds,
                bastions,
                doc.settings.ssh_keepalive_secs,
            ))
        })
        .await?;
    let id = Uuid::new_v4();
    let who = format!("{host} [{}]", session_tag(id));
    state.log(format!("VNC: connecting to {who}, port {port}"));
    let tunnel =
        crate::sessions::open_tunnel(&app, bastions, keepalive_secs, &who, reloads, &host, port)
            .await?;
    let target = match &tunnel {
        Some(t) => ("127.0.0.1".to_owned(), t.port()),
        None => (host.clone(), port),
    };
    let tcp = match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(&target))
        .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            state.log(format!("VNC: {who}: cannot connect: {e}"));
            return Err(lang::tr!(
                "Cannot connect to {}:{}: {}",
                "Nie można połączyć się z {}:{}: {}",
                host,
                port,
                e
            ));
        }
        Err(_) => {
            state.log(format!("VNC: {who}: no connection in time"));
            return Err(lang::tr!(
                "Connecting to {}:{} timed out.",
                "Czas na połączenie z {}:{} minął.",
                host,
                port
            ));
        }
    };
    let _ = tcp.set_nodelay(true);
    let had_password = creds.password.is_some();
    let started = Instant::now();
    let mut client = match rfb::Client::connect(tcp, creds).await {
        Ok(c) => c,
        Err(e) => {
            state.log(format!("VNC: {who}: {e}"));
            if let Some(t) = tunnel {
                t.close().await;
            }
            return Err(if e.password_may_help() && !asked {
                if !had_password {
                    state.log(format!(
                        "VNC: {who}: no saved password, the program asks for one and will connect again"
                    ));
                }
                format!("NEEDS_PASSWORD:{e}")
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
    let flow = Arc::new(Flow::new(RDP_WINDOW));
    state
        .vnc_flow
        .lock()
        .expect("flow")
        .insert(id, flow.clone());
    let locked = state.inner.lock().await.is_none();
    if locked
        || state.locks.load(Ordering::SeqCst) != locks
        || state.reloads.load(Ordering::SeqCst) != reloads
    {
        state.vnc.lock().expect("vnc").remove(&id);
        state.vnc_flow.lock().expect("flow").remove(&id);
        client.close().await;
        if let Some(t) = tunnel {
            t.close().await;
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
                },
                _ = tick.tick() => {
                    if !alive() {
                        break;
                    }
                    let due = requested.is_none_or(|t| t.elapsed() >= REFRESH_AGAIN);
                    if !congested && due {
                        if let Err(e) = client.input(rfb::Input::Refresh).await {
                            failed = Some(e);
                            break;
                        }
                        requested = Some(Instant::now());
                    }
                }
                got = client.next(), if !congested => match got {
                    Ok(updates) => {
                        let mut gone = false;
                        for u in updates {
                            if matches!(u, rfb::Update::Image { .. } | rfb::Update::Resized { .. }) {
                                requested = None;
                            }
                            if !send_update(u, &on_event, &flow) {
                                gone = true;
                                break;
                            }
                        }
                        if gone {
                            end_reason = NO_INTERFACE.to_owned();
                            break;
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
        if let Some(t) = tunnel {
            t.close().await;
            st.log(format!("SSH tunnel: {who}: closed"));
        }
    });
    Ok(id)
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
        rfb::Update::Resized { width, height } => on_event.send(InvokeResponseBody::Json(
            control_size("resized", width, height),
        )),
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
        rfb::Update::Bell => Ok(()),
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
        assert!(serde_json::from_str::<VncInput>(r#"{"t":"clip","text":"x"}"#).is_err());
    }

    #[test]
    fn frames_match_the_rdp_layout() {
        let f = frame(1, 2, 1, 1, &[9, 8, 7, 255]);
        assert_eq!(f, vec![1, 0, 2, 0, 1, 0, 1, 0, 9, 8, 7, 255]);
    }
}
