//! RDP sessions: the `rdp-worker` helper process, the image to the frontend through `ipc::Channel`.
//!
//! Two kinds of messages flow to the frontend: JSON with control events and raw image bytes
//! (`x,y,w,h` as `u16 LE`, then RGBA).

use model::{Id, Protocol};
use rdp::{
    CardRedirect, ConnectParams, Event, FromWorker, LinkProfile, Pointer, RdpClient, ToWorker,
};
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::{AppHandle, Manager, State};
use tokio::sync::mpsc::channel;
use uuid::Uuid;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::attempt::Attempt;
use crate::clipboard::{self, Arrived, ClipSync, Outcome, Put, Ready, Resume};
use crate::flow::Flow;
use crate::sessions::{CLOSED_IN_PROGRAM, Peer, ask_trust, duration_text, session_tag};
use crate::state::AppState;

/// The basic and the largest interval between checks of the local clipboard.
const CLIP_POLL: Duration = Duration::from_secs(1);
/// End of a session whose view the interface no longer receives (e.g. the window was closed).
const NO_INTERFACE: &str = "the interface no longer receives the session";
const CLIP_POLL_MAX: Duration = Duration::from_secs(10);
/// How often the files that were on the clipboard when their session ended are checked. They are
/// removed when the clipboard does not point at them any more.
const LEFTOVER_CHECK: Duration = Duration::from_secs(2 * 60 * 60);

/// Interval until the next check of the local clipboard. A check reads and hashes the whole
/// contents, and with a big image takes hundreds of milliseconds, so the interval grows with the
/// cost of the last read so that checking takes at most about 5% of the time. The return of focus
/// to the session checks the clipboard right away (`rdp_clipboard_focus`), so a longer interval
/// delays only changes made in the background.
fn clip_poll_delay(cost: Duration) -> Duration {
    cost.saturating_mul(20).clamp(CLIP_POLL, CLIP_POLL_MAX)
}

/// Desktop the interface asks for: the size in physical pixels and the scale of the screen in
/// percent.
#[derive(Clone, Copy, serde::Deserialize)]
pub struct Desktop {
    width: u16,
    height: u16,
    scale: u16,
}

#[tauri::command]
pub async fn connect_rdp(
    app: AppHandle,
    state: State<'_, AppState>,
    host_id: Id,
    desktop: Desktop,
    password: Option<String>,
    attempt: Option<Uuid>,
    on_event: Channel<InvokeResponseBody>,
) -> Result<Uuid, String> {
    // Before the first `await`, like the lock counter below.
    let (attempt, _running) = Attempt::begin(&state, attempt);
    // A lock and a new unlock during connecting leave the file unlocked,
    // but the interface dropped the tabs of the sessions from before the lock.
    let locks = state.locks.load(Ordering::SeqCst);
    // Read before the document lock, so that the two locks are never held together.
    let hardware_decoding = state.config.lock().expect("config").hardware_acceleration;
    let (mut params, clipboard, peer, bastions, keepalive_secs) = state
        .read(|doc| {
            let host = doc.tree.host(host_id).ok_or(lang::pick("No such host", "Nie ma takiego hosta"))?;
            if host.protocol != Protocol::Rdp {
                return Err(lang::pick("This host does not use RDP.", "Ten host nie używa RDP.").to_string());
            }
            let r = doc.tree.resolve(host_id).map_err(|e| e.to_string())?;
            let username = r.fields.username.clone().ok_or_else(|| {
                lang::tr!(
                    "Host {} has no user set. Set it in the host editor.", "Host {} nie ma ustawionego użytkownika. Ustaw go w edycji hosta.",
                    host.name
                )
            })?;
            // A password given when connecting takes priority and is not saved.
            let password = password
                .clone()
                .filter(|p| !p.is_empty())
                .or_else(|| r.fields.password.as_deref().map(str::to_owned))
                .ok_or_else(|| {
                    lang::tr!(
                        "NEEDS_PASSWORD:Host {} has no saved password, and RDP with NLA requires one.", "NEEDS_PASSWORD:Host {} nie ma zapisanego hasła, a RDP z NLA go wymaga.",
                        host.name
                    )
                })?;
            // The bastion chain of the host (its own or inherited, as for SSH): the session goes
            // through an SSH tunnel set up below.
            let bastions = crate::sessions::bastion_plans(doc, host_id)?;
            let params = ConnectParams {
                host: host.address.clone(),
                port: r.port,
                username,
                domain: r.fields.domain.clone(),
                password,
                kerberos: r.fields.rdp_kerberos.unwrap_or(false),
                kdc: r.fields.rdp_kdc.clone(),
                width: desktop.width.clamp(200, 8192),
                height: desktop.height.clamp(200, 8192),
                profile: link_profile(r.fields.rdp_profile, doc.settings.rdp_profile),
                webauthn: r.fields.rdp_webauthn.unwrap_or(false),
                smartcard: card_redirect(r.fields.rdp_smartcard),
                hardware_decoding,
                tunnel_port: None,
                audio: r.fields.rdp_audio.unwrap_or(true),
                scale: desktop.scale.clamp(100, 500),
                window: None,
                modern_tls: false,
            };
            let clipboard = r.fields.rdp_clipboard.unwrap_or(true);
            let peer = Peer::new(host.name.clone(), params.host.clone(), params.port, &bastions);
            Ok((params, clipboard, peer, bastions, doc.settings.ssh_keepalive_secs))
        })
        .await?;
    let (host, port) = (params.host.clone(), params.port);
    params.window = crate::hwkey::window_handle(&app).and_then(|w| i64::try_from(w).ok());
    params.modern_tls = state
        .rdp_modern_tls
        .lock()
        .expect("tls")
        .contains(&peer.address());
    // The identifier from the start: every entry of the session carries its tag, so that entries of
    // two sessions to one host (e.g. a reconnection while the old one is still closing) can be told
    // apart.
    let id = Uuid::new_v4();
    let who = format!("{host} [{}]", session_tag(id));
    state.log(format!("RDP: connecting to {who}, port {port}"));
    // Through a jump host the application connects the bastions over SSH and opens a local port
    // whose connections the last bastion forwards to the host; the process connects there. The
    // tunnel lives as long as the session (see the end of the event loop), and dropping it on an
    // early return disconnects the bastions.
    let tunnel =
        crate::sessions::open_tunnel(&app, bastions, keepalive_secs, &who, attempt, &host, port)
            .await?;
    params.tunnel_port = tunnel.as_ref().map(|t| t.port());

    let worker = rdp::find_worker().ok_or_else(|| {
        let msg = if cfg!(debug_assertions) {
            lang::pick("RDP process not found (rdp-worker in tools/rdp/target/<profile>). Build it: cargo build --manifest-path tools/rdp/Cargo.toml, or set MRM_RDP_WORKER.", "Nie znaleziono procesu RDP (rdp-worker w tools/rdp/target/<profil>). Zbuduj go: cargo build --manifest-path tools/rdp/Cargo.toml, albo ustaw MRM_RDP_WORKER.")
        } else {
            lang::pick("RDP process (keja-rdp-worker) not found next to the application. Install the application again, or when building from source copy the process next to the application file or point to it with the MRM_RDP_WORKER variable.", "Nie znaleziono procesu RDP (keja-rdp-worker) obok aplikacji. Zainstaluj aplikację ponownie, a przy budowie ze źródeł skopiuj proces obok pliku aplikacji albo wskaż go zmienną MRM_RDP_WORKER.")
        };
        state.log(format!("RDP {who}: {msg}"));
        msg.to_string()
    })?;
    // The process path in the log shows right away which binary serves the session.
    state.log(format!("RDP {who}: process {}", worker.display()));
    let flow = Arc::new(Flow::for_desktop(params.width, params.height));
    let (tx, mut rx) = channel(rdp::EVENT_QUEUE);
    let client = RdpClient::spawn(&worker, params, tx).map_err(|e| {
        state.log(format!("RDP {who}: cannot start the process: {e}"));
        lang::tr!(
            "Cannot start the RDP process: {e}",
            "Nie można uruchomić procesu RDP: {e}"
        )
    })?;
    state.rdp.lock().expect("rdp").insert(id, client.clone());
    let sync = Arc::new(ClipSync::new(
        state.data_dir.join("clip").join(id.to_string()),
    ));
    let clip = SessionClip {
        sync: sync.clone(),
        allowed: clipboard,
        app: app.clone(),
        host: who.clone(),
        on_event: on_event.clone(),
    };
    state
        .rdp_clip
        .lock()
        .expect("clip")
        .insert(id, clip.clone());
    state
        .rdp_flow
        .lock()
        .expect("flow")
        .insert(id, flow.clone());
    // A file lock first sets `inner` to `None`, and then empties the session maps (as with SSH). A
    // client inserted after the lock has to be closed here, before it is returned to the interface.
    // The same after an interface reload during connecting (`reset_after_reload`).
    let locked = state.inner.lock().await.is_none();
    if locked || state.locks.load(Ordering::SeqCst) != locks || attempt.over(&state) {
        state.rdp_clip.lock().expect("clip").remove(&id);
        state.rdp_flow.lock().expect("flow").remove(&id);
        let c = state.rdp.lock().expect("rdp").remove(&id);
        if let Some(c) = c {
            c.close();
        }
        return Err(crate::sessions::interrupted_message(locked).into());
    }

    // Checking the local clipboard while the session window has focus: changes are announced to the
    // server.
    {
        let (app, client, clip) = (app.clone(), client.clone(), clip.clone());
        tokio::spawn(async move {
            let mut delay = CLIP_POLL;
            loop {
                tokio::time::sleep(delay).await;
                if !app
                    .state::<AppState>()
                    .rdp
                    .lock()
                    .expect("rdp")
                    .contains_key(&id)
                {
                    break;
                }
                if !clip.sync.watching.load(Ordering::Relaxed) || !clip.enabled() {
                    delay = CLIP_POLL;
                    continue;
                }
                let (clip, client) = (clip.clone(), client.clone());
                let started = Instant::now();
                let _ =
                    tauri::async_runtime::spawn_blocking(move || clip.check_local(&client)).await;
                delay = clip_poll_delay(started.elapsed());
            }
        });
    }

    // The end of the event loop (session closed or the process died) cancels the open certificate
    // question.
    let (session_end, _) = tokio::sync::broadcast::channel::<()>(1);
    let opened_at = Instant::now();
    tokio::spawn(async move {
        // Why the loop ended, for the log; `None` when the entry was already written.
        let mut end_reason = Some("the events of the RDP process ended");
        // The handshake used modern ciphers. It counts for the next connections only when the
        // certificate is accepted (`rdp_modern_tls`): a stranger's server says nothing about ours.
        let mut modern_tls = false;
        while let Some(ev) = rx.recv().await {
            match ev {
                Event::Image(img) => {
                    let body = img.into_body();
                    // We count before sending: an acknowledgment from the interface may arrive
                    // before this loop gets back to work, and subtracted from the counter without
                    // this frame it would be clipped to zero and the frame's bytes would stay in
                    // the window for good.
                    flow.sent(body.len() as u64);
                    if on_event.send(InvokeResponseBody::Raw(body)).is_err() {
                        end_reason = Some(NO_INTERFACE);
                        break;
                    }
                    // After the window is exceeded we wait for acknowledgments from the interface;
                    // the end of the session (closing the tab, a file lock) interrupts the wait.
                    let alive = || {
                        app.state::<AppState>()
                            .rdp
                            .lock()
                            .expect("rdp")
                            .contains_key(&id)
                    };
                    if !flow.wait(alive).await {
                        end_reason = Some(CLOSED_IN_PROGRAM);
                        break;
                    }
                }
                // The mouse pointer is a control message: the interface does not acknowledge it, so
                // it does not count in `Flow`.
                Event::Pointer(p) => {
                    let msg = pointer_message(&p);
                    if on_event.send(InvokeResponseBody::Json(msg)).is_err() {
                        end_reason = Some(NO_INTERFACE);
                        break;
                    }
                }
                // The certificate question in a separate task: the loop keeps receiving events
                // (e.g. the death of the process), and the end of the session closes the trust
                // dialog instead of leaving it for 120 s.
                Event::Worker(FromWorker::Cert { fingerprint, .. }) => {
                    app.state::<AppState>().log(format!(
                        "RDP {who}: waiting for the answer about the certificate"
                    ));
                    let (app, peer, client) = (app.clone(), peer.clone(), client.clone());
                    let mut ended = session_end.subscribe();
                    tokio::spawn(async move {
                        let address = peer.address();
                        let accept = ask_trust(
                            app.clone(),
                            Protocol::Rdp,
                            peer,
                            model::RDP_CERT_ALGORITHM.into(),
                            fingerprint,
                            async move {
                                let _ = ended.recv().await;
                            },
                        )
                        .await;
                        if accept && modern_tls {
                            app.state::<AppState>()
                                .rdp_modern_tls
                                .lock()
                                .expect("tls")
                                .insert(address);
                        }
                        let _ = client.send(&ToWorker::Trust { accept });
                    });
                }
                // Diagnostic entries of the process stay in the application's log, the frontend
                // does not get them.
                Event::Worker(FromWorker::Log { message }) => {
                    app.state::<AppState>().log(format!("RDP {who}: {message}"));
                }
                // The decoder of the image goes to the log and on to the frontend (the session
                // bar shows whether the graphics card decodes).
                Event::Worker(FromWorker::Video { decoder, hardware }) => {
                    app.state::<AppState>().log(format!(
                        "RDP {who}: H.264 image decoded by {decoder} ({})",
                        if hardware {
                            "graphics card"
                        } else {
                            "processor"
                        }
                    ));
                    let json = serde_json::to_string(&FromWorker::Video { decoder, hardware })
                        .unwrap_or_default();
                    if on_event.send(InvokeResponseBody::Json(json)).is_err() {
                        end_reason = Some(NO_INTERFACE);
                        break;
                    }
                }
                Event::Worker(FromWorker::Tls { modern, summary }) => {
                    let st = app.state::<AppState>();
                    st.log(format!(
                        "RDP {who}: TLS {}: {summary}",
                        if modern {
                            "with the built-in library"
                        } else {
                            "with the system library, because the server has no modern ciphers"
                        }
                    ));
                    modern_tls = modern;
                    let json = serde_json::to_string(&FromWorker::Tls { modern, summary })
                        .unwrap_or_default();
                    if on_event.send(InvokeResponseBody::Json(json)).is_err() {
                        end_reason = Some(NO_INTERFACE);
                        break;
                    }
                }
                // We handle the clipboard on the backend side, the frontend sees only
                // notifications.
                Event::Worker(
                    FromWorker::ClipRemote { .. }
                    | FromWorker::ClipFailed { .. }
                    | FromWorker::ClipFiles { .. }
                    | FromWorker::ClipFilesDone { .. },
                )
                | Event::Clip { .. }
                    if !clip.enabled() => {}
                // The server asks for data and the clipboard is turned off: we answer with no data.
                Event::Worker(FromWorker::ClipRequest { kind }) if !clip.enabled() => {
                    let _ = client.send(&ToWorker::ClipData {
                        kind,
                        data: Vec::new(),
                    });
                }
                // Without focus a change of the remote clipboard waits for the return to the
                // session, so that a tab in the background does not replace the clipboard the user
                // is using in another program.
                Event::Worker(FromWorker::ClipRemote { kinds, files }) => {
                    if let Some(f) = sync.on_remote(kinds, files) {
                        let _ = client.send(&f.command());
                    }
                }
                Event::Clip { kind, data } => {
                    let outcome = sync.remote.lock().expect("clip").on_blob(kind, data);
                    clip.fetched(outcome, &client);
                }
                Event::Worker(FromWorker::ClipFailed { kind, too_large }) => {
                    let outcome = sync.remote.lock().expect("clip").on_failed(kind, too_large);
                    clip.fetched(outcome, &client);
                }
                Event::Worker(FromWorker::ClipFiles { files }) => {
                    if !files.is_empty() {
                        let dir = sync.next_download_dir();
                        let _ = client.send(&ToWorker::ClipDownload {
                            dir: dir.to_string_lossy().into_owned(),
                        });
                    }
                }
                Event::Worker(FromWorker::ClipFilesDone { paths }) => {
                    clip.arrived(Ready::Files(paths.into_iter().map(PathBuf::from).collect()));
                }
                Event::Worker(FromWorker::ClipRequest { kind }) => {
                    // The process passes at most one request at a time, and the task checks whether
                    // the session is still alive before it converts the data (image to DIB).
                    let (sync, client, app) = (sync.clone(), client.clone(), app.clone());
                    tauri::async_runtime::spawn_blocking(move || {
                        let alive = app
                            .state::<AppState>()
                            .rdp_clip
                            .lock()
                            .expect("clip")
                            .contains_key(&id);
                        if alive {
                            let _ = client.send(&sync.answer(kind));
                        }
                    });
                }
                Event::Worker(other) => {
                    // The process has the connection it needs.
                    if let (FromWorker::Connected { .. }, Some(t)) = (&other, &tunnel) {
                        t.stop_listening();
                    }
                    if let FromWorker::Connected { width, height }
                    | FromWorker::Resized { width, height } = other
                    {
                        flow.fit_desktop(width, height);
                    }
                    let done =
                        matches!(other, FromWorker::Closed { .. } | FromWorker::Error { .. });
                    // The process writes the reason in English to the log itself; the message of an
                    // error is in the language of the session.
                    let after = duration_text(opened_at.elapsed());
                    if let FromWorker::Error { message } = &other {
                        app.state::<AppState>()
                            .log(format!("RDP {who}: session ended after {after}: {message}"));
                    } else if done {
                        app.state::<AppState>()
                            .log(format!("RDP {who}: session ended after {after}"));
                    }
                    if done {
                        end_reason = None;
                    }
                    let json = serde_json::to_string(&other).unwrap_or_default();
                    if on_event.send(InvokeResponseBody::Json(json)).is_err() {
                        if !done {
                            end_reason = Some(NO_INTERFACE);
                        }
                        break;
                    }
                    if done {
                        break;
                    }
                }
            }
        }
        let _ = session_end.send(());
        let st = app.state::<AppState>();
        if let Some(reason) = end_reason {
            st.log(format!(
                "RDP {who}: session ended after {}: {reason}",
                duration_text(opened_at.elapsed())
            ));
        }
        st.rdp_clip.lock().expect("clip").remove(&id);
        st.rdp_flow.lock().expect("flow").remove(&id);
        if let Some(c) = st.rdp.lock().expect("rdp").remove(&id) {
            c.close();
        }
        // The key capture belongs to the session: it ends together with it.
        st.keys.release_for(id);
        tokio::spawn(clean_downloads(sync));
        if let Some(tunnel) = tunnel {
            tunnel.close().await;
            st.log(format!("SSH tunnel: {who}: closed"));
        }
    });
    Ok(id)
}

/// Removes the files downloaded through the clipboard of a session that has ended: those on the
/// clipboard only after they have been replaced there.
async fn clean_downloads(sync: Arc<ClipSync>) {
    let s = sync.clone();
    let mut left = tauri::async_runtime::spawn_blocking(move || s.close())
        .await
        .unwrap_or(false);
    while left {
        tokio::time::sleep(LEFTOVER_CHECK).await;
        let s = sync.clone();
        left = !tauri::async_runtime::spawn_blocking(move || s.remove_leftovers())
            .await
            .unwrap_or(true);
    }
}

/// Session clipboard: the sync state and the way to the diagnostic log and to the notifications in
/// the session view (needed also by the focus command, which sets data deferred without focus).
#[derive(Clone)]
pub struct SessionClip {
    pub sync: Arc<ClipSync>,
    /// The clipboard setting of the host (with inheritance) from the moment of connecting; the
    /// switch in the settings of the application stands above it.
    allowed: bool,
    app: AppHandle,
    host: String,
    on_event: Channel<InvokeResponseBody>,
}

impl SessionClip {
    fn enabled(&self) -> bool {
        self.allowed && clipboard_enabled(&self.app)
    }

    fn log(&self, e: &str) {
        self.app
            .state::<AppState>()
            .log(format!("RDP {}: clipboard: {e}", self.host));
    }

    fn notice(&self, message: &str) {
        let msg = serde_json::json!({ "t": "notice", "message": message });
        let _ = self
            .on_event
            .send(InvokeResponseBody::Json(msg.to_string()));
    }

    /// Checks the local clipboard (blocking). A change is announced to the server and wins over the
    /// deferred remote one; if there is none, the data fetched without focus is set or the deferred
    /// remote change is fetched. When the clipboard could not be read, both wait for the next check.
    fn check_local(&self, client: &RdpClient) {
        let change = self.sync.local_announcement();
        if change.too_large {
            self.notice(&clipboard::local_too_large());
        }
        if let Some(msg) = change.message {
            let _ = client.send(&msg);
            return;
        }
        match self.sync.take_pending() {
            Some(Resume::Fetch(f)) => {
                let _ = client.send(&f.command());
            }
            Some(Resume::Put(ready, number)) => self.put(ready, number),
            None => {}
        }
    }

    /// Next step after data of the remote clipboard came or failed.
    fn fetched(&self, outcome: Outcome, client: &RdpClient) {
        match outcome {
            // Without focus the data waits for it to return (see `ClipSync::arrived`).
            Outcome::Set(item) => self.arrived(Ready::Item(item)),
            Outcome::Fetch(kind) => {
                let _ = client.send(&ToWorker::ClipFetch { kind });
            }
            Outcome::TooLarge => self.notice(&clipboard::remote_too_large()),
            Outcome::Unusable => self.log("no format of the remote clipboard could be used"),
            Outcome::Ignore => {}
        }
    }

    /// Data from the remote clipboard arrived: with focus it goes to the local clipboard (in the
    /// background), without focus it waits ready for focus to return, and the user gets a
    /// notification about it.
    fn arrived(&self, ready: Ready) {
        let files = match &ready {
            Ready::Files(paths) => Some(paths.len()),
            Ready::Item(_) => None,
        };
        match self.sync.arrived(ready) {
            Arrived::Apply(ready, number) => {
                let clip = self.clone();
                tauri::async_runtime::spawn_blocking(move || clip.put(ready, number));
            }
            Arrived::Held => self.held(files),
            Arrived::Superseded => {}
        }
    }

    /// Data waits for the focus; `files` is the number of items when these are files.
    fn held(&self, files: Option<usize>) {
        // Focus has just returned, so the data goes in after the check of the local clipboard.
        if self.sync.watching.load(Ordering::Relaxed) {
            return;
        }
        self.notice(&match files {
            Some(count) => lang::tr!(
                "Items from the remote session clipboard were downloaded ({count}). They will go to the clipboard when you return to the session window.", "Pobrano elementy ze schowka zdalnej sesji ({count}). Trafią do schowka po powrocie do okna sesji."
            ),
            None => lang::pick("Data from the remote session clipboard will go to the clipboard when you return to the session window.", "Dane ze schowka zdalnej sesji trafią do schowka po powrocie do okna sesji.")
                .to_string(),
        });
    }

    /// Puts ready data on the local clipboard (blocking, called from `spawn_blocking`).
    fn put(&self, ready: Ready, number: u64) {
        let files = match &ready {
            Ready::Files(paths) => Some(paths.len()),
            Ready::Item(_) => None,
        };
        match (self.sync.put(ready, number), files) {
            // The notification only after setting: earlier it also went out when the system
            // clipboard refused, and the old contents stayed on the clipboard.
            (Put::Done, Some(count)) => self.notice(&lang::tr!(
                "Items from the remote session were copied to the clipboard ({count}).",
                "Skopiowano do schowka elementy ze zdalnej sesji ({count})."
            )),
            (Put::Failed(e), files) => {
                self.log(&e);
                if files.is_some() {
                    self.notice(lang::pick(
                        "Could not put the items from the remote session into the clipboard.",
                        "Nie udało się wstawić do schowka elementów ze zdalnej sesji.",
                    ));
                }
            }
            (Put::Held, files) => self.held(files),
            (Put::Done, None) | (Put::Superseded, _) => {}
        }
    }
}

/// Card reader redirection: off until some level sets it.
fn card_redirect(resolved: Option<model::CardRedirect>) -> CardRedirect {
    match resolved.unwrap_or_default() {
        model::CardRedirect::Off => CardRedirect::Off,
        model::CardRedirect::On => CardRedirect::On,
        model::CardRedirect::Neutral => CardRedirect::Neutral,
    }
}

/// Link profile of the session: the value resolved for the host, and when no level sets it, the
/// default from the settings.
fn link_profile(resolved: Option<model::LinkProfile>, default: model::LinkProfile) -> LinkProfile {
    match resolved.unwrap_or(default) {
        model::LinkProfile::Fast => LinkProfile::Fast,
        model::LinkProfile::Slow => LinkProfile::Slow,
    }
}

/// The largest side of a CSS cursor that browsers accept (a bigger one is sometimes ignored).
const CURSOR_MAX_SIDE: u16 = 128;

/// JSON message for the frontend with the pointer bitmap. A bitmap that is invalid or bigger than
/// the CSS cursor limit turns into the default pointer (the local arrow).
fn pointer_message(p: &Pointer) -> String {
    #[derive(serde::Serialize)]
    struct Msg<'a> {
        t: &'static str,
        width: u16,
        height: u16,
        hot_x: u16,
        hot_y: u16,
        rgba: &'a [u8],
    }
    if !p.is_valid() || p.width > CURSOR_MAX_SIDE || p.height > CURSOR_MAX_SIDE {
        return r#"{"t":"pointer_default"}"#.to_string();
    }
    serde_json::to_string(&Msg {
        t: "pointer",
        width: p.width,
        height: p.height,
        hot_x: p.hot_x,
        hot_y: p.hot_y,
        rgba: &p.rgba,
    })
    .unwrap_or_else(|_| r#"{"t":"pointer_default"}"#.to_string())
}

fn clipboard_enabled(app: &AppHandle) -> bool {
    app.state::<AppState>()
        .config
        .lock()
        .expect("config")
        .rdp_clipboard
}

fn client(state: &AppState, id: Uuid) -> Result<RdpClient, String> {
    state
        .rdp
        .lock()
        .expect("rdp")
        .get(&id)
        .cloned()
        .ok_or_else(|| {
            lang::pick("The session no longer exists.", "Sesja już nie istnieje.").to_string()
        })
}

/// Keyboard and mouse input. The frontend can send only input, Ctrl+Alt+Del and a resize: commands
/// controlling the process and the clipboard (file paths, the download directory) are sent only by
/// the backend.
///
/// The command is synchronous on purpose: Tauri runs such commands one after another, in call
/// order, and runs `async` commands as separate tasks, which could overtake each other (a key
/// release before its press, a click in the old place). Writing to the process's stdin does not
/// block, because the process reads stdin in a separate thread into an unbounded queue.
#[tauri::command]
pub fn rdp_send(state: State<'_, AppState>, id: Uuid, cmd: ToWorker) -> Result<(), String> {
    if !frontend_allowed(&cmd) {
        return Err(lang::pick(
            "This command is reserved for the application.",
            "To polecenie jest zarezerwowane dla aplikacji.",
        )
        .into());
    }
    client(&state, id)?.send(&cmd).map_err(|e| e.to_string())
}

/// Acknowledgment from the interface: this many image bytes were received (see `Flow`).
#[tauri::command]
pub fn rdp_ack(state: State<'_, AppState>, id: Uuid, bytes: u64) {
    let flow = state.rdp_flow.lock().expect("flow").get(&id).cloned();
    if let Some(flow) = flow {
        flow.ack(bytes);
    }
}

#[tauri::command]
pub async fn rdp_close(state: State<'_, AppState>, id: Uuid) -> Result<(), String> {
    let c = state.rdp.lock().expect("rdp").remove(&id);
    if let Some(c) = c {
        c.close();
    }
    state.keys.release_for(id);
    Ok(())
}

/// Focus of the session window turns on (or off) announcing local clipboard changes to the server
/// and, in the process, the access of the server to a security key.
///
/// The command is synchronous on purpose (like `rdp_send`): Tauri runs such commands one after
/// another, and `async` commands as separate tasks, so a quick focus and blur could swap places and
/// leave `watching` on without focus (the server would then get clipboard changes from other
/// programs). The clipboard read goes in the background.
#[tauri::command]
pub fn rdp_clipboard_focus(
    state: State<'_, AppState>,
    id: Uuid,
    focused: bool,
) -> Result<(), String> {
    let client = client(&state, id)?;
    let _ = client.send(&ToWorker::Focus { focused });
    let clip = state
        .rdp_clip
        .lock()
        .expect("clip")
        .get(&id)
        .cloned()
        .ok_or(lang::pick(
            "The session no longer exists.",
            "Sesja już nie istnieje.",
        ))?;
    clip.sync.focus(focused);
    if focused && clip.enabled() {
        // The announcement is not forced, so as not to overwrite the remote clipboard with old local
        // contents.
        tauri::async_runtime::spawn_blocking(move || {
            // Focus may have gone before the task started.
            if clip.sync.watching.load(Ordering::Relaxed) {
                clip.check_local(&client);
            }
        });
    }
    Ok(())
}

/// Commands the frontend may send to the RDP process.
fn frontend_allowed(cmd: &ToWorker) -> bool {
    matches!(
        cmd,
        ToWorker::MouseMove { .. }
            | ToWorker::MouseButton { .. }
            | ToWorker::Wheel { .. }
            | ToWorker::Key { .. }
            | ToWorker::CtrlAltDel
            | ToWorker::Resize { .. }
            | ToWorker::Visible { .. }
            | ToWorker::Locks { .. }
            | ToWorker::Refresh
    )
}

/// Turning the clipboard off: the server stops getting the data and files announced earlier.
pub fn clipboard_disabled(state: &AppState) {
    let clips: Vec<_> = state
        .rdp_clip
        .lock()
        .expect("clip")
        .iter()
        .map(|(id, c)| (*id, c.sync.clone()))
        .collect();
    for (id, clip) in clips {
        clip.forget_announced();
        if let Some(client) = state.rdp.lock().expect("rdp").get(&id).cloned() {
            let _ = client.send(&ToWorker::ClipAnnounce { kinds: Vec::new() });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdp::ClipKind;

    fn pointer(w: u16, h: u16) -> Pointer {
        Pointer {
            width: w,
            height: h,
            hot_x: 3,
            hot_y: 4,
            rgba: vec![7; usize::from(w) * usize::from(h) * 4],
        }
    }

    #[test]
    fn pointer_becomes_json_or_default() {
        let v: serde_json::Value = serde_json::from_str(&pointer_message(&pointer(2, 1))).unwrap();
        assert_eq!(v["t"], "pointer");
        assert_eq!(
            (v["width"].as_u64(), v["height"].as_u64()),
            (Some(2), Some(1))
        );
        assert_eq!(
            (v["hot_x"].as_u64(), v["hot_y"].as_u64()),
            (Some(3), Some(4))
        );
        assert_eq!(v["rgba"], serde_json::json!([7, 7, 7, 7, 7, 7, 7, 7]));
        // Exactly at the CSS cursor limit.
        assert!(pointer_message(&pointer(128, 128)).contains(r#""t":"pointer""#));
        // Over the limit, a zero side and a mismatched buffer give the default pointer.
        let default = r#"{"t":"pointer_default"}"#;
        assert_eq!(pointer_message(&pointer(129, 1)), default);
        assert_eq!(pointer_message(&pointer(1, 129)), default);
        assert_eq!(pointer_message(&pointer(0, 0)), default);
        let mut bad = pointer(2, 2);
        bad.rgba.pop();
        assert_eq!(pointer_message(&bad), default);
        // The other pointer messages go through the existing JSON branch of the process.
        assert_eq!(
            serde_json::to_string(&FromWorker::PointerHidden).unwrap(),
            r#"{"t":"pointer_hidden"}"#
        );
    }

    #[test]
    fn card_redirect_is_off_unless_set() {
        use model::CardRedirect as M;
        assert_eq!(card_redirect(None), CardRedirect::Off);
        assert_eq!(card_redirect(Some(M::Off)), CardRedirect::Off);
        assert_eq!(card_redirect(Some(M::On)), CardRedirect::On);
        assert_eq!(card_redirect(Some(M::Neutral)), CardRedirect::Neutral);
    }

    #[test]
    fn link_profile_prefers_resolved_then_settings() {
        use model::LinkProfile as M;
        assert_eq!(link_profile(None, M::Fast), LinkProfile::Fast);
        assert_eq!(link_profile(None, M::Slow), LinkProfile::Slow);
        assert_eq!(link_profile(Some(M::Fast), M::Slow), LinkProfile::Fast);
        assert_eq!(link_profile(Some(M::Slow), M::Fast), LinkProfile::Slow);
    }

    #[test]
    fn clipboard_poll_slows_down_with_expensive_reads() {
        assert_eq!(clip_poll_delay(Duration::ZERO), CLIP_POLL);
        assert_eq!(clip_poll_delay(Duration::from_millis(10)), CLIP_POLL);
        assert_eq!(
            clip_poll_delay(Duration::from_millis(200)),
            Duration::from_secs(4)
        );
        assert_eq!(clip_poll_delay(Duration::from_secs(5)), CLIP_POLL_MAX);
        assert_eq!(clip_poll_delay(Duration::MAX), CLIP_POLL_MAX);
    }

    #[test]
    fn frontend_cannot_send_clipboard_or_control_commands() {
        assert!(frontend_allowed(&ToWorker::CtrlAltDel));
        assert!(frontend_allowed(&ToWorker::Resize {
            width: 800,
            height: 600,
            scale: 100,
        }));
        assert!(frontend_allowed(&ToWorker::Visible { visible: false }));
        assert!(frontend_allowed(&ToWorker::Refresh));
        for cmd in [
            ToWorker::ClipAnnounceFiles {
                paths: vec!["/home/u/.ssh".into()],
            },
            ToWorker::ClipDownload {
                dir: "/tmp/x".into(),
            },
            ToWorker::ClipFetch {
                kind: ClipKind::Text,
            },
            ToWorker::ClipFetchFiles,
            ToWorker::ClipAnnounce { kinds: vec![] },
            ToWorker::Trust { accept: true },
        ] {
            assert!(!frontend_allowed(&cmd), "{cmd:?}");
        }
    }
}
