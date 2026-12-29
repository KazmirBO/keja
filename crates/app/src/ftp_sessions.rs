//! Files tabs of FTP hosts: connecting (`connect_ftp`), the loop that keeps the session alive and
//! reports its end (`ftp_watch`), and closing. The files themselves go through `files.rs`, like
//! those of an SSH files tab, and the tab uses the same view (`FilesView.svelte`).
//!
//! FTPS (explicit, `AUTH TLS`) is the default. The certificate is trusted by its fingerprint like
//! an RDP certificate: the question comes after the TLS handshake and before the password is sent.
//! Plain FTP only when the host or a folder above it has `ftp_plain`; the log then says that the
//! connection is unencrypted.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use model::{Document, Id, Protocol};
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::{AppHandle, Manager, State};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::attempt::Attempt;
use crate::sessions::{
    CLOSED_IN_PROGRAM, Peer, ask_trust, closed_message, duration_text, interrupted_message,
    session_tag,
};
use crate::state::{AppState, FtpLive};

/// How often the loop checks whether the tab is still open.
const WATCH_EVERY: Duration = Duration::from_secs(1);
/// How often the control connection is kept alive with `NOOP` (servers end idle sessions, often
/// after 5 minutes).
const KEEPALIVE_EVERY: Duration = Duration::from_secs(30);
/// The longest goodbye when closing.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(3);

/// User names for which no password is asked (anonymous FTP).
fn anonymous(user: &str) -> bool {
    user.is_empty() || user.eq_ignore_ascii_case("anonymous") || user.eq_ignore_ascii_case("ftp")
}

struct Plan {
    name: String,
    host: String,
    port: u16,
    username: String,
    password: Option<Zeroizing<String>>,
    plain: bool,
    /// A bastion inherited from a folder or the defaults, which FTP does not use.
    skipped_bastion: bool,
}

fn plan_for(doc: &model::Document, id: Id) -> Result<Plan, String> {
    let host = doc
        .tree
        .host(id)
        .ok_or(lang::pick("No such host", "Nie ma takiego hosta"))?;
    if host.protocol != Protocol::Ftp {
        return Err(lang::pick("This host does not use FTP.", "Ten host nie używa FTP.").into());
    }
    let r = doc.tree.resolve(id).map_err(|e| e.to_string())?;
    // FTP connects directly, unlike RDP: a bastion inherited from a folder (the host's own is
    // cleared when it is saved) is skipped and only noted in the diagnostic log.
    let model::Fields {
        username,
        password,
        ftp_plain,
        jump_host,
        ..
    } = r.fields;
    Ok(Plan {
        name: host.name.clone(),
        host: host.address.clone(),
        port: r.port,
        username: username.unwrap_or_default(),
        password: password.map(Into::into),
        plain: ftp_plain.unwrap_or(false),
        skipped_bastion: jump_host.is_some(),
    })
}

/// Whether to ask for a password after a failed login: the server refused the saved one (or none, for
/// an account that may be a real one). Asked once per attempt (`asked`), and never for an anonymous
/// login, where the password means nothing.
fn password_may_help(e: &ftp::Error, user: &str, asked: bool) -> bool {
    let nobody = user.is_empty() || user.eq_ignore_ascii_case("anonymous");
    matches!(e, ftp::Error::PasswordRejected(..)) && !asked && !nobody
}

/// Connects a files tab to an FTP host. Without a saved password (and not anonymous) or when the
/// server rejects it the error has the `NEEDS_PASSWORD:` prefix, and the interface asks and calls
/// again with `password`, which is not saved.
#[tauri::command]
pub async fn connect_ftp(
    app: AppHandle,
    state: State<'_, AppState>,
    host_id: Id,
    password: Option<String>,
    attempt: Option<Uuid>,
    on_event: Channel<InvokeResponseBody>,
) -> Result<Uuid, String> {
    // Read before the first `await`, as in `connect_ssh`.
    let (attempt, _running) = Attempt::begin(&state, attempt);
    let locks = state.locks.load(Ordering::SeqCst);
    let plan = state.read(|doc| plan_for(doc, host_id)).await?;
    let id = Uuid::new_v4();
    let who = format!("{} [{}]", plan.name, session_tag(id));
    let asked = password.is_some();
    let password = match password.map(Zeroizing::new).or(plan.password) {
        Some(p) => p,
        None if anonymous(&plan.username) => Zeroizing::new(String::new()),
        None => {
            return Err(format!(
                "NEEDS_PASSWORD:{}",
                lang::pick(
                    "The host has no saved password.",
                    "Host nie ma zapisanego hasła."
                )
            ));
        }
    };
    let started = Instant::now();
    if plan.skipped_bastion {
        state.log(format!(
            "FTP: {who}: the inherited jump host is not used, FTP connects directly"
        ));
    }
    if plan.plain {
        state.log(format!(
            "FTP: connecting to {who} (plain FTP, the password and the files travel unencrypted)"
        ));
    } else {
        state.log(format!("FTP: connecting to {who} (explicit FTPS)"));
    }
    let known = (plan.host.clone(), plan.port);
    let user = plan.username.clone();
    let peer = Peer::new(plan.name.clone(), plan.host.clone(), plan.port, &[]);
    let params = ftp::Params {
        host: plan.host,
        port: plan.port,
        username: plan.username,
        password,
        tls: !plan.plain,
    };
    let app2 = app.clone();
    let verify = move |fingerprint: String| async move {
        let ended = attempt.ended(app2.clone());
        if attempt.over(&app2.state::<AppState>()) {
            return false;
        }
        ask_trust(
            app2,
            Protocol::Ftp,
            peer,
            model::RDP_CERT_ALGORITHM.into(),
            fingerprint,
            ended,
        )
        .await
    };
    let connecting = ftp::Client::connect(params, verify);
    let client = match attempt.run(&state, &who, connecting).await? {
        Ok(c) => c,
        Err(e) => {
            state.log(format!("FTP: {who}: {}", e.log()));
            // Whoever stands on the way can refuse TLS in the name of the server. The advice to
            // choose a connection without encryption would then hand the password over.
            if matches!(e, ftp::Error::NoTls(_)) {
                let (host, port) = known;
                let had_tls =
                    |doc: &Document| !doc.trusted(Protocol::Ftp, &host, port, None).is_empty();
                if state.read(|doc| Ok(had_tls(doc))).await? {
                    return Err(tls_gone_message(&host));
                }
            }
            let ask = password_may_help(&e, &user, asked);
            let message = crate::files::FileErr::from(e).message;
            return Err(if ask {
                format!("NEEDS_PASSWORD:{message}")
            } else {
                message
            });
        }
    };
    state.log(format!(
        "FTP: connected to {who} in {}{}",
        duration_text(started.elapsed()),
        if asked {
            " with the password given when connecting"
        } else {
            ""
        }
    ));
    let live = Arc::new(FtpLive {
        client: client.clone(),
        name: who.clone(),
    });
    state.ftp.lock().expect("ftp").insert(id, live);
    // The same checks as in `connect_ssh`: a file lock or an interface reload during connecting.
    let locked = state.inner.lock().await.is_none();
    if locked || state.locks.load(Ordering::SeqCst) != locks || attempt.over(&state) {
        state.ftp.lock().expect("ftp").remove(&id);
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, client.close()).await;
        return Err(interrupted_message(locked).into());
    }
    tokio::spawn(ftp_watch(
        app.clone(),
        id,
        client,
        who,
        Instant::now(),
        on_event,
    ));
    Ok(id)
}

/// The server refused FTPS although the hosts file has its certificate.
fn tls_gone_message(host: &str) -> String {
    lang::tr!(
        "{host} refused an encrypted connection, although it used FTPS before. This may be an eavesdropping attempt, so the password was not sent. Ask the administrator of the server before you connect again",
        "{host} odmówił szyfrowanego połączenia, choć wcześniej używał FTPS. To może być próba podsłuchu, więc hasło nie zostało wysłane. Zanim połączysz się ponownie, zapytaj administratora serwera"
    )
}

/// Loop of an FTP files tab: keeps the control connection alive and, when it cannot be opened
/// again, tells the interface with the `closed` message.
async fn ftp_watch(
    app: AppHandle,
    id: Uuid,
    client: ftp::Client,
    who: String,
    opened_at: Instant,
    on_event: Channel<InvokeResponseBody>,
) {
    let alive = || {
        app.state::<AppState>()
            .ftp
            .lock()
            .expect("ftp")
            .contains_key(&id)
    };
    let mut last = Instant::now();
    let ended = loop {
        tokio::time::sleep(WATCH_EVERY).await;
        if !alive() {
            break CLOSED_IN_PROGRAM;
        }
        if last.elapsed() >= KEEPALIVE_EVERY {
            last = Instant::now();
            if client.keepalive().await.is_err() && client.is_closed() {
                let _ = on_event.send(closed_message());
                break "the connection ended";
            }
        }
    };
    end_ftp(&app, id, &client, &who, opened_at, ended).await;
}

/// End of an FTP session: takes it out of the map, aborts its uploads and downloads, says goodbye
/// and writes the end entry.
async fn end_ftp(
    app: &AppHandle,
    id: Uuid,
    client: &ftp::Client,
    who: &str,
    opened_at: Instant,
    ended: &str,
) {
    let state = app.state::<AppState>();
    let mut uploads = crate::upload::take_session_uploads(&state, Some(id));
    crate::download::drop_session_downloads(&state, id);
    state.ftp.lock().expect("ftp").remove(&id);
    uploads.extend(crate::upload::take_session_uploads(&state, Some(id)));
    crate::upload::abort_pending(uploads).await;
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, client.close()).await;
    state.log(format!(
        "FTP: session with {who} ended after {}: {ended}",
        duration_text(opened_at.elapsed())
    ));
}

/// Closes an FTP session taken out of the map (closing the tab, a file lock): aborts its uploads
/// first, so the temporary files disappear from the server.
pub(crate) async fn close_ftp(live: Arc<FtpLive>, uploads: Vec<Arc<crate::upload::Pending>>) {
    crate::upload::abort_pending(uploads).await;
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, live.client.close()).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anonymous_users_need_no_password() {
        assert!(anonymous(""));
        assert!(anonymous("Anonymous"));
        assert!(anonymous("ftp"));
        assert!(!anonymous("deploy"));
    }

    #[test]
    fn only_a_refused_password_is_asked_for_and_once() {
        let refused = ftp::Error::PasswordRejected("h:21".into(), "Login incorrect.".into());
        assert!(password_may_help(&refused, "deploy", false));
        assert!(password_may_help(&refused, "ftp", false));
        assert!(!password_may_help(&refused, "deploy", true));
        assert!(!password_may_help(&refused, "", false));
        assert!(!password_may_help(&refused, "Anonymous", false));
        // The user name was refused, or the server is full.
        let user = ftp::Error::AuthFailed("h:21".into(), "No such user.".into(), Some(530));
        assert!(!password_may_help(&user, "deploy", false));
    }

    #[test]
    fn ftp_plans_skip_a_bastion_and_default_to_ftps() {
        let mut doc = model::Document::default();
        let f = doc.tree.add_folder("f", None).unwrap();
        let h = doc
            .tree
            .add_host("files", "files.example", Protocol::Ftp, Some(f))
            .unwrap();
        let p = plan_for(&doc, h).unwrap();
        assert_eq!((p.port, p.plain), (21, false));
        doc.tree.folders[0].fields.ftp_plain = Some(true);
        assert!(plan_for(&doc, h).unwrap().plain);
        let gw = doc
            .tree
            .add_host("gw", "gw.example", Protocol::Ssh, None)
            .unwrap();
        doc.tree.folders[0].fields.jump_host = Some(gw);
        let p = plan_for(&doc, h).unwrap();
        assert!(p.skipped_bastion);
        assert_eq!(p.host, "files.example");
        assert!(plan_for(&doc, gw).is_err());
    }
}
