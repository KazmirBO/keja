//! SSH sessions: connecting, the data stream to the frontend and decisions about trusting host
//! keys.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use model::{Id, Protocol, TrustedKey};
use serde::Serialize;
use ssh::{
    Auth, AuthUsed, Hop, HostKeyInfo, HostKeyVerifier, KbdQuestion, KbdResponder, KeyOrigin,
    ShellEvent,
};
use tauri::ipc::{Channel, InvokeBody, InvokeResponseBody, Request};
use tauri::{AppHandle, Emitter, Manager, State};
use uuid::Uuid;
use zeroize::Zeroizing;

use std::io::Write as _;

use crate::approvals;
use crate::attempt::Attempt;
use crate::dto::ForwardStatus;
use crate::flow::{Flow, SSH_WINDOW};
use crate::session_log;
use crate::state::{AppState, Live, PromptAnswer, TrustAnswer, TrustQuestion};

#[derive(Serialize, Clone)]
struct TrustRequest {
    id: Uuid,
    protocol: Protocol,
    host: String,
    port: u16,
    /// Name of the host on the list: private addresses repeat, so the address alone does not say
    /// which server the question is about.
    name: String,
    /// The bastion the server is reached through, by name and address.
    via: Option<String>,
    algorithm: String,
    fingerprint: String,
    /// The fingerprint remembered earlier, if the server presented a different one: for the same
    /// algorithm the fingerprint alone, and for another algorithm with its name (a change of
    /// algorithm is a warning too).
    previous: Option<String>,
}

/// The address and port of a server, and the route to the last bastion before it.
pub(crate) type Address = (String, u16, Option<String>);

/// A server whose identity is checked: its host on the list, its address and the way to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Peer {
    name: String,
    host: String,
    port: u16,
    /// Name and address of the last bastion before the server.
    via: Option<(String, String)>,
}

impl Peer {
    /// The server `host:port` behind `bastions` (directly, when there are none).
    pub(crate) fn new(name: String, host: String, port: u16, bastions: &[HopPlan]) -> Self {
        Self {
            name,
            host,
            port,
            via: bastions
                .last()
                .map(|b| (b.name.clone(), model::route(&b.host, b.port))),
        }
    }

    /// The address of the server together with the way to it: networks behind two bastions may use
    /// the same private addresses.
    pub(crate) fn address(&self) -> Address {
        let via = self.via.as_ref().map(|(_, route)| route.clone());
        (self.host.to_lowercase(), self.port, via)
    }

    /// The hops of an SSH connection, each one reached through the one before it.
    fn hops(plans: &[HopPlan]) -> Vec<Self> {
        plans
            .iter()
            .enumerate()
            .map(|(i, p)| Self::new(p.name.clone(), p.host.clone(), p.port, &plans[..i]))
            .collect()
    }
}

/// Checks the host keys of a connection through `hops` (see `ask_ssh_trust`).
fn verifier(app: &AppHandle, hops: Vec<Peer>, attempt: Attempt) -> HostKeyVerifier {
    let app = app.clone();
    Arc::new(move |info| {
        let (app, peer) = (app.clone(), hops.get(info.hop).cloned());
        Box::pin(async move {
            match peer {
                Some(peer) => ask_ssh_trust(app, peer, info, attempt).await,
                None => false,
            }
        })
    })
}

/// A host key question from an attempt that is over (an interface reload, a closed tab) must not
/// reach the interface, which has no tab for it: we check before the question and while it lasts.
async fn ask_ssh_trust(app: AppHandle, peer: Peer, info: HostKeyInfo, attempt: Attempt) -> bool {
    if attempt.over(&app.state::<AppState>()) {
        return false;
    }
    let ended = attempt.ended(app.clone());
    ask_trust(
        app,
        Protocol::Ssh,
        peer,
        info.algorithm,
        info.fingerprint,
        ended,
    )
    .await
}

/// Checks the remembered trust and asks the user if needed (SSH: host key, RDP and FTPS:
/// certificate, VNC: only the address, because there is no key).
/// Completion of `cancel` (e.g. the session closed during the question) closes the dialog in the
/// interface and rejects the key.
pub async fn ask_trust(
    app: AppHandle,
    protocol: Protocol,
    peer: Peer,
    algorithm: String,
    fingerprint: String,
    cancel: impl std::future::Future<Output = ()>,
) -> bool {
    let info = TrustedKey {
        protocol,
        host: peer.host,
        port: peer.port,
        algorithm,
        fingerprint,
        via: peer.via.as_ref().map(|(_, route)| route.clone()),
    };
    let state = app.state::<AppState>();
    let previous = {
        let guard = state.inner.lock().await;
        let Some(u) = guard.as_ref() else {
            return false;
        };
        match previous_key(&u.doc, &info) {
            None => return true,
            Some(previous) => previous,
        }
    };
    // The remembered key does not match (a change of the key or of the algorithm): after acceptance
    // the new key replaces all the old ones of this host, also those of other algorithms.
    let changed = previous.is_some();
    // The result of the question goes to the log: without it "the host key was rejected" does not
    // say whether the user refused or the question expired or was interrupted. The key fingerprint
    // stays in the dialog.
    let subject = match protocol {
        Protocol::Ssh => format!("SSH: {}:{}: host key", info.host, info.port),
        Protocol::Rdp => format!("RDP {}:{}: certificate", info.host, info.port),
        Protocol::Ftp => format!("FTP {}:{}: certificate", info.host, info.port),
        Protocol::Vnc => format!(
            "VNC {}:{}: address for a password from a folder",
            info.host, info.port
        ),
    };
    let subject = match &info.via {
        Some(r) => format!("{subject} (through {r})"),
        None => subject,
    };
    state.log(format!(
        "{subject} {} ({}): trust question",
        if changed {
            "different from the remembered one"
        } else {
            "unknown"
        },
        info.algorithm
    ));
    let subject_name = format!("{} ({}:{})", peer.name, info.host, info.port);
    let id = Uuid::new_v4();
    let (answer, rx) = tokio::sync::oneshot::channel();
    let question = TrustQuestion {
        key: info.clone(),
        changed,
        answer,
    };
    state.trust.lock().expect("trust").insert(id, question);
    // A file lock may have passed between the check and inserting the question into the map
    // (`cancel_trust` did not see it then): without checking again the question would reach a
    // locked interface. In the same way another question may have just remembered this key.
    let trusted = {
        let guard = state.inner.lock().await;
        guard
            .as_ref()
            .map(|u| previous_key(&u.doc, &info).is_none())
    };
    if trusted != Some(false) {
        state.trust.lock().expect("trust").remove(&id);
        state.log(format!(
            "{subject}: {}",
            if trusted.is_some() {
                "remembered in the meantime"
            } else {
                "question interrupted (the hosts file was locked)"
            }
        ));
        return trusted.is_some();
    }
    let req = TrustRequest {
        id,
        protocol,
        host: info.host.clone(),
        port: info.port,
        name: peer.name,
        via: peer.via.map(|(name, route)| format!("{name} ({route})")),
        algorithm: info.algorithm.clone(),
        fingerprint: info.fingerprint.clone(),
        previous,
    };
    if app.emit("trust-request", req).is_err() {
        state.trust.lock().expect("trust").remove(&id);
        state.log(format!(
            "{subject}: the question did not reach the interface"
        ));
        return false;
    }
    let asked = tokio::select! {
        a = tokio::time::timeout(Duration::from_secs(120), rx) => match a {
            Ok(Ok(answer)) => Asked::Answer(answer),
            // The sender disappeared without an answer: the question was cancelled by a file lock
            // or by closing the session.
            Ok(Err(_)) => Asked::Interrupted,
            Err(_) => Asked::Timeout,
        },
        () = cancel => Asked::Interrupted,
    };
    if state.trust.lock().expect("trust").remove(&id).is_some() {
        // Nobody answered in time: the interface closes the dialog, and the connection ends.
        let _ = app.emit("trust-expired", id);
    }
    state.log(format!(
        "{subject}: {}",
        match &asked {
            Asked::Answer(TrustAnswer::Remember) => "trusted and remembered",
            Asked::Answer(TrustAnswer::Remembered) => "trusted, the same key was just remembered",
            Asked::Answer(TrustAnswer::Once) => "trusted for this connection only",
            Asked::Answer(TrustAnswer::Reject) => "rejected in the question window",
            Asked::Timeout => "no answer to the question within 120 s",
            Asked::Interrupted => {
                "question interrupted (session closed, file locked or interface reloaded)"
            }
        }
    ));
    match asked {
        Asked::Answer(TrustAnswer::Remember) => {
            match remember_key(&state, info, changed).await {
                Ok(same) => {
                    for id in same {
                        let _ = app.emit("trust-expired", id);
                    }
                }
                Err(e) => {
                    state.log(format!("could not remember the trusted key: {e}"));
                    // The next connection will ask again, which looks like a changed key.
                    let _ = app.emit(
                        "trust-not-saved",
                        lang::tr!(
                            "The key of {subject_name} was not saved, so the next connection will ask about it again: {e}",
                            "Klucz {subject_name} nie został zapisany, więc przy następnym połączeniu pytanie pojawi się znowu: {e}"
                        ),
                    );
                }
            }
            true
        }
        Asked::Answer(TrustAnswer::Once | TrustAnswer::Remembered) => true,
        _ => false,
    }
}

/// Remembers the key of an accepted question. The other open questions about the very same key (e.g.
/// several hosts behind one new bastion) are answered with it; returns their identifiers. A question
/// about a changed key always waits for its own answer. When the key cannot be saved, nothing else
/// is answered.
async fn remember_key(
    state: &AppState,
    key: TrustedKey,
    changed: bool,
) -> Result<Vec<Uuid>, String> {
    let saved = key.clone();
    state
        .mutate(|doc| {
            if changed {
                doc.trust_only(saved);
            } else {
                doc.trust(saved);
            }
            Ok(())
        })
        .await?;
    let mut open = state.trust.lock().expect("trust");
    let same: Vec<Uuid> = open
        .iter()
        .filter(|(_, q)| !q.changed && same_key(&q.key, &key))
        .map(|(id, _)| *id)
        .collect();
    for id in &same {
        if let Some(q) = open.remove(id) {
            let _ = q.answer.send(TrustAnswer::Remembered);
        }
    }
    Ok(same)
}

/// The same server reached the same way with the same key.
fn same_key(a: &TrustedKey, b: &TrustedKey) -> bool {
    a.protocol == b.protocol
        && a.host.eq_ignore_ascii_case(&b.host)
        && a.port == b.port
        && a.via == b.via
        && a.algorithm == b.algorithm
        && a.fingerprint == b.fingerprint
}

/// How the trust question ended.
enum Asked {
    Answer(TrustAnswer),
    Timeout,
    Interrupted,
}

/// `None`: the key is trusted. `Some(previous)`: we have to ask; `previous` is the remembered
/// fingerprint that does not match (for another algorithm with its name), or `None` on the first
/// connection.
fn previous_key(doc: &model::Document, key: &TrustedKey) -> Option<Option<String>> {
    let known = doc.trusted(key.protocol, &key.host, key.port, key.via.as_deref());
    if known
        .iter()
        .any(|k| k.algorithm == key.algorithm && k.fingerprint == key.fingerprint)
    {
        return None;
    }
    Some(
        known
            .iter()
            .find(|k| k.algorithm == key.algorithm)
            .map(|k| k.fingerprint.clone())
            .or_else(|| {
                known
                    .first()
                    .map(|k| format!("{} {}", k.algorithm, k.fingerprint))
            }),
    )
}

#[tauri::command]
pub async fn answer_trust(
    state: State<'_, AppState>,
    id: Uuid,
    accept: bool,
    remember: bool,
) -> Result<(), String> {
    let question = state
        .trust
        .lock()
        .expect("trust")
        .remove(&id)
        .ok_or(lang::pick(
            "The question expired and the connection was aborted. Connect again.",
            "Pytanie wygasło, a połączenie zostało przerwane. Połącz się ponownie.",
        ))?;
    let _ = question.answer.send(match (accept, remember) {
        (false, _) => TrustAnswer::Reject,
        (true, false) => TrustAnswer::Once,
        (true, true) => TrustAnswer::Remember,
    });
    Ok(())
}

#[derive(Serialize, Clone)]
struct PromptField {
    prompt: String,
    echo: bool,
}

/// A question from the SSH server for the interface. The texts come from the server (untrusted,
/// trimmed in `ssh`).
#[derive(Serialize, Clone)]
struct PromptRequest {
    id: Uuid,
    host: String,
    port: u16,
    username: String,
    name: String,
    instructions: String,
    fields: Vec<PromptField>,
}

/// Cleans up a server question that ended without an answer from the interface: `ssh` gives up
/// waiting after `ssh::KBD_USER_TIMEOUT`, and then the dialog in the interface must disappear.
struct PromptGuard {
    app: AppHandle,
    id: Uuid,
    subject: String,
}

impl Drop for PromptGuard {
    fn drop(&mut self) {
        let state = self.app.state::<AppState>();
        let pending = state
            .prompts
            .lock()
            .expect("prompts")
            .remove(&self.id)
            .is_some();
        if pending {
            state.log(format!("{}: no answer in time", self.subject));
            let _ = self.app.emit("ssh-prompt-expired", self.id);
        }
    }
}

/// Asks the user for answers to the server's keyboard-interactive question (e.g. a one-time code).
/// Only the number of fields and the result go to the log: the question text comes from the server,
/// and the answers are passwords and codes. As with the host key, a question from a connection from
/// before an interface reload does not reach the new interface.
async fn ask_ssh_prompt(app: AppHandle, question: KbdQuestion, attempt: Attempt) -> PromptAnswer {
    let state = app.state::<AppState>();
    if attempt.over(&state) {
        return None;
    }
    let subject = format!(
        "SSH: {}:{}: server question at login",
        question.host, question.port
    );
    state.log(format!("{subject} (fields: {})", question.fields.len()));
    let id = Uuid::new_v4();
    let (tx, rx) = tokio::sync::oneshot::channel();
    state.prompts.lock().expect("prompts").insert(id, tx);
    let guard = PromptGuard {
        app: app.clone(),
        id,
        subject,
    };
    // A file lock may have passed before the question was inserted into the map (see `ask_trust`).
    if state.inner.lock().await.is_none() {
        state.prompts.lock().expect("prompts").remove(&id);
        state.log(format!(
            "{}: interrupted (the hosts file was locked)",
            guard.subject
        ));
        return None;
    }
    let request = PromptRequest {
        id,
        host: question.host,
        port: question.port,
        username: question.username,
        name: question.name,
        instructions: question.instructions,
        fields: question
            .fields
            .into_iter()
            .map(|f| PromptField {
                prompt: f.prompt,
                echo: f.echo,
            })
            .collect(),
    };
    if app.emit("ssh-prompt-request", request).is_err() {
        state.prompts.lock().expect("prompts").remove(&id);
        state.log(format!("{}: did not reach the interface", guard.subject));
        return None;
    }
    let answer = tokio::select! {
        // Receive error: the question was cancelled by a file lock or by closing the session.
        a = rx => a.ok(),
        () = attempt.ended(app.clone()) => None,
    };
    if answer.is_none() {
        // An interrupted question is no longer "unanswered in time": the entry disappears here, not
        // in `PromptGuard`. The dialog of a closed tab must go too (it may still wait behind another
        // window); after a lock the entry and the dialog are already gone.
        let waiting = state.prompts.lock().expect("prompts").remove(&id).is_some();
        if waiting {
            let _ = app.emit("ssh-prompt-expired", id);
        }
    }
    state.log(format!(
        "{}: {}",
        guard.subject,
        match &answer {
            Some(Some(_)) => "answered",
            Some(None) => "cancelled in the question window",
            None => "interrupted (file locked, tab closed or interface reloaded)",
        }
    ));
    answer.flatten()
}

#[tauri::command]
pub async fn answer_ssh_prompt(
    state: State<'_, AppState>,
    id: Uuid,
    answers: Option<Vec<String>>,
) -> Result<(), String> {
    let answers: PromptAnswer = answers.map(|a| a.into_iter().map(Zeroizing::new).collect());
    let tx = state
        .prompts
        .lock()
        .expect("prompts")
        .remove(&id)
        .ok_or(lang::pick(
            "The question expired and the connection was aborted. Connect again.",
            "Pytanie wygasło, a połączenie zostało przerwane. Połącz się ponownie.",
        ))?;
    let _ = tx.send(answers);
    Ok(())
}

/// Hop data collected under the document lock; the key file and its decryption happen only in
/// `build_hop`, outside the lock.
pub(crate) struct HopPlan {
    name: String,
    host: String,
    port: u16,
    username: String,
    stored_key: Option<Zeroizing<String>>,
    key_path: Option<String>,
    password: Option<Zeroizing<String>>,
    /// Legacy SSH algorithms for this hop.
    legacy: bool,
    /// Terminal type (used only for the target).
    term: Option<String>,
    /// Command after login (used only for the target). It does not go to the log.
    login_command: Option<String>,
    /// A program started in a PTY instead of the account's shell (CLI console of a Windows host,
    /// target only). Always from the fixed list `CliShell::command`.
    command: Option<&'static str>,
}

fn plan_for(doc: &model::Document, id: Id) -> Result<HopPlan, String> {
    let host = doc
        .tree
        .host(id)
        .ok_or(lang::pick("No such host", "Nie ma takiego hosta"))?;
    let r = doc.tree.resolve(id).map_err(|e| e.to_string())?;
    // We move the secrets out of the resolved fields instead of cloning, so as not to leave copies
    // that are not zeroed.
    let model::Fields {
        username,
        ssh_key,
        ssh_key_path,
        password,
        ssh_term,
        ssh_legacy,
        ssh_login_command,
        ..
    } = r.fields;
    let username = username.ok_or_else(|| {
        lang::tr!(
            "Host {} has no user set.",
            "Host {} nie ma ustawionego użytkownika.",
            host.name
        )
    })?;
    Ok(HopPlan {
        name: host.name.clone(),
        host: model::bare_address(&host.address).to_owned(),
        port: r.port,
        username,
        stored_key: ssh_key.map(|k| k.openssh.into()),
        key_path: ssh_key_path,
        password: password.map(Into::into),
        legacy: ssh_legacy.unwrap_or(false),
        term: ssh_term,
        login_command: ssh_login_command,
        command: None,
    })
}

/// Plan of the target of an RDP host's CLI console (SSH to OpenSSH Server on Windows): the host's
/// address and login data, the port from `cli_port` (22 when not set, because the `port` of an RDP
/// host is the RDP port), the user with the domain and the shell from `cli_shell`. The command
/// after login is skipped: the RDP host form does not have it, and one inherited from a folder is
/// written for the shells of SSH hosts, not for PowerShell.
fn cli_plan_for(doc: &model::Document, id: Id) -> Result<HopPlan, String> {
    let host = doc
        .tree
        .host(id)
        .ok_or(lang::pick("No such host", "Nie ma takiego hosta"))?;
    if host.protocol != Protocol::Rdp {
        return Err(lang::pick(
            "The CLI console is available only for RDP hosts.",
            "Konsola CLI jest dostępna tylko dla hostów RDP.",
        )
        .into());
    }
    let r = doc.tree.resolve(id).map_err(|e| e.to_string())?;
    let mut plan = plan_for(doc, id)?;
    plan.port = r.fields.cli_port.unwrap_or(model::CLI_DEFAULT_PORT);
    plan.username = cli_username(plan.username, r.fields.domain.as_deref());
    plan.command = r.fields.cli_shell.unwrap_or_default().command();
    plan.login_command = None;
    Ok(plan)
}

/// Account name for OpenSSH on Windows: `domain\user` when the host has a domain and the name does
/// not already have a domain in any form (`DOMAIN\u` or `u@domain`).
fn cli_username(user: String, domain: Option<&str>) -> String {
    match domain.map(str::trim) {
        Some(d) if !d.is_empty() && !user.contains(['\\', '@']) => format!("{d}\\{user}"),
        _ => user,
    }
}

/// Keepalive of the bastions of a tunnel when the settings turn it off.
const TUNNEL_KEEPALIVE_SECS: u16 = 30;

/// Keepalive interval from the settings (seconds); 0 turns it off.
fn keepalive(secs: u16) -> Option<Duration> {
    (secs > 0).then(|| Duration::from_secs(secs.into()))
}

/// Expands "~/" and "~\\" (Windows) through HOME or USERPROFILE. Separators at the start of the
/// remainder are skipped: `join` with an absolute path would replace the home directory, and on
/// Windows with a UNC path (`~/\\server\share`) it would open a network share.
fn expand_key_path(path: &str) -> Result<std::path::PathBuf, String> {
    let rest = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\"));
    match rest.map(|r| r.trim_start_matches(['/', '\\'])) {
        Some(rest) => {
            let home = std::env::var_os("HOME")
                .filter(|h| !h.is_empty())
                .or_else(|| std::env::var_os("USERPROFILE").filter(|h| !h.is_empty()))
                .ok_or(lang::pick(
                    "Cannot determine the home directory for the key path.",
                    "Nie można ustalić katalogu domowego dla ścieżki klucza.",
                ))?;
            Ok(std::path::PathBuf::from(home).join(rest))
        }
        None => Ok(std::path::PathBuf::from(path)),
    }
}

/// What `build_hop` makes of a plan.
struct Built {
    hop: Hop,
    /// A note about a key file that is not used.
    skipped: Option<String>,
    /// The question about the passphrase of a key file whose key the agent has, and the fingerprint
    /// of that key: it is asked only when the login without the file fails.
    passphrase: Option<(String, String)>,
}

/// Builds the list of methods in this order: key from the hosts file, key file, agent, saved
/// password. The agent tries the key of an encrypted file before its other keys. `one_time_password`
/// concerns only the target and replaces all its methods. `agent_has` tells whether the agent has the
/// key with the given fingerprint; it is asked only about an encrypted key file of the target, before
/// the question about the passphrase.
fn build_hop(
    plan: HopPlan,
    target: bool,
    one_time_password: Option<&str>,
    key_passphrase: Option<&str>,
    keepalive: Option<Duration>,
    agent_has: &dyn Fn(&str) -> bool,
) -> Result<Built, String> {
    let HopPlan {
        name,
        host,
        port,
        username,
        stored_key,
        key_path,
        password,
        legacy,
        term: _,
        login_command: _,
        command: _,
    } = plan;
    let hop = |methods| Hop {
        host: host.clone(),
        port,
        username: username.clone(),
        methods,
        legacy,
        keepalive,
    };
    if let (true, Some(pw)) = (target, one_time_password) {
        let password = Auth::Password(Arc::new(Zeroizing::new(pw.to_owned())));
        return Ok(Built {
            hop: hop(vec![password]),
            skipped: None,
            passphrase: None,
        });
    }
    let mut methods = Vec::new();
    let mut skipped = None;
    let mut passphrase = None;
    let mut agent = Auth::Agent;
    if let Some(k) = stored_key {
        let key = ssh::parse_key(&k, None).map_err(|e| {
            lang::tr!(
                "The SSH key saved for {name} is damaged: {e}. Import it again.",
                "Klucz SSH zapisany dla {name} jest uszkodzony: {e}. Zaimportuj go ponownie."
            )
        })?;
        methods.push(Auth::Key {
            key,
            origin: KeyOrigin::Stored,
        });
    }
    // The key path is saved in the hosts file, and that file is often synchronized between machines
    // of which only some have the given file. So we do not treat a file that is missing or cannot
    // be opened as an error: the method is skipped, and a note goes to the log and to the message
    // when no other method works either.
    let key_text = match key_path {
        None => None,
        Some(p) => match ssh::read_key_file(&expand_key_path(&p)?) {
            Ok(text) => Some((p, text)),
            Err(ssh::KeyError::Unreadable(d)) => {
                skipped = Some(lang::tr!(
                    "skipped key file {p}: {d}",
                    "pominięto plik klucza {p}: {d}"
                ));
                None
            }
            Err(ssh::KeyError::TooLarge) => {
                return Err(lang::tr!(
                    "Key file {p} is too large (the limit is 64 KiB).",
                    "Plik klucza {p} jest za duży (limit 64 KiB)."
                ));
            }
            Err(other) => {
                return Err(lang::tr!(
                    "Key file {p}: {other}",
                    "Plik klucza {p}: {other}"
                ));
            }
        },
    };
    if let Some((p, text)) = key_text {
        let pass = if target {
            key_passphrase.filter(|s| !s.is_empty())
        } else {
            None
        };
        let needs = lang::tr!(
            "NEEDS_KEY_PASSPHRASE:Key {p} is encrypted. Enter its passphrase.",
            "NEEDS_KEY_PASSPHRASE:Klucz {p} jest zaszyfrowany. Podaj jego hasło."
        );
        match ssh::parse_key(&text, pass) {
            Ok(key) => methods.push(Auth::Key {
                key,
                origin: KeyOrigin::File(p),
            }),
            // A bastion gets no questions about its key. The agent may have the same key, and when
            // nothing else works either, the message of the failure carries this note.
            Err(ssh::KeyError::NeedsPassphrase | ssh::KeyError::WrongPassphrase) if !target => {
                skipped = Some(lang::tr!(
                    "skipped key {p} of bastion {name}: it is encrypted. Add it to the SSH agent, or import it into the hosts file",
                    "pominięto klucz {p} bastionu {name}: jest zaszyfrowany. Dodaj go do agenta SSH albo zaimportuj do pliku z hostami"
                ));
                if let Some(key) = ssh::encrypted_key_info(&text) {
                    agent = Auth::AgentFirst(key.fingerprint);
                }
            }
            Err(ssh::KeyError::NeedsPassphrase) => {
                let in_agent = ssh::encrypted_key_info(&text)
                    .filter(|k| key_passphrase.is_none() && agent_has(&k.fingerprint));
                match in_agent {
                    Some(key) => {
                        agent = Auth::AgentFirst(key.fingerprint.clone());
                        passphrase = Some((needs, key.fingerprint));
                    }
                    None => return Err(needs),
                }
            }
            Err(ssh::KeyError::WrongPassphrase) => {
                return Err(lang::tr!(
                    "NEEDS_KEY_PASSPHRASE:Wrong passphrase for key {p}. Try again.",
                    "NEEDS_KEY_PASSPHRASE:Nieprawidłowe hasło klucza {p}. Spróbuj ponownie."
                ));
            }
            Err(ssh::KeyError::Invalid(d)) => {
                return Err(lang::tr!(
                    "File {p} does not contain a supported private key: {d}",
                    "Plik {p} nie zawiera obsługiwanego klucza prywatnego: {d}"
                ));
            }
            Err(ssh::KeyError::TooLarge) => {
                return Err(lang::tr!(
                    "Key file {p} is too large (the limit is 64 KiB).",
                    "Plik klucza {p} jest za duży (limit 64 KiB)."
                ));
            }
            Err(ssh::KeyError::Unreadable(d)) => {
                return Err(lang::tr!(
                    "Cannot read key file {p}: {d}",
                    "Nie można odczytać pliku klucza {p}: {d}"
                ));
            }
        }
    }
    methods.push(agent);
    if let Some(pw) = password {
        methods.push(Auth::Password(Arc::new(pw)));
    }
    Ok(Built {
        hop: hop(methods),
        skipped,
        passphrase,
    })
}

/// Whether the target was reached but did not let the user in, and may take the key from the file. A
/// server that accepts passwords alone (a network device) gets no question about the key, and so does
/// one that has already rejected this very key from the agent.
fn key_may_help(e: &ssh::Error, fingerprint: &str) -> bool {
    use ssh::Error as E;
    match e {
        E::AuthFailed {
            key_possible,
            tried_keys,
            ..
        } => *key_possible && !tried_keys.iter().any(|k| k == fingerprint),
        E::AgentUnavailable(_) | E::NoIdentities | E::AgentTimeout => true,
        _ => false,
    }
}

/// Takes out of the plans the key files on network shares that the user of this computer has not
/// allowed (`approvals.rs`); returns a note for each one.
fn refuse_key_paths(state: &AppState, plans: &mut [HopPlan]) -> Vec<String> {
    let mut notes = Vec::new();
    for plan in plans {
        let Some(p) = plan
            .key_path
            .take_if(|p| approvals::key_path_waits(state, p))
        else {
            continue;
        };
        let name = &plan.name;
        notes.push(lang::tr!(
            "skipped key file {p}: it is on a network share and its path was not entered on this computer; to allow it, open and save the host or folder it belongs to ({name})",
            "pominięto plik klucza {p}: leży na udziale sieciowym, a jego ścieżki nie wpisano na tym komputerze; aby ją dopuścić, otwórz i zapisz host albo katalog, do którego należy ({name})"
        ));
    }
    notes
}

/// Plans of the bastions of a host (`jump_chain`), without the host itself: the way of an RDP
/// session through a jump host. Empty when the host has no bastion.
pub(crate) fn bastion_plans(doc: &model::Document, id: Id) -> Result<Vec<HopPlan>, String> {
    doc.tree
        .jump_chain(id)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|b| plan_for(doc, b))
        .collect()
}

/// Connects the bastions of a host of another protocol (RDP, VNC) for `open_tunnel` and
/// `open_direct`.
async fn tunnel_session(
    app: &AppHandle,
    bastions: Vec<HopPlan>,
    keepalive_secs: u16,
    who: &str,
    attempt: Attempt,
) -> Result<ssh::Session, String> {
    // The session inside sees only the end of the tunnel, so with keepalive turned off nothing
    // would notice a lost network and the image would freeze without a word.
    let keepalive_secs = match keepalive_secs {
        0 => TUNNEL_KEEPALIVE_SECS,
        secs => secs,
    };
    let connecting = connect_bastions(app, bastions, keepalive_secs, who, attempt);
    attempt
        .run(&app.state::<AppState>(), who, connecting)
        .await?
}

/// SSH tunnel to `host:port` through the bastions of an RDP host: `None` without bastions. The
/// tunnel listens on a local port (`ssh::Tunnel::port`), which the caller closes once the session is
/// established (`ssh::Tunnel::stop_listening`), and lives as long as the value.
pub(crate) async fn open_tunnel(
    app: &AppHandle,
    bastions: Vec<HopPlan>,
    keepalive_secs: u16,
    who: &str,
    attempt: Attempt,
    host: &str,
    port: u16,
) -> Result<Option<ssh::Tunnel>, String> {
    if bastions.is_empty() {
        return Ok(None);
    }
    let state = app.state::<AppState>();
    let session = tunnel_session(app, bastions, keepalive_secs, who, attempt).await?;
    let log_app = app.clone();
    let log_who = who.to_owned();
    let log: ssh::TunnelLog = Arc::new(move |entry| {
        log_app
            .state::<AppState>()
            .log(format!("SSH tunnel: {log_who}: {entry}"));
    });
    // A bastion may wait long for a host that is off.
    let opening = session.tunnel(host.to_owned(), port, log);
    let tunnel = attempt.run(&state, who, opening).await?.map_err(|e| {
        state.log(format!("SSH tunnel: {who}: {}", e.log_text()));
        e.to_string()
    })?;
    state.log(format!(
        "SSH tunnel: {who}: local port {} forwards to {host}:{port}",
        tunnel.port()
    ));
    Ok(Some(tunnel))
}

/// Like `open_tunnel`, for a client in this process (VNC): the connection itself, without a local
/// port that other programs of the computer could use.
pub(crate) async fn open_direct(
    app: &AppHandle,
    bastions: Vec<HopPlan>,
    keepalive_secs: u16,
    who: &str,
    attempt: Attempt,
    host: &str,
    port: u16,
) -> Result<Option<ssh::Direct>, String> {
    if bastions.is_empty() {
        return Ok(None);
    }
    let state = app.state::<AppState>();
    let session = tunnel_session(app, bastions, keepalive_secs, who, attempt).await?;
    let opening = session.direct(host, port);
    let direct = attempt.run(&state, who, opening).await?.map_err(|e| {
        state.log(format!("SSH tunnel: {who}: {}", e.log_text()));
        e.to_string()
    })?;
    state.log(format!("SSH tunnel: {who}: connected to {host}:{port}"));
    Ok(Some(direct))
}

/// Connects through the bastions alone (the last one is the end of the SSH connection) for a tunnel
/// to a host of another protocol. Every bastion logs in with its own saved data, as on the way of
/// an SSH session; the host key questions and the questions of the server at login go to the user
/// like there. `who` names the session in the log.
pub(crate) async fn connect_bastions(
    app: &AppHandle,
    mut plans: Vec<HopPlan>,
    keepalive_secs: u16,
    who: &str,
    attempt: Attempt,
) -> Result<ssh::Session, String> {
    let state = app.state::<AppState>();
    let refused = refuse_key_paths(&state, &mut plans);
    let keepalive = keepalive(keepalive_secs);
    let peers = Peer::hops(&plans);
    let built = tokio::task::spawn_blocking(move || {
        plans
            .into_iter()
            .map(|plan| build_hop(plan, false, None, None, keepalive, &|_| false))
            .collect::<Result<Vec<_>, _>>()
    })
    .await
    .map_err(|e| e.to_string())?
    .inspect_err(|e| state.log(format!("SSH tunnel: {who}: {e}")))?;
    let (hops, skipped): (Vec<Hop>, Vec<Option<String>>) =
        built.into_iter().map(|b| (b.hop, b.skipped)).unzip();
    let skipped: Vec<String> = refused
        .into_iter()
        .chain(skipped.into_iter().flatten())
        .collect();
    for note in &skipped {
        state.log(format!("SSH tunnel: {who}: {note}"));
    }
    let route = hops
        .iter()
        .map(|h| format!("{}:{}", h.host, h.port))
        .collect::<Vec<_>>()
        .join(" -> ");
    state.log(format!("SSH tunnel: {who}: connecting through {route}"));
    let verifier = verifier(app, peers, attempt);
    let app3 = app.clone();
    let responder: KbdResponder = Arc::new(move |question| {
        let app = app3.clone();
        Box::pin(ask_ssh_prompt(app, question, attempt))
    });
    let started = Instant::now();
    match ssh::Session::connect_interactive(&hops, verifier, responder).await {
        Ok(session) => {
            for note in session.notes() {
                state.log(format!("SSH tunnel: {who}: {note}"));
            }
            state.log(format!(
                "SSH tunnel: {who}: bastions connected in {}",
                duration_text(started.elapsed())
            ));
            Ok(session)
        }
        Err(e) => {
            state.log(format!("SSH tunnel: {who}: {}", e.log_text()));
            let reason = if skipped.is_empty() {
                e.to_string()
            } else {
                format!("{e} ({})", skipped.join("; "))
            };
            Err(lang::tr!(
                "Connecting through the bastion failed: {reason}",
                "Połączenie przez bastion nie powiodło się: {reason}"
            ))
        }
    }
}

/// End of a session that the program closed: the tab was closed, the hosts file was locked or the
/// interface was reloaded (the entries of a lock and of a reload come separately).
pub(crate) const CLOSED_IN_PROGRAM: &str =
    "closed in the program (tab closed, hosts file locked or interface reloaded)";

/// End of an SSH session whose channel ended without a report from the server.
const CHANNEL_ENDED: &str = "the channel ended";

/// Short tag of a session for the diagnostic log: the beginning of its identifier, the same as in
/// the name of the session log file.
pub(crate) fn session_tag(id: Uuid) -> String {
    let mut tag = id.simple().to_string();
    tag.truncate(8);
    tag
}

/// Duration for the diagnostic log: milliseconds below 10 s, then seconds, and from 10 minutes
/// minutes and seconds.
pub(crate) fn duration_text(d: Duration) -> String {
    let secs = d.as_secs();
    if secs < 10 {
        format!("{} ms", d.as_millis())
    } else if secs < 600 {
        format!("{secs} s")
    } else {
        format!("{} min {} s", secs / 60, secs % 60)
    }
}

/// Message for a connection interrupted by a file lock or an interface reload.
pub fn interrupted_message(locked: bool) -> &'static str {
    if locked {
        lang::pick(
            "The hosts file was locked while connecting.",
            "Plik z hostami został zablokowany w trakcie łączenia.",
        )
    } else {
        lang::pick(
            "The interface was reloaded while connecting.",
            "Interfejs został przeładowany w trakcie łączenia.",
        )
    }
}

/// The `closed` control message: the connection of the session ended.
pub(crate) fn closed_message() -> InvokeResponseBody {
    control(r#"{"t":"closed"}"#)
}

fn control(json: &str) -> InvokeResponseBody {
    InvokeResponseBody::Json(json.to_owned())
}

/// The amount of output after which the message goes out right away (it may exceed it by one
/// packet).
const BATCH_MAX: usize = 64 * 1024;
/// Chunks smaller than this go to the interface at most once per `SMALL_GAP`. Every message is a
/// separate call in the view (Tauri delivers small bodies through `eval` with an unbounded queue),
/// and `Flow` counts only bytes: without this a server sending packets of one byte each would flood
/// the view with millions of messages within the window. Big chunks are limited by the `Flow`
/// window.
const SMALL_BATCH: usize = 16 * 1024;
const SMALL_GAP: Duration = Duration::from_millis(2);

/// Joins the events from the shell into chunks for the interface. The order of events is kept: a
/// control event received while collecting waits for the next call of `next`.
struct Batcher {
    rx: tokio::sync::mpsc::Receiver<ShellEvent>,
    held: Option<ShellEvent>,
    last_small: Option<tokio::time::Instant>,
}

impl Batcher {
    fn new(rx: tokio::sync::mpsc::Receiver<ShellEvent>) -> Self {
        Self {
            rx,
            held: None,
            last_small: None,
        }
    }

    async fn next(&mut self) -> Option<ShellEvent> {
        let ev = match self.held.take() {
            Some(ev) => ev,
            None => self.rx.recv().await?,
        };
        let ShellEvent::Data(mut buf) = ev else {
            return Some(ev);
        };
        self.fill(&mut buf);
        if buf.len() < SMALL_BATCH {
            // The first small chunk after a pause (e.g. a key echo) goes without waiting.
            if let Some(due) = self.last_small.map(|t| t + SMALL_GAP)
                && tokio::time::Instant::now() < due
            {
                tokio::time::sleep_until(due).await;
                self.fill(&mut buf);
            }
            self.last_small = Some(tokio::time::Instant::now());
        }
        Some(ShellEvent::Data(buf))
    }

    /// Adds to `buf` the data already waiting in the queue, up to `BATCH_MAX` or the first event
    /// that is not data.
    fn fill(&mut self, buf: &mut Vec<u8>) {
        while self.held.is_none() && buf.len() < BATCH_MAX {
            match self.rx.try_recv() {
                Ok(ShellEvent::Data(d)) => buf.extend_from_slice(&d),
                Ok(other) => self.held = Some(other),
                Err(_) => break,
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn connect_ssh(
    app: AppHandle,
    state: State<'_, AppState>,
    host_id: Id,
    cols: u32,
    rows: u32,
    password: Option<String>,
    key_passphrase: Option<String>,
    cli: Option<bool>,
    files: Option<bool>,
    attempt: Option<Uuid>,
    on_event: Channel<InvokeResponseBody>,
) -> Result<Uuid, String> {
    // Read before the first `await`, like the lock counter below.
    let (attempt, _running) = Attempt::begin(&state, attempt);
    // CLI console of an RDP host: the same SSH connection, but to a Windows host (see
    // `cli_plan_for`).
    let cli = cli.unwrap_or(false);
    // Files tab: the same SSH connection without a shell, only SFTP (see `files_watch`).
    let files = files.unwrap_or(false);
    if cli && files {
        return Err(lang::pick(
            "The CLI console has no files tab.",
            "Konsola CLI nie ma karty plików.",
        )
        .into());
    }
    // A lock and a new unlock during connecting leave the file unlocked,
    // but the interface dropped the tabs of the sessions from before the lock.
    let locks = state.locks.load(Ordering::SeqCst);
    let (mut plans, host_name, keepalive_secs, settings_term, forwards) = state
        .read(|doc| {
            let host = doc
                .tree
                .host(host_id)
                .ok_or(lang::pick("No such host", "Nie ma takiego hosta"))?;
            if !cli && host.protocol != Protocol::Ssh {
                return Err(
                    lang::pick("This host does not use SSH.", "Ten host nie używa SSH.")
                        .to_string(),
                );
            }
            let name = host.name.clone();
            let mut plans = doc
                .tree
                .jump_chain(host_id)
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|id| plan_for(doc, id))
                .collect::<Result<Vec<_>, _>>()?;
            plans.push(if cli {
                cli_plan_for(doc, host_id)?
            } else {
                plan_for(doc, host_id)?
            });
            // Forwards start only with a terminal of the SSH host itself: a files tab or a second
            // view of the host would only find the ports taken.
            let forwards: Vec<model::forward::Forward> = if cli || files {
                Vec::new()
            } else {
                host.forwards
                    .iter()
                    .filter(|f| f.enabled)
                    .cloned()
                    .collect()
            };
            Ok((
                plans,
                name,
                doc.settings.ssh_keepalive_secs,
                doc.settings.ssh_term.clone(),
                forwards,
            ))
        })
        .await?;
    // The session identifier from the start, so that every log entry of the session carries its tag
    // (the same as in the name of the session log file) and entries of two sessions to one host can
    // be told apart.
    let id = Uuid::new_v4();
    let who = format!("{host_name} [{}]", session_tag(id));
    let refused = refuse_key_paths(&state, &mut plans);
    // The password given when connecting and the key passphrase concern only the target and are not
    // saved anywhere.
    let asked_password = password.is_some();
    let target_has_saved_password = plans.last().is_some_and(|p| p.password.is_some());
    let target_key_path = plans.last().and_then(|p| p.key_path.clone());
    let term = plans
        .last()
        .and_then(|p| p.term.clone())
        .unwrap_or(settings_term);
    let login_command = plans.last().and_then(|p| p.login_command.clone());
    let command = plans.last().and_then(|p| p.command);
    let keepalive = keepalive(keepalive_secs);
    let peers = Peer::hops(&plans);
    let legacy_hops = plans.iter().filter(|p| p.legacy).count();
    let last = plans.len().saturating_sub(1);
    // Reading the key file and decrypting it (KDF) outside the document lock.
    let built = tokio::task::spawn_blocking(move || {
        let key_passphrase = key_passphrase.map(Zeroizing::new);
        let password = password.map(Zeroizing::new);
        // This closure runs on a thread for blocking work, so it may wait for the agent.
        let runtime = tokio::runtime::Handle::current();
        let agent_has = |fingerprint: &str| runtime.block_on(ssh::agent_has_key(fingerprint));
        plans
            .into_iter()
            .enumerate()
            .map(|(i, plan)| {
                build_hop(
                    plan,
                    i == last,
                    password.as_deref().map(String::as_str),
                    key_passphrase.as_deref().map(String::as_str),
                    keepalive,
                    &agent_has,
                )
            })
            .collect::<Result<Vec<_>, _>>()
    })
    .await
    .map_err(|e| e.to_string())?
    .inspect_err(|e: &String| {
        if !e.starts_with("NEEDS_KEY_PASSPHRASE:") {
            state.log(format!("SSH: {who}: {e}"));
        } else if let Some(reason) = e.strip_prefix("NEEDS_KEY_PASSPHRASE:") {
            let path = target_key_path.as_deref().unwrap_or("");
            // Told apart by the beginning of the text in both languages: the error code is the same
            // for both reasons.
            if reason.starts_with("Wrong") || reason.starts_with("Nieprawidłowe") {
                state.log(format!("SSH: {who}: wrong passphrase for key {path}"));
            } else {
                state.log(format!("SSH: {who}: key {path} needs a passphrase"));
            }
        }
    })?;
    let mut hops = Vec::new();
    let mut skipped = Vec::new();
    // Set only for the target.
    let mut key_question = None;
    for b in built {
        hops.push(b.hop);
        skipped.push(b.skipped);
        key_question = b.passphrase;
    }
    if key_question.is_some() {
        state.log(format!(
            "SSH: {who}: the key file is encrypted, the SSH agent has the same key and will be used"
        ));
    }
    let skipped: Vec<String> = refused
        .into_iter()
        .chain(skipped.into_iter().flatten())
        .collect();
    for note in &skipped {
        state.log(format!("SSH: {who}: {note}"));
    }
    let hop_addrs: Vec<String> = hops
        .iter()
        .map(|h| format!("{}:{}", h.host, h.port))
        .collect();
    let connect_started = Instant::now();
    if cli {
        state.log(format!("SSH: connecting to {who} (CLI console)"));
    } else if files {
        state.log(format!("SSH: connecting to {who} (files only)"));
    } else {
        state.log(format!("SSH: connecting to {who}"));
    }
    if legacy_hops > 0 {
        state.log(format!(
            "SSH: {who}: legacy algorithms allowed (hops: {legacy_hops})"
        ));
    }

    let verifier = verifier(&app, peers, attempt);

    let app3 = app.clone();
    let responder: KbdResponder = Arc::new(move |question| {
        let app = app3.clone();
        Box::pin(ask_ssh_prompt(app, question, attempt))
    });

    let connecting = ssh::Session::connect_interactive(&hops, verifier, responder);
    let session = match attempt.run(&state, &who, connecting).await? {
        Ok(s) => s,
        Err(e) => {
            state.log(format!("SSH: {who}: {}", e.log_text()));
            // The agent had the key of the encrypted file, but the server has not seen it (the agent
            // did not sign, or its other keys used up the attempts): the file is left.
            if let Some((question, _)) = key_question.filter(|(_, key)| key_may_help(&e, key)) {
                state.log(format!("SSH: {who}: the key file needs a passphrase"));
                return Err(question);
            }
            // No agent, no keys or the keys rejected: the frontend will ask for the password and
            // try again. A server that does not accept a password (neither directly nor through
            // keyboard-interactive) gets no question, because the password would not be sent
            // anyway.
            let needs_password =
                !asked_password && !target_has_saved_password && e.password_may_help();
            if needs_password {
                // The previous entry looks like a failure, and it is the ordinary course of things
                // when logging in with a password.
                state.log(format!(
                    "SSH: {who}: no login method without a password, the program asks for the password and will connect again"
                ));
            }
            // A skipped key file is sometimes the real cause of the failure, so the message names
            // it.
            let reason = if skipped.is_empty() {
                e.to_string()
            } else {
                format!("{e} ({})", skipped.join("; "))
            };
            return Err(if needs_password {
                format!("NEEDS_PASSWORD:{reason}")
            } else {
                reason
            });
        }
    };
    // A files tab opens no shell: the SFTP channel opens right away, so that a server without SFTP
    // is reported when connecting, and an account limited to SFTP (`ForceCommand internal-sftp`),
    // which refuses a shell, works too.
    let (shell, rx, sftp) = if files {
        match attempt.run(&state, &who, session.open_sftp()).await? {
            Ok(sftp) => (None, None, Some(Arc::new(sftp))),
            Err(e) => {
                state.log(format!("SSH: {who}: {e}"));
                session.disconnect().await;
                return Err(e.to_string());
            }
        }
    } else {
        let opening = async {
            match command {
                Some(cmd) => session.open_command(&term, cols, rows, cmd).await,
                None => session.open_shell(&term, cols, rows).await,
            }
        };
        match attempt.run(&state, &who, opening).await? {
            Ok((shell, rx)) => (Some(shell), Some(rx), None),
            Err(e) => {
                state.log(format!("SSH: {who}: {e}"));
                session.disconnect().await;
                return Err(e.to_string());
            }
        }
    };
    state.log(format!(
        "SSH: connected to {who} in {}",
        duration_text(connect_started.elapsed())
    ));
    for note in session.notes() {
        state.log(format!("SSH: {who}: {note}"));
    }
    for (i, used) in session.auth_used().iter().enumerate() {
        let hop = hop_addrs.get(i).map(String::as_str).unwrap_or("?");
        let how = match used {
            AuthUsed::StoredKey(k) => {
                format!(
                    "with a key from the hosts file ({} {})",
                    k.algorithm, k.fingerprint
                )
            }
            AuthUsed::KeyFile { path, info } => format!(
                "with a key from the file {path} ({} {})",
                info.algorithm, info.fingerprint
            ),
            AuthUsed::Agent(k) => {
                format!(
                    "with a key from the SSH agent ({} {})",
                    k.algorithm, k.fingerprint
                )
            }
            AuthUsed::Password if asked_password && i + 1 == hop_addrs.len() => {
                "with the password given when connecting".to_string()
            }
            AuthUsed::Password => "with the password saved in the hosts file".to_string(),
            AuthUsed::Interactive => "with answers to the server's questions".to_string(),
            AuthUsed::None => "without authentication (the server did not require it)".to_string(),
        };
        state.log(format!("SSH: {who}: {hop}: authenticated {how}"));
    }
    let starting = start_forwards(&app, &session, host_id, &forwards, &who);
    let (running, forward_states) = attempt.run(&state, &who, starting).await?;
    let live = Arc::new(Live {
        session,
        shell,
        name: host_name.clone(),
        sftp: tokio::sync::Mutex::new(sftp),
        forwards: std::sync::Mutex::new(Some(vec![running])),
        forward_states: std::sync::Mutex::new(forward_states),
        host: host_id,
    });
    state
        .sessions
        .lock()
        .expect("sessions")
        .insert(id, live.clone());
    let flow = Arc::new(Flow::new(SSH_WINDOW));
    state
        .ssh_flow
        .lock()
        .expect("flow")
        .insert(id, flow.clone());
    // A file lock first sets `inner` to `None`, and then empties the session map. A session
    // inserted before the lock will be closed by it, and one inserted after the lock sees `None`
    // and closes here, before it is returned to the interface. An interface reload during
    // connecting (`reset_after_reload`) works the same way: the new interface has no tab for this
    // session. A tab closed at this moment ends here too, before the command after login.
    let locked = state.inner.lock().await.is_none();
    if locked || state.locks.load(Ordering::SeqCst) != locks || attempt.over(&state) {
        state.ssh_flow.lock().expect("flow").remove(&id);
        let l = state.sessions.lock().expect("sessions").remove(&id);
        if let Some(l) = l
            && let Some(msg) = close_live(l, Vec::new()).await
        {
            state.log(msg);
        }
        return Err(interrupted_message(locked).into());
    }
    let opened_at = Instant::now();
    let Some(rx) = rx else {
        tokio::spawn(files_watch(app.clone(), id, live, who, opened_at, on_event));
        return Ok(id);
    };
    // Command after login (target only). Its content never goes to the log.
    if let Some(cmd) = login_command
        && let Some(shell) = &live.shell
    {
        match shell.send_line(&cmd) {
            Ok(()) => state.log(format!("SSH: {who}: command after login sent")),
            Err(e) => state.log(format!("SSH: {who}: command after login not sent: {e}")),
        }
    }

    let app3 = app.clone();
    let log_sessions = state.config.lock().expect("config").log_sessions;
    let mut session_log = if log_sessions {
        match session_log::open(&state.data_dir, &host_name, &session_tag(id)) {
            Ok(f) => Some(f),
            Err(e) => {
                state.log(format!(
                    "session log: cannot create the file for {host_name}: {e}"
                ));
                None
            }
        }
    } else {
        None
    };
    tokio::spawn(async move {
        // Bytes of output written to the session log.
        let mut logged: u64 = 0;
        let alive = || {
            app3.state::<AppState>()
                .sessions
                .lock()
                .expect("sessions")
                .contains_key(&id)
        };
        let mut events = Batcher::new(rx);
        // Why the loop ended, for the log.
        let mut ended = CHANNEL_ENDED;
        while let Some(ev) = events.next().await {
            // A session taken out of the map (closing the tab, a file lock) no longer sends
            // anything to the interface, also when its closing still waits for the network.
            if !alive() {
                ended = CLOSED_IN_PROGRAM;
                break;
            }
            let mut counted = false;
            let body = match ev {
                ShellEvent::Data(d) => {
                    // Turning the session log off in Settings also ends writing for the sessions
                    // already open.
                    if session_log.is_some()
                        && !app3
                            .state::<AppState>()
                            .config
                            .lock()
                            .expect("config")
                            .log_sessions
                    {
                        app3.state::<AppState>().log(format!(
                            "session log: writing for {host_name} stopped, the log was turned off"
                        ));
                        session_log = None;
                    }
                    if session_log.is_some() {
                        logged += d.len() as u64;
                        if logged > session_log::MAX_LOG {
                            // A server that sends without end must not fill the disk.
                            app3.state::<AppState>().log(format!(
                                "session log: writing for {host_name} stopped at the size limit"
                            ));
                            session_log = None;
                        }
                    }
                    if let Some(f) = session_log.as_mut()
                        && let Err(e) = f.write_all(&d)
                    {
                        // The first write error (e.g. a full disk) goes to the log, further writing
                        // is turned off so as not to flood the log.
                        app3.state::<AppState>()
                            .log(format!("session log: writing for {host_name} stopped: {e}"));
                        session_log = None;
                    }
                    // We count before sending: an acknowledgment from the interface may arrive
                    // before this loop gets back to work (as with the RDP image).
                    flow.sent(d.len() as u64);
                    counted = true;
                    InvokeResponseBody::Raw(d)
                }
                ShellEvent::Exit(code) => {
                    app3.state::<AppState>().log(format!(
                        "SSH: {who}: the remote shell or command exited with code {code}"
                    ));
                    control(&format!(r#"{{"t":"exit","code":{code}}}"#))
                }
                ShellEvent::Closed => {
                    ended = "the server closed the channel";
                    control(r#"{"t":"closed"}"#)
                }
            };
            if on_event.send(body).is_err() {
                ended = "the interface no longer receives the session";
                break;
            }
            // After the window is exceeded we stop taking events from the `ssh` crate: its queue
            // fills up and the channel reader stops, and with it the receiving from the network.
            // The end of the session (closing the tab, a file lock) interrupts the wait.
            if counted && !flow.wait(alive).await {
                ended = CLOSED_IN_PROGRAM;
                break;
            }
        }
        // A session closed in the program ends its event stream without an event from the server.
        if ended == CHANNEL_ENDED && !alive() {
            ended = CLOSED_IN_PROGRAM;
        }
        end_session(&app3, id, &who, opened_at, ended).await;
    });
    Ok(id)
}

/// End of an SSH session's loop (the terminal one and the files one): takes the session out of the
/// map, aborts its uploads and downloads, disconnects and writes the end entry with the reason.
async fn end_session(app: &AppHandle, id: Uuid, who: &str, opened_at: Instant, ended: &str) {
    let state = app.state::<AppState>();
    state.ssh_flow.lock().expect("flow").remove(&id);
    let mut uploads = crate::upload::take_session_uploads(&state, Some(id));
    crate::download::drop_session_downloads(&state, id);
    let live = state.sessions.lock().expect("sessions").remove(&id);
    // An upload started between the first take and the removal of the session is in the map
    // already (`upload_start` checks the session only after inserting).
    uploads.extend(crate::upload::take_session_uploads(&state, Some(id)));
    // The ports of the forwards are free at once, for a reconnected session (see `close_live`).
    if let Some(live) = &live {
        drop(live.forwards.lock().expect("forwards").take());
    }
    // We abort the uploads before disconnecting, so that the temporary files disappear from the
    // server.
    crate::upload::abort_pending(uploads).await;
    if let Some(live) = live {
        live.session.disconnect().await;
    }
    state.log(format!(
        "SSH: session with {who} ended after {}: {ended}",
        duration_text(opened_at.elapsed())
    ));
}

/// How often a files tab checks whether its connection is still alive. It has no shell channel
/// whose end would report it; a dead link is found by keepalive, which closes the connection.
const FILES_WATCH_EVERY: Duration = Duration::from_secs(1);

/// Loop of a files tab (an SSH session without a shell): waits until the program closes the
/// session or the connection ends, and in the latter case tells the interface with the `closed`
/// message, like a terminal whose channel ended.
async fn files_watch(
    app: AppHandle,
    id: Uuid,
    live: Arc<Live>,
    who: String,
    opened_at: Instant,
    on_event: Channel<InvokeResponseBody>,
) {
    let alive = || {
        app.state::<AppState>()
            .sessions
            .lock()
            .expect("sessions")
            .contains_key(&id)
    };
    let ended = loop {
        tokio::time::sleep(FILES_WATCH_EVERY).await;
        if !alive() {
            break CLOSED_IN_PROGRAM;
        }
        if live.session.is_closed() {
            let _ = on_event.send(control(r#"{"t":"closed"}"#));
            break "the connection ended";
        }
    };
    drop(live);
    end_session(&app, id, &who, opened_at, ended).await;
}

fn live(state: &AppState, id: Uuid) -> Result<Arc<Live>, String> {
    state
        .sessions
        .lock()
        .expect("sessions")
        .get(&id)
        .cloned()
        .ok_or_else(|| {
            lang::pick("The session no longer exists.", "Sesja już nie istnieje.").to_string()
        })
}

/// Keyboard data as raw bytes; the session identifier in the `x-session` header. The command is
/// synchronous on purpose (like `rdp_send`): Tauri runs such calls one after another, and `write`
/// only puts the bytes into the session's queue, from which one writer task sends them to the SSH
/// channel. An `async` command would be run as separate tasks and would swap chunks.
#[tauri::command]
pub fn ssh_write(state: State<'_, AppState>, request: Request<'_>) -> Result<(), String> {
    let InvokeBody::Raw(data) = request.body() else {
        return Err(lang::pick("Raw data expected.", "Oczekiwano surowych danych.").into());
    };
    let id = request
        .headers()
        .get("x-session")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or(lang::pick(
            "Session identifier is missing.",
            "Brak identyfikatora sesji.",
        ))?;
    let live = live(&state, id)?;
    let shell = live.shell.as_ref().ok_or_else(no_terminal)?;
    shell.write(data.clone()).map_err(|e| {
        if !matches!(e, ssh::Error::WriteBacklog) {
            return e.to_string();
        }
        // The server is not receiving data (the write queue is full): a log entry once per session.
        if shell.first_backlog_report() {
            state.log(format!("SSH: {}: {e}", live.name));
        }
        // The prefix tells the interface that the typed or pasted text was dropped.
        format!("WRITE_BACKLOG:{e}")
    })
}

/// Acknowledgment from the interface: this many bytes of terminal output were processed (see
/// `Flow`). Synchronous like `ssh_write`: it only subtracts from the counter.
#[tauri::command]
pub fn ssh_ack(state: State<'_, AppState>, id: Uuid, bytes: u64) {
    let flow = state.ssh_flow.lock().expect("flow").get(&id).cloned();
    if let Some(flow) = flow {
        flow.ack(bytes);
    }
}

/// A resize goes through the same queue as the data, so it does not overtake the bytes sent before
/// it.
#[tauri::command]
pub fn ssh_resize(
    state: State<'_, AppState>,
    id: Uuid,
    cols: u32,
    rows: u32,
) -> Result<(), String> {
    live(&state, id)?
        .shell
        .as_ref()
        .ok_or_else(no_terminal)?
        .resize(cols, rows)
        .map_err(|e| e.to_string())
}

/// Error of a terminal command sent to a files tab, which has no shell.
fn no_terminal() -> String {
    lang::pick("This tab has no terminal.", "Ta karta nie ma terminala.").to_string()
}

/// The longest closing of the shell and disconnecting of an SSH session. Both only put a message
/// into the connection's queue, but when the server has stopped receiving data, the queue stays
/// full and the wait would have no end.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Closes an SSH session already taken out of the map: first aborts its uploads (`uploads`), so
/// that the temporary files disappear from the server, then closes the shell and disconnects. Every
/// step has a time limit, so a hung connection does not hold up the file lock or the closing of a
/// tab; after it is up the handle is abandoned, and the connection ends when the russh loop
/// releases it. Returns an entry for the diagnostic log when the time limit has passed.
pub(crate) async fn close_live(
    live: Arc<Live>,
    uploads: Vec<Arc<crate::upload::Pending>>,
) -> Option<String> {
    // The listeners close first, so no new forwarded connection starts during the disconnect.
    // Aborting the uploads may take seconds on a dead link, and a reconnected session waits for the
    // same ports.
    drop(live.forwards.lock().expect("forwards").take());
    crate::upload::abort_pending(uploads).await;
    let closed = tokio::time::timeout(CLOSE_TIMEOUT, async {
        if let Some(shell) = &live.shell {
            let _ = shell.close().await;
        }
        live.session.disconnect().await;
    })
    .await;
    closed.is_err().then(|| {
        format!(
            "SSH: {}: the server did not acknowledge the close in time, the connection was dropped",
            live.name
        )
    })
}

/// Starts the port forwards of a terminal session. A forward that does not start leaves the session
/// working; one that opens this computer to others waits for its user (`approvals.rs`).
async fn start_forwards(
    app: &AppHandle,
    session: &ssh::Session,
    host: Id,
    forwards: &[model::forward::Forward],
    who: &str,
) -> (ssh::Forwards, Vec<ForwardStatus>) {
    let state = app.state::<AppState>();
    let waits: Vec<bool> = forwards
        .iter()
        .map(|f| approvals::forward_waits(&state, host, f))
        .collect();
    let allowed: Vec<_> = forwards
        .iter()
        .zip(&waits)
        .filter(|(_, waits)| !**waits)
        .map(|(f, _)| f.clone())
        .collect();
    let (running, started) = run_forwards(app, session, &allowed, who).await;
    let mut started = started.into_iter();
    let states = forwards
        .iter()
        .zip(waits)
        .filter_map(|(f, waits)| {
            if !waits {
                return started.next();
            }
            state.log(format!(
                "SSH forward: {who}: {} waits for the user of this computer to allow it",
                forward_spec(f).describe()
            ));
            Some(ForwardStatus {
                forward: f.clone(),
                listening: None,
                error: None,
                waiting: true,
            })
        })
        .collect();
    (running, states)
}

/// Starts the given forwards and logs the state of each one.
async fn run_forwards(
    app: &AppHandle,
    session: &ssh::Session,
    forwards: &[model::forward::Forward],
    who: &str,
) -> (ssh::Forwards, Vec<ForwardStatus>) {
    let specs: Vec<ssh::ForwardSpec> = forwards.iter().map(forward_spec).collect();
    let log_app = app.clone();
    let log_who = who.to_owned();
    let log: ssh::TunnelLog = Arc::new(move |entry| {
        log_app
            .state::<AppState>()
            .log(format!("SSH forward: {log_who}: {entry}"));
    });
    let (running, states) = session.forward(&specs, log).await;
    let states = forwards
        .iter()
        .zip(states)
        .map(|(f, st)| {
            let (listening, error) = match st {
                ssh::ForwardState::Listening { port } => (Some(port), None),
                ssh::ForwardState::Failed(e) => (None, Some(e)),
            };
            ForwardStatus {
                forward: f.clone(),
                listening,
                error,
                waiting: false,
            }
        })
        .collect();
    (running, states)
}

/// Starts one forward of a running session again (`index` in the list of `ssh_forwards`): one that
/// failed (the port was still taken by the previous session) or, with `allow`, one that waited for
/// the user of this computer, whose agreement is remembered. Returns the new states.
#[tauri::command]
pub async fn ssh_forward_start(
    app: AppHandle,
    state: State<'_, AppState>,
    id: Uuid,
    index: usize,
    allow: bool,
) -> Result<Vec<ForwardStatus>, String> {
    let live = live(&state, id)?;
    let states = || live.forward_states.lock().expect("forward states").clone();
    let Some(status) = states().get(index).cloned() else {
        return Ok(states());
    };
    if status.listening.is_some() || (status.waiting && !allow) {
        return Ok(states());
    }
    if status.waiting {
        approvals::approve_forwards(&state, live.host, [&status.forward]);
    }
    let who = format!("{} [{}]", live.name, session_tag(id));
    let (running, started) = run_forwards(
        &app,
        &live.session,
        std::slice::from_ref(&status.forward),
        &who,
    )
    .await;
    // A session closed in the meantime has given its forwards up; this one ends here.
    match live.forwards.lock().expect("forwards").as_mut() {
        Some(groups) => groups.push(running),
        None => return Ok(states()),
    }
    if let Some(new) = started.into_iter().next() {
        let mut all = live.forward_states.lock().expect("forward states");
        // Two quick clicks: the second attempt finds the port taken by the first one.
        if let Some(old) = all.get_mut(index).filter(|s| s.listening.is_none()) {
            *old = new;
        }
    }
    Ok(states())
}

fn forward_spec(f: &model::forward::Forward) -> ssh::ForwardSpec {
    use model::forward::ForwardKind;
    match f.kind {
        ForwardKind::Local => ssh::ForwardSpec::Local {
            bind: f.bind.clone(),
            port: f.port,
            host: model::bare_address(&f.host).to_owned(),
            host_port: f.host_port,
        },
        ForwardKind::Remote => ssh::ForwardSpec::Remote {
            bind: f.bind.clone(),
            port: f.port,
            host: model::bare_address(&f.host).to_owned(),
            host_port: f.host_port,
        },
        ForwardKind::Dynamic => ssh::ForwardSpec::Dynamic {
            bind: f.bind.clone(),
            port: f.port,
        },
    }
}

/// State of the port forwards of an SSH session, for the session bar (empty without forwards).
#[tauri::command]
pub fn ssh_forwards(state: State<'_, AppState>, id: Uuid) -> Vec<ForwardStatus> {
    state
        .sessions
        .lock()
        .expect("sessions")
        .get(&id)
        .map(|l| l.forward_states.lock().expect("forward states").clone())
        .unwrap_or_default()
}

/// Closes an SSH session or an FTP files tab (the interface closes both the same way).
#[tauri::command]
pub async fn ssh_close(state: State<'_, AppState>, id: Uuid) -> Result<(), String> {
    let ftp = state.ftp.lock().expect("ftp").remove(&id);
    if let Some(f) = ftp {
        let uploads = crate::upload::take_session_uploads(&state, Some(id));
        crate::download::drop_session_downloads(&state, id);
        crate::ftp_sessions::close_ftp(f, uploads).await;
        return Ok(());
    }
    let l = state.sessions.lock().expect("sessions").remove(&id);
    state.ssh_flow.lock().expect("flow").remove(&id);
    let uploads = crate::upload::take_session_uploads(&state, Some(id));
    crate::download::drop_session_downloads(&state, id);
    match l {
        Some(l) => {
            if let Some(msg) = close_live(l, uploads).await {
                state.log(msg);
            }
        }
        None => crate::upload::abort_pending(uploads).await,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hop_is_named_with_the_bastion_before_it() {
        let plan = |name: &str, host: &str, port| HopPlan {
            name: name.into(),
            host: host.into(),
            port,
            username: String::new(),
            stored_key: None,
            key_path: None,
            password: None,
            legacy: false,
            term: None,
            login_command: None,
            command: None,
        };
        let peers = Peer::hops(&[
            plan("outer", "GW.example", 22),
            plan("inner", "10.0.0.1", 2222),
            plan("target", "10.0.0.5", 22),
        ]);
        let via: Vec<_> = peers.iter().map(|p| p.via.clone()).collect();
        assert_eq!(peers[2].name, "target");
        assert_eq!(
            via,
            [
                None,
                Some(("outer".into(), "gw.example:22".into())),
                Some(("inner".into(), "10.0.0.1:2222".into())),
            ]
        );
    }

    #[test]
    fn one_address_behind_two_bastions_is_two_servers() {
        let address = |bastion: Option<&str>| {
            let bastions: Vec<_> = bastion
                .map(|host| HopPlan {
                    name: "gw".into(),
                    host: host.into(),
                    port: 22,
                    username: String::new(),
                    stored_key: None,
                    key_path: None,
                    password: None,
                    legacy: false,
                    term: None,
                    login_command: None,
                    command: None,
                })
                .into_iter()
                .collect();
            Peer::new("host".into(), "SRV.example".into(), 3389, &bastions).address()
        };
        assert_eq!(address(None), ("srv.example".into(), 3389, None));
        assert_eq!(address(Some("GW-A")), address(Some("gw-a")));
        assert_ne!(address(Some("gw-a")), address(Some("gw-b")));
        assert_ne!(address(Some("gw-a")), address(None));
    }

    fn data(b: &[u8]) -> ShellEvent {
        ShellEvent::Data(b.to_vec())
    }

    #[tokio::test]
    async fn batcher_joins_queued_data_and_keeps_order() {
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        for ev in [
            data(b"a"),
            data(b"b"),
            ShellEvent::Exit(3),
            data(b"c"),
            ShellEvent::Closed,
        ] {
            tx.send(ev).await.unwrap();
        }
        drop(tx);
        let mut b = Batcher::new(rx);
        assert!(matches!(b.next().await, Some(ShellEvent::Data(d)) if d == b"ab"));
        assert!(matches!(b.next().await, Some(ShellEvent::Exit(3))));
        assert!(matches!(b.next().await, Some(ShellEvent::Data(d)) if d == b"c"));
        assert!(matches!(b.next().await, Some(ShellEvent::Closed)));
        assert!(b.next().await.is_none());
    }

    #[tokio::test]
    async fn small_batches_are_spaced_and_large_ones_are_split() {
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let mut b = Batcher::new(rx);
        tx.send(data(b"x")).await.unwrap();
        assert!(matches!(b.next().await, Some(ShellEvent::Data(d)) if d == b"x"));
        // The moment the gap counts from. A clock read here would come later when the thread of the
        // test is held up on a loaded machine, and the wait would then look too short.
        let first = b.last_small.unwrap();
        tx.send(data(b"y")).await.unwrap();
        assert!(matches!(b.next().await, Some(ShellEvent::Data(d)) if d == b"y"));
        assert!(
            first.elapsed() >= SMALL_GAP,
            "the second small chunk waits at least SMALL_GAP"
        );
        // A queue bigger than BATCH_MAX gives several messages, each longer by a packet at most.
        let chunk = vec![7u8; 16 * 1024];
        for _ in 0..6 {
            tx.send(ShellEvent::Data(chunk.clone())).await.unwrap();
        }
        drop(tx);
        let mut sizes = Vec::new();
        while let Some(ShellEvent::Data(d)) = b.next().await {
            sizes.push(d.len());
        }
        assert_eq!(sizes, [BATCH_MAX, 2 * chunk.len()]);
    }

    fn key(alg: &str, fp: &str) -> TrustedKey {
        TrustedKey {
            protocol: Protocol::Ssh,
            host: "h".into(),
            port: 22,
            algorithm: alg.into(),
            fingerprint: fp.into(),
            via: None,
        }
    }

    #[test]
    fn changed_algorithm_is_reported_as_a_change() {
        let mut doc = model::Document::default();
        assert_eq!(previous_key(&doc, &key("ssh-ed25519", "AAA")), Some(None));
        doc.trust(key("ssh-ed25519", "AAA"));
        assert_eq!(previous_key(&doc, &key("ssh-ed25519", "AAA")), None);
        assert_eq!(
            previous_key(&doc, &key("ssh-ed25519", "BBB")),
            Some(Some("AAA".into()))
        );
        // Another algorithm with a remembered key is also a change, not a first connection.
        assert_eq!(
            previous_key(&doc, &key("ecdsa-sha2-nistp256", "CCC")),
            Some(Some("ssh-ed25519 AAA".into()))
        );
    }

    /// An unlocked state with an empty document in a directory of its own.
    async fn unlocked(tag: &str) -> (AppState, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("mrm-sess-{tag}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hosts.mrm");
        let doc = model::Document::default();
        let master = format!("main-{tag}");
        let params = vault::KdfParams::FAST_FOR_TESTS;
        let vault = vault::Vault::create(&path, &master, params, &doc).unwrap();
        let state = AppState::new(path);
        *state.inner.lock().await = Some(crate::state::Unlocked { vault, doc });
        (state, dir)
    }

    fn ask(
        state: &AppState,
        key: TrustedKey,
        changed: bool,
    ) -> tokio::sync::oneshot::Receiver<TrustAnswer> {
        let (answer, rx) = tokio::sync::oneshot::channel();
        let question = TrustQuestion {
            key,
            changed,
            answer,
        };
        state.trust.lock().unwrap().insert(Uuid::new_v4(), question);
        rx
    }

    #[tokio::test]
    async fn a_remembered_key_answers_only_the_same_questions() {
        let (state, dir) = unlocked("same").await;
        let base = || key("ssh-ed25519", "AAA");
        let mut same = ask(
            &state,
            TrustedKey {
                host: "H".into(),
                ..base()
            },
            false,
        );
        let others = [
            TrustedKey {
                fingerprint: "BBB".into(),
                ..base()
            },
            TrustedKey {
                algorithm: "ssh-rsa".into(),
                ..base()
            },
            TrustedKey {
                via: Some("gw:22".into()),
                ..base()
            },
            TrustedKey { port: 23, ..base() },
            TrustedKey {
                host: "other".into(),
                ..base()
            },
            TrustedKey {
                protocol: Protocol::Ftp,
                ..base()
            },
        ];
        let mut waiting: Vec<_> = others.into_iter().map(|k| ask(&state, k, false)).collect();
        waiting.push(ask(&state, base(), true));

        let answered = remember_key(&state, base(), false).await.unwrap();
        assert_eq!(answered.len(), 1);
        assert!(matches!(same.try_recv(), Ok(TrustAnswer::Remembered)));
        assert_eq!(state.trust.lock().unwrap().len(), waiting.len());
        for rx in &mut waiting {
            assert!(rx.try_recv().is_err());
        }
        assert_eq!(
            state.read(|d| Ok(previous_key(d, &base()))).await.unwrap(),
            None
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_key_that_was_not_saved_answers_nothing() {
        let (state, dir) = unlocked("unsaved").await;
        let k = key("ssh-ed25519", "AAA");
        let mut same = ask(&state, k.clone(), false);
        // The file cannot be saved without its folder.
        std::fs::remove_dir_all(dir).unwrap();
        assert!(remember_key(&state, k, false).await.is_err());
        assert!(same.try_recv().is_err());
        assert_eq!(state.trust.lock().unwrap().len(), 1);
    }

    fn plan() -> HopPlan {
        HopPlan {
            name: "h".into(),
            host: "h.example".into(),
            port: 22,
            username: "u".into(),
            stored_key: None,
            key_path: None,
            password: None,
            legacy: false,
            term: None,
            login_command: None,
            command: None,
        }
    }

    #[test]
    fn cli_username_adds_domain_once() {
        assert_eq!(cli_username("john".into(), Some("CORP")), "CORP\\john");
        assert_eq!(cli_username("john".into(), Some("  ")), "john");
        assert_eq!(cli_username("john".into(), None), "john");
        assert_eq!(
            cli_username("OTHER\\john".into(), Some("CORP")),
            "OTHER\\john"
        );
        assert_eq!(
            cli_username("john@corp.example".into(), Some("CORP")),
            "john@corp.example"
        );
    }

    #[test]
    fn cli_plan_uses_rdp_host_with_cli_port_and_shell() {
        let mut doc = model::Document::default();
        let f = doc.tree.add_folder("Windows", None).unwrap();
        let rdp = doc
            .tree
            .add_host("srv", "srv.example", Protocol::Rdp, Some(f))
            .unwrap();
        let ssh = doc
            .tree
            .add_host("lin", "lin.example", Protocol::Ssh, None)
            .unwrap();
        for h in &mut doc.tree.hosts {
            h.fields.username = Some("john".into());
        }
        doc.tree.folders[0].fields.domain = Some("CORP".into());
        doc.tree.hosts[0].fields.port = Some(3390);
        doc.tree.hosts[0].fields.password = Some("hidden".into());
        doc.tree.folders[0].fields.ssh_login_command = Some("sudo -i".into());
        let p = cli_plan_for(&doc, rdp).unwrap();
        assert_eq!(p.login_command, None);
        assert_eq!((p.host.as_str(), p.port), ("srv.example", 22));
        assert_eq!(p.username, "CORP\\john");
        assert_eq!(p.password.as_deref().map(String::as_str), Some("hidden"));
        assert_eq!(p.command, Some("powershell.exe -NoLogo"));
        doc.tree.folders[0].fields.cli_port = Some(2222);
        doc.tree.hosts[0].fields.cli_shell = Some(model::CliShell::Server);
        let p = cli_plan_for(&doc, rdp).unwrap();
        assert_eq!((p.port, p.command), (2222, None));
        assert!(cli_plan_for(&doc, ssh).is_err());
        // The ordinary plan of an SSH host gets no command.
        assert_eq!(plan_for(&doc, ssh).unwrap().command, None);
    }

    fn hop4(
        plan: HopPlan,
        target: bool,
        pw: Option<&str>,
        kp: Option<&str>,
    ) -> Result<(Hop, Option<String>), String> {
        let keepalive = Some(ssh::DEFAULT_KEEPALIVE);
        build_hop(plan, target, pw, kp, keepalive, &|_| false).map(|b| (b.hop, b.skipped))
    }

    #[test]
    fn keepalive_from_settings() {
        assert_eq!(keepalive(0), None);
        assert_eq!(keepalive(30), Some(Duration::from_secs(30)));
    }

    #[test]
    fn legacy_flag_reaches_the_hop() {
        let (modern, _) = hop4(plan(), true, None, None).unwrap();
        assert!(!modern.legacy);
        let old = HopPlan {
            legacy: true,
            ..plan()
        };
        // Also with a one-time password, which replaces the target's methods.
        let (hop, _) = hop4(old, true, Some("one-time"), None).unwrap();
        assert!(hop.legacy);
    }

    fn dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("mrm-sess-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// An ed25519 key from `ssh-keygen`; `None` when the program is missing.
    fn keygen(d: &std::path::Path, name: &str, pass: &str) -> Option<std::path::PathBuf> {
        let path = d.join(name);
        std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", pass, "-f"])
            .arg(&path)
            .status()
            .ok()?
            .success()
            .then_some(path)
    }

    fn stored(text: &str) -> Zeroizing<String> {
        let (t, _) = ssh::import_key(text, None).unwrap();
        t
    }

    #[test]
    fn build_hop_orders_methods() {
        let d = dir("order");
        let Some(k) = keygen(&d, "k", "") else { return };
        let text = std::fs::read_to_string(&k).unwrap();
        let hop = hop4(
            HopPlan {
                stored_key: Some(stored(&text)),
                key_path: Some(k.to_string_lossy().into_owned()),
                password: Some(Zeroizing::new("p".into())),
                ..plan()
            },
            true,
            None,
            None,
        )
        .unwrap()
        .0;
        assert!(matches!(
            hop.methods.as_slice(),
            [
                Auth::Key {
                    origin: KeyOrigin::Stored,
                    ..
                },
                Auth::Key {
                    origin: KeyOrigin::File(_),
                    ..
                },
                Auth::Agent,
                Auth::Password(_)
            ]
        ));
        let (bare, _) = hop4(plan(), true, None, None).unwrap();
        assert!(matches!(bare.methods.as_slice(), [Auth::Agent]));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn one_time_password_replaces_target_methods() {
        let p = HopPlan {
            key_path: Some("/no/such/file".into()),
            password: Some(Zeroizing::new("stored".into())),
            ..plan()
        };
        // The key file is not read, so a missing file does not get in the way.
        let (hop, _) = hop4(p, true, Some("one-time"), None).unwrap();
        assert!(matches!(hop.methods.as_slice(), [Auth::Password(_)]));
        // The bastion does not get the one-time password.
        let (b, _) = hop4(plan(), false, Some("x"), None).unwrap();
        assert!(matches!(b.methods.as_slice(), [Auth::Agent]));
    }

    #[test]
    fn encrypted_path_key_asks_on_target_only() {
        let d = dir("enc");
        let Some(k) = keygen(&d, "k", "key-phrase") else {
            return;
        };
        let p = || HopPlan {
            key_path: Some(k.to_string_lossy().into_owned()),
            ..plan()
        };
        let e = hop4(p(), true, None, None).unwrap_err();
        assert!(e.starts_with("NEEDS_KEY_PASSPHRASE:"), "{e}");
        // On a bastion the file is left out with a note, and the agent gets its turn.
        let (hop, skipped) = hop4(p(), false, None, Some("key-phrase")).unwrap();
        assert!(matches!(hop.methods.as_slice(), [Auth::AgentFirst(_)]));
        let note = skipped.unwrap();
        assert!(
            note.contains("of bastion") && note.contains("SSH agent"),
            "{note}"
        );
        let (ok, _) = hop4(p(), true, None, Some("key-phrase")).unwrap();
        assert_eq!(ok.methods.len(), 2);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn encrypted_key_of_the_agent_is_asked_about_only_later() {
        let d = dir("agent");
        let Some(k) = keygen(&d, "k", "key-phrase") else {
            return;
        };
        let text = std::fs::read_to_string(&k).unwrap();
        let known = ssh::parse_key(&text, Some("key-phrase")).unwrap().info();
        let build = |passphrase: Option<&str>, agent_has: &dyn Fn(&str) -> bool| {
            let p = HopPlan {
                key_path: Some(k.to_string_lossy().into_owned()),
                ..plan()
            };
            build_hop(p, true, None, passphrase, None, agent_has)
        };
        let b = build(None, &|f| f == known.fingerprint).unwrap();
        assert!(
            matches!(b.hop.methods.as_slice(), [Auth::AgentFirst(k)] if *k == known.fingerprint)
        );
        assert_eq!(b.skipped, None);
        let (question, key) = b.passphrase.unwrap();
        assert_eq!(key, known.fingerprint);
        assert!(question.starts_with("NEEDS_KEY_PASSPHRASE:"), "{question}");
        // The agent has other keys: the question comes at once.
        assert!(build(None, &|_| false).is_err());
        // With a passphrase from the user the file is used, whatever the agent has.
        let b = build(Some("key-phrase"), &|_| true).unwrap();
        assert!(matches!(
            b.hop.methods.as_slice(),
            [Auth::Key { .. }, Auth::Agent]
        ));
        assert_eq!(b.passphrase, None);
        assert!(build(Some(""), &|_| true).is_err());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn a_key_that_cannot_help_is_not_asked_about() {
        let failed = |key_possible, tried: &[&str]| ssh::Error::AuthFailed {
            user: "u".into(),
            offered: "password".into(),
            tried: String::new(),
            password_possible: true,
            key_possible,
            dropped: false,
            tried_keys: tried.iter().map(|k| (*k).to_owned()).collect(),
        };
        assert!(!key_may_help(&failed(false, &[]), "K"));
        assert!(key_may_help(&failed(true, &["other"]), "K"));
        // The agent has signed with it and the server did not take it.
        assert!(!key_may_help(&failed(true, &["other", "K"]), "K"));
        assert!(key_may_help(&ssh::Error::NoIdentities, "K"));
        assert!(!key_may_help(&ssh::Error::Timeout("h:22".into()), "K"));
    }

    #[test]
    fn wrong_key_passphrase_asks_again() {
        let d = dir("wrong");
        let Some(k) = keygen(&d, "k", "key-phrase") else {
            return;
        };
        let p = HopPlan {
            key_path: Some(k.to_string_lossy().into_owned()),
            ..plan()
        };
        let e = hop4(p, true, None, Some("wrong-pass")).unwrap_err();
        assert!(
            e.starts_with("NEEDS_KEY_PASSPHRASE:Wrong passphrase"),
            "{e}"
        );
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn key_file_over_limit_is_rejected() {
        let d = dir("big");
        let f = d.join("big");
        std::fs::write(&f, vec![b'a'; ssh::MAX_KEY_TEXT + 1]).unwrap();
        let p = HopPlan {
            key_path: Some(f.to_string_lossy().into_owned()),
            ..plan()
        };
        let e = hop4(p, true, None, None).unwrap_err();
        assert!(e.contains("too large"), "{e}");
        let p = HopPlan {
            key_path: Some(d.join("missing").to_string_lossy().into_owned()),
            ..plan()
        };
        // We do not treat a missing file as an error: the method drops out, the others stay.
        let (hop, skipped) = hop4(p, true, None, None).unwrap();
        assert!(matches!(hop.methods.as_slice(), [Auth::Agent]));
        let note = skipped.expect("a note about the skipped file");
        assert!(note.starts_with("skipped key file"), "{note}");
        assert!(note.contains("missing"), "{note}");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn tilde_path_expands_with_home() {
        let e = expand_key_path("/abs/k").unwrap();
        assert_eq!(e, std::path::PathBuf::from("/abs/k"));
        if let Some(h) = std::env::var_os("HOME") {
            assert_eq!(
                expand_key_path("~/.ssh/k").unwrap(),
                std::path::PathBuf::from(&h).join(".ssh/k")
            );
            // A remainder that starts with a separator stays in the home directory.
            assert_eq!(
                expand_key_path("~//etc/k").unwrap(),
                std::path::PathBuf::from(&h).join("etc/k")
            );
            assert!(
                expand_key_path("~/\\\\server\\k\\id")
                    .unwrap()
                    .starts_with(&h)
            );
        }
    }
}
