//! SSH servers that behave unusually or with hostility: they open channels to the client, do not
//! confirm the shell, repeat the exit code, do not open the channel window, accept the password
//! only through keyboard-interactive or disconnect after two rejected keys. The server is
//! `russh::server` in the same process; keys are made by `ssh-keygen` (without it the tests are
//! skipped).
#![cfg(unix)]

use std::borrow::Cow;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use russh::server::{Auth as ServerAuth, Config, Handler, Msg, Response, Session as ServerSession};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use ssh::{Auth, AuthUsed, Error, Hop, HostKeyVerifier, KeyOrigin, Session, ShellEvent};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

const USER: &str = "admin";

/// Password of the test server, random on every run (see `password_server.rs`).
fn test_password() -> &'static str {
    static P: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        format!("k{}-{nanos:x}", std::process::id())
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// After the shell is opened the server tries to open channels to the client and reports
    /// whether it worked.
    OpenChannels,
    /// The server never answers the opening of the session channel.
    SilentSession,
    /// The server sends the exit code many times, then data, and closes the channel.
    RepeatedExit,
    /// The server gives a zero window for data from the client and never grows it.
    ZeroWindow,
    /// Password only through keyboard-interactive (one hidden field, an empty round before it).
    KeyboardInteractive,
    /// Keys only (none matches), disconnect after two attempts.
    KeysOnly,
}

struct Srv {
    mode: Mode,
    report: mpsc::UnboundedSender<bool>,
    /// Unconfirmed channel openings (`SilentSession`): dropping would reject the channel.
    held: Vec<russh::server::ChannelOpenHandle>,
    /// Number of keyboard-interactive rounds.
    kbd_rounds: usize,
}

impl Handler for Srv {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<ServerAuth, Self::Error> {
        Ok(match self.mode {
            Mode::KeyboardInteractive | Mode::KeysOnly => ServerAuth::reject(),
            _ => ServerAuth::Accept,
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<ServerAuth, Self::Error> {
        self.kbd_rounds += 1;
        match self.kbd_rounds {
            // An empty round (no fields), as on some servers with PAM.
            1 => Ok(ServerAuth::Partial {
                name: Cow::Borrowed(""),
                instructions: Cow::Borrowed(""),
                prompts: Cow::Owned(Vec::new()),
            }),
            2 => Ok(ServerAuth::Partial {
                name: Cow::Borrowed(""),
                instructions: Cow::Borrowed(""),
                prompts: Cow::Owned(vec![(Cow::Borrowed("Password: "), false)]),
            }),
            _ => {
                let answer = response.and_then(|mut r| r.next());
                self.kbd_rounds = 0;
                Ok(
                    if user == USER && answer.as_deref() == Some(test_password().as_bytes()) {
                        ServerAuth::Accept
                    } else {
                        ServerAuth::reject()
                    },
                )
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        if self.mode == Mode::SilentSession {
            self.held.push(reply);
        } else {
            reply.accept().await;
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        let handle = session.handle();
        let report = self.report.clone();
        match self.mode {
            Mode::OpenChannels => {
                tokio::spawn(async move {
                    let _ = report.send(handle.channel_open_session().await.is_ok());
                    let _ = report.send(handle.channel_open_x11("127.0.0.1", 6000).await.is_ok());
                    let opened = handle
                        .channel_open_forwarded_tcpip("127.0.0.1", 8080, "127.0.0.1", 40000)
                        .await
                        .is_ok();
                    let _ = report.send(opened);
                });
            }
            Mode::RepeatedExit => {
                tokio::spawn(async move {
                    for code in 0..50 {
                        let _ = handle.exit_status_request(channel, 7 + code).await;
                    }
                    let _ = handle.data(channel, &b"finish"[..]).await;
                    let _ = handle.close(channel).await;
                });
            }
            _ => {}
        }
        Ok(())
    }
}

/// Directory with keys, removed after the test.
struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(tag: &str) -> Dir {
    let d = std::env::temp_dir().join(format!("keja-hostile-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    Dir(d)
}

/// An Ed25519 key without a passphrase (OpenSSH text); `None` without `ssh-keygen`.
fn keygen(dir: &Dir, name: &str) -> Option<String> {
    let path = dir.0.join(name);
    let ok = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&path)
        .stdin(std::process::Stdio::null())
        .status()
        .ok()?
        .success();
    ok.then(|| std::fs::read_to_string(&path).ok()).flatten()
}

/// Starts the server in the given mode; returns the port and the receiver of the server's reports.
async fn server(dir: &Dir, mode: Mode) -> Option<(u16, mpsc::UnboundedReceiver<bool>)> {
    let host = russh::keys::decode_secret_key(&keygen(dir, "host")?, None).ok()?;
    let methods: &[MethodKind] = match mode {
        Mode::KeyboardInteractive => &[MethodKind::KeyboardInteractive],
        Mode::KeysOnly => &[MethodKind::PublicKey],
        _ => &[MethodKind::None],
    };
    let config = Arc::new(Config {
        methods: MethodSet::from(methods),
        max_auth_attempts: 2,
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        window_size: if mode == Mode::ZeroWindow {
            0
        } else {
            Config::default().window_size
        },
        keys: vec![host],
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.ok()?;
    let port = listener.local_addr().ok()?.port();
    let (report, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let config = config.clone();
            let handler = Srv {
                mode,
                report: report.clone(),
                held: Vec::new(),
                kbd_rounds: 0,
            };
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, socket, handler).await {
                    let _ = session.await;
                }
            });
        }
    });
    Some((port, rx))
}

fn accept_all() -> HostKeyVerifier {
    Arc::new(|_| Box::pin(async { true }))
}

fn hop(port: u16, methods: Vec<Auth>) -> Hop {
    Hop {
        host: "127.0.0.1".into(),
        port,
        username: USER.into(),
        methods,
        legacy: false,
        keepalive: None,
    }
}

fn password(p: &str) -> Auth {
    Auth::Password(Arc::new(Zeroizing::new(p.to_owned())))
}

async fn connect(port: u16, limit: Duration) -> Session {
    Session::connect_with_timeout(&[hop(port, vec![password("x")])], accept_all(), limit)
        .await
        .unwrap()
}

#[tokio::test]
async fn channels_opened_by_the_server_are_refused() {
    let dir = temp_dir("open");
    let Some((port, mut reports)) = server(&dir, Mode::OpenChannels).await else {
        return eprintln!("skipped: no ssh-keygen");
    };
    let session = connect(port, Duration::from_secs(10)).await;
    assert!(matches!(session.auth_used(), [AuthUsed::None]));
    let (_shell, _rx) = session.open_shell("xterm", 80, 24).await.unwrap();
    for kind in ["session", "x11", "forwarded-tcpip"] {
        let opened = tokio::time::timeout(Duration::from_secs(10), reports.recv())
            .await
            .expect("the server reports the result")
            .unwrap();
        assert!(
            !opened,
            "a {kind} channel opened by the server must be rejected"
        );
    }
    session.disconnect().await;
}

#[tokio::test]
async fn shell_that_is_never_confirmed_times_out() {
    let dir = temp_dir("silent");
    let Some((port, _reports)) = server(&dir, Mode::SilentSession).await else {
        return eprintln!("skipped: no ssh-keygen");
    };
    let session = connect(port, Duration::from_millis(500)).await;
    let started = std::time::Instant::now();
    let err = session.open_shell("xterm", 80, 24).await.err().unwrap();
    assert!(matches!(err, Error::Timeout(_)), "{err:?}");
    assert!(started.elapsed() < Duration::from_secs(5));
    // Disconnecting must not hang on a server that does not answer.
    tokio::time::timeout(Duration::from_secs(15), session.disconnect())
        .await
        .expect("disconnecting ends within the limit");
}

#[tokio::test]
async fn repeated_exit_status_is_reported_once() {
    let dir = temp_dir("exit");
    let Some((port, _reports)) = server(&dir, Mode::RepeatedExit).await else {
        return eprintln!("skipped: no ssh-keygen");
    };
    let session = connect(port, Duration::from_secs(10)).await;
    let (_shell, mut rx) = session.open_shell("xterm", 80, 24).await.unwrap();
    let mut exits = Vec::new();
    let mut data = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("events from the shell")
        {
            Some(ShellEvent::Exit(code)) => exits.push(code),
            Some(ShellEvent::Data(d)) => data.extend(d),
            Some(ShellEvent::Closed) | None => break,
        }
    }
    assert_eq!(exits, [7], "only the first exit code");
    assert_eq!(data, b"finish");
    session.disconnect().await;
}

#[tokio::test]
async fn writes_stop_when_the_server_never_opens_the_window() {
    let dir = temp_dir("window");
    let Some((port, _reports)) = server(&dir, Mode::ZeroWindow).await else {
        return eprintln!("skipped: no ssh-keygen");
    };
    let session = connect(port, Duration::from_secs(10)).await;
    let (shell, _rx) = session.open_shell("xterm", 80, 24).await.unwrap();
    // Terminal replies to the server's queries (e.g. `ESC[24;80R`): small writes without end.
    let reply = b"\x1b[24;80R".to_vec();
    let mut accepted = 0usize;
    let err = loop {
        match shell.write(reply.clone()) {
            Ok(()) => accepted += 1,
            Err(e) => break e,
        }
        assert!(accepted < 1_000_000, "the write queue has no limit");
    };
    assert!(matches!(err, Error::WriteBacklog), "{err:?}");
    assert!(
        accepted > 1000,
        "ordinary typing fits in the limit: {accepted}"
    );
    assert!(shell.first_backlog_report());
    assert!(!shell.first_backlog_report(), "reported only once");
    // A resize gets through despite the full queue.
    shell.resize(100, 30).unwrap();
    let _ = shell.close().await;
    session.disconnect().await;
}

#[tokio::test]
async fn password_goes_through_keyboard_interactive() {
    let dir = temp_dir("kbd");
    let Some((port, _reports)) = server(&dir, Mode::KeyboardInteractive).await else {
        return eprintln!("skipped: no ssh-keygen");
    };
    let session = Session::connect(
        &[hop(port, vec![Auth::Agent, password(test_password())])],
        accept_all(),
    )
    .await
    .unwrap();
    assert!(matches!(session.auth_used(), [AuthUsed::Password]));
    session.disconnect().await;

    // Wrong password: failed authentication, and asking for the password still makes sense.
    let wrong = format!("{}-other", test_password());
    let err = Session::connect(&[hop(port, vec![password(&wrong)])], accept_all())
        .await
        .err()
        .unwrap();
    assert!(matches!(err, Error::AuthFailed { .. }), "{err:?}");
    assert!(err.password_may_help());
    assert!(!err.to_string().contains(&wrong));
}

#[tokio::test]
async fn server_dropping_after_rejected_keys_gives_auth_failure() {
    let dir = temp_dir("keys");
    let Some((port, _reports)) = server(&dir, Mode::KeysOnly).await else {
        return eprintln!("skipped: no ssh-keygen");
    };
    let keys: Vec<Auth> = (0..4)
        .map(|i| Auth::Key {
            key: ssh::parse_key(&keygen(&dir, &format!("k{i}")).unwrap(), None).unwrap(),
            origin: KeyOrigin::Stored,
        })
        .collect();
    let err = Session::connect(&[hop(port, keys)], accept_all())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(err, Error::AuthFailed { dropped: true, .. }),
        "{err:?}"
    );
    assert!(
        err.to_string().contains("dropped the connection"),
        "{}",
        err.to_string()
    );
    // The server does not accept a password: asking for it would be useless.
    assert!(!err.password_may_help());
}
