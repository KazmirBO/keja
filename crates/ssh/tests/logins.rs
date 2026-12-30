//! Logging in and opening channels against servers with an unusual policy, each one an SSH server
//! in the same process (`russh::server`): no external programs, so the tests run everywhere.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use russh::server::{Auth as ServerAuth, ChannelOpenHandle, Config, Handler, Msg};
use russh::{Channel, ChannelId, ChannelOpenFailure, MethodKind, MethodSet};
use ssh::{Auth, AuthUsed, Error, Hop, HostKeyVerifier, KbdResponder, KeyOrigin, Session};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

const LIMIT: Duration = Duration::from_secs(20);

/// Password made at run time: secret scanners take literal passwords from tests for real ones.
fn test_password() -> String {
    format!("l{}", std::process::id())
}

#[derive(Clone, Copy, PartialEq)]
enum Policy {
    /// The password alone lets in; `exec` and forwarded channels are refused.
    Password,
    /// The password first, then a key (`AuthenticationMethods password,publickey`).
    PasswordThenKey,
    /// Drops the connection at the first password.
    HangUp,
    /// Like `Password`, but it never answers the opening of a forwarded channel.
    SilentForward,
    /// Takes keys and passwords and hangs up at the third rejected attempt, like a switch with its
    /// default limit.
    ThreeAttempts,
    /// The same, but it answers the third attempt and hangs up right after that.
    ThreeAnswers,
    /// Like `ThreeAttempts`, but the password is the third attempt: OpenSSH hangs up without an
    /// answer also after a wrong password.
    LastAttempt,
    /// A key first, then the password (`AuthenticationMethods publickey,password`).
    KeyThenPassword,
}

/// What the servers counted.
#[derive(Default)]
struct Seen {
    closed_channels: AtomicUsize,
    ended_sessions: AtomicUsize,
    passwords: AtomicUsize,
    /// The next answer is the last one (`ThreeAnswers`).
    last_answer: AtomicBool,
}

/// Whether the policy takes keys and passwords and has a limit of three attempts.
fn limited(policy: Policy) -> bool {
    matches!(
        policy,
        Policy::ThreeAttempts | Policy::ThreeAnswers | Policy::LastAttempt
    )
}

/// The way to the server: it ends right after the answer `Seen::last_answer` announces.
async fn carry(mut client: TcpStream, mut server: DuplexStream, seen: Arc<Seen>) {
    let mut to_server = [0; 4096];
    let mut to_client = [0; 4096];
    loop {
        tokio::select! {
            got = client.read(&mut to_server) => match got {
                Ok(n) if n > 0 && server.write_all(&to_server[..n]).await.is_ok() => {}
                _ => return,
            },
            got = server.read(&mut to_client) => match got {
                Ok(n) if n > 0 && client.write_all(&to_client[..n]).await.is_ok() => {
                    if seen.last_answer.swap(false, Ordering::SeqCst) {
                        return;
                    }
                }
                _ => return,
            },
        }
    }
}

struct Server {
    policy: Policy,
    seen: Arc<Seen>,
    password_ok: bool,
    /// Rejected attempts of this connection.
    rejected: usize,
    unanswered: Vec<ChannelOpenHandle>,
}

impl Handler for Server {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        _user: &str,
        password: &str,
    ) -> Result<ServerAuth, Self::Error> {
        self.seen.passwords.fetch_add(1, Ordering::SeqCst);
        if self.policy == Policy::HangUp {
            return Err(russh::Error::Disconnect);
        }
        if password != test_password() {
            if self.policy == Policy::LastAttempt && self.rejected == 2 {
                return Err(russh::Error::Disconnect);
            }
            return Ok(ServerAuth::reject());
        }
        self.password_ok = true;
        Ok(match self.policy {
            Policy::PasswordThenKey => ServerAuth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::PublicKey][..])),
                partial_success: true,
            },
            _ => ServerAuth::Accept,
        })
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        _key: russh::server::PublicKeyOffer<'_>,
    ) -> Result<ServerAuth, Self::Error> {
        if !limited(self.policy) {
            return Ok(ServerAuth::Accept);
        }
        self.rejected += 1;
        if self.rejected == 3 && self.policy == Policy::ThreeAnswers {
            self.seen.last_answer.store(true, Ordering::SeqCst);
        }
        if self.rejected == 3 && self.policy == Policy::ThreeAttempts {
            return Err(russh::Error::Disconnect);
        }
        Ok(ServerAuth::reject())
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<ServerAuth, Self::Error> {
        Ok(if self.password_ok {
            ServerAuth::Accept
        } else if self.policy == Policy::KeyThenPassword {
            ServerAuth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::Password][..])),
                partial_success: true,
            }
        } else {
            ServerAuth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)
    }

    async fn channel_close(
        &mut self,
        _channel: ChannelId,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.seen.closed_channels.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        if self.policy == Policy::SilentForward {
            self.unanswered.push(reply);
        } else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
        }
        Ok(())
    }
}

/// Starts a server on a local port.
async fn server(policy: Policy) -> (u16, Arc<Seen>) {
    let methods = match policy {
        p if limited(p) => &[MethodKind::PublicKey, MethodKind::Password][..],
        Policy::KeyThenPassword => &[MethodKind::PublicKey][..],
        _ => &[MethodKind::Password][..],
    };
    let config = Arc::new(Config {
        methods: MethodSet::from(methods),
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        keys: vec![common::key("host")],
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Seen::default());
    let shared = seen.clone();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let (config, seen) = (config.clone(), shared.clone());
            tokio::spawn(async move {
                let handler = Server {
                    policy,
                    seen: seen.clone(),
                    password_ok: false,
                    rejected: 0,
                    unanswered: Vec::new(),
                };
                let (inner, outer) = tokio::io::duplex(64 * 1024);
                tokio::spawn(carry(socket, outer, seen.clone()));
                if let Ok(session) = russh::server::run_stream(config, inner, handler).await {
                    let _ = session.await;
                }
                seen.ended_sessions.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    (port, seen)
}

fn password(text: String) -> Auth {
    Auth::Password(Arc::new(Zeroizing::new(text)))
}

fn key(name: &str) -> Auth {
    Auth::Key {
        key: ssh::parse_key(&common::key_text(name), None).unwrap(),
        origin: KeyOrigin::Stored,
    }
}

fn hop(port: u16, methods: Vec<Auth>) -> Hop {
    Hop {
        host: "127.0.0.1".into(),
        port,
        username: "user".into(),
        methods,
        legacy: false,
        keepalive: None,
    }
}

async fn connect(hops: &[Hop]) -> Result<Session, Error> {
    let verifier: HostKeyVerifier = Arc::new(|_| Box::pin(async { true }));
    Session::connect(hops, verifier).await
}

/// Waits until `count` reaches 1.
async fn happens(count: &AtomicUsize) -> bool {
    tokio::time::timeout(LIMIT, async {
        while count.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .is_ok()
}

#[tokio::test]
async fn a_key_is_tried_after_the_password_when_the_server_wants_that_order() {
    let (port, _) = server(Policy::PasswordThenKey).await;
    let methods = vec![key("client"), password(test_password())];
    let session = connect(&[hop(port, methods)]).await.unwrap();
    assert!(matches!(session.auth_used(), [AuthUsed::StoredKey(_)]));
    // Without a key the login still ends, with the list of what the server wants now.
    let err = connect(&[hop(port, vec![password(test_password())])]).await;
    assert!(
        matches!(&err, Err(Error::AuthFailed { offered, dropped: false, .. }) if offered == "publickey"),
        "{:?}",
        err.err()
    );
}

#[tokio::test]
async fn a_connection_dropped_after_the_last_attempt_is_named() {
    let (port, _) = server(Policy::HangUp).await;
    let err = connect(&[hop(port, vec![password("x".into())])]).await;
    let err = err.err().unwrap();
    assert!(
        matches!(err, Error::AuthFailed { dropped: true, .. }),
        "{err:?}"
    );
    assert!(err.to_string().contains("dropped the connection"), "{err}");
}

#[tokio::test]
async fn a_refused_command_closes_its_channel() {
    let (port, seen) = server(Policy::Password).await;
    let session = connect(&[hop(port, vec![password(test_password())])])
        .await
        .unwrap();
    let got = session.exec_capture("x", 100, LIMIT).await;
    assert!(matches!(got, Err(Error::Protocol(_))), "{got:?}");
    assert!(
        happens(&seen.closed_channels).await,
        "the channel stays open"
    );
}

#[tokio::test]
async fn errors_on_the_way_name_the_bastion() {
    let (port, _) = server(Policy::Password).await;
    let target = hop(9, vec![password("t".into())]);

    let err = connect(&[hop(port, vec![password("wrong".into())]), target.clone()]).await;
    let err = err.err().unwrap();
    let text = err.to_string();
    assert!(
        text.starts_with(&format!("bastion 127.0.0.1:{port}: authentication failed")),
        "{text}"
    );
    assert!(text.contains("saved with the bastion"), "{text}");
    // A password given by the user goes to the target, so it would not help here.
    assert!(!err.password_may_help());

    let err = connect(&[hop(port, vec![password(test_password())]), target]).await;
    let err = err.err().unwrap();
    let text = err.to_string();
    assert!(
        matches!(&err, Error::Forward { target, .. } if target == "127.0.0.1:9"),
        "{err:?}"
    );
    assert!(text.contains("does not allow a connection"), "{text}");
    assert!(err.log_text().contains("AdministrativelyProhibited"));
}

#[tokio::test]
async fn a_closed_port_is_told_apart() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let err = connect(&[hop(port, vec![key("client")])]).await;
    let err = err.err().unwrap();
    assert!(err.to_string().contains("refused the connection"), "{err}");
    assert!(err.log_text().contains("ConnectionRefused, os error"));
}

/// A switch with all its lines taken, `MaxStartups`, a blocked address: the server takes the
/// connection and closes it, before its banner or after it.
#[tokio::test]
async fn a_server_that_hangs_up_before_the_login_is_named() {
    for banner in ["", "SSH-2.0-x\r\n", "Exceeded MaxStartups\r\n"] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(banner.as_bytes()).await.unwrap();
        });
        let err = connect(&[hop(port, vec![key("client")])]).await;
        let err = err.err().unwrap();
        assert!(matches!(err, Error::HungUp { .. }), "{banner:?}: {err:?}");
        let text = err.to_string();
        assert!(
            text.starts_with(&format!(
                "127.0.0.1:{port} closed the connection before the login"
            )),
            "{text}"
        );
        assert!(!err.password_may_help());
    }
}

/// A device with all its sessions taken may greet like an SSH server and then say so in plain text.
/// Its first four characters were read as the length of a packet ("Bad packet size: 1416589344").
#[tokio::test]
async fn a_server_that_refuses_in_plain_text_after_its_greeting_is_named() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let text = b"SSH-2.0-x\r\nToo many sessions, try later\r\n";
        socket.write_all(text).await.unwrap();
        // Until the client leaves, so that the text is not lost in a reset.
        let _ = tokio::io::copy(&mut socket, &mut tokio::io::sink()).await;
    });
    let err = connect(&[hop(port, vec![key("client")])]).await;
    let text = err.err().unwrap().to_string();
    assert!(
        text.contains(&format!("127.0.0.1:{port} answered with plain text")),
        "{text}"
    );
}

/// Closing the tab while the bastion opens the connection drops the future: the connection to the
/// bastion must end with it.
#[tokio::test]
async fn an_abandoned_tunnel_leaves_the_bastion() {
    let (port, seen) = server(Policy::SilentForward).await;
    let session = connect(&[hop(port, vec![password(test_password())])])
        .await
        .unwrap();
    let opening = session.tunnel("127.0.0.1".into(), 9, Arc::new(|_| {}));
    let got = tokio::time::timeout(Duration::from_millis(300), opening).await;
    assert!(got.is_err(), "the bastion does not answer");
    assert!(
        happens(&seen.ended_sessions).await,
        "the connection to the bastion stays"
    );
}

/// Many keys use up the attempts of a server with a low limit before the saved password gets its
/// turn. The password then goes alone over a new connection, once.
#[tokio::test]
async fn a_saved_password_gets_its_turn_after_keys_used_up_the_attempts() {
    let (port, seen) = server(Policy::ThreeAttempts).await;
    let methods = |pass: String| vec![key("a"), key("b"), key("c"), password(pass)];
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let verifier: HostKeyVerifier = Arc::new(move |_| {
        count.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { true })
    });
    let session = Session::connect(&[hop(port, methods(test_password()))], verifier)
        .await
        .unwrap();
    assert!(matches!(session.auth_used(), [AuthUsed::Password]));
    assert_eq!(
        asked.load(Ordering::SeqCst),
        1,
        "the accepted key is not asked about again"
    );

    let err = connect(&[hop(port, methods("wrong".into()))]).await;
    // The error names also the methods of the first connection, and its keys: the program would
    // otherwise ask for the passphrase of a key that the server has already rejected.
    assert!(
        matches!(&err, Err(Error::AuthFailed { dropped: false, tried, tried_keys, .. })
            if tried == "key from the hosts file, password" && tried_keys.len() == 3),
        "{:?}",
        err.err()
    );
    assert_eq!(seen.passwords.load(Ordering::SeqCst), 2);

    let (port, seen) = server(Policy::ThreeAnswers).await;
    let session = connect(&[hop(port, methods(test_password()))])
        .await
        .unwrap();
    assert!(matches!(session.auth_used(), [AuthUsed::Password]));
    assert_eq!(seen.passwords.load(Ordering::SeqCst), 1);
}

/// OpenSSH answers a wrong password in the last attempt it allows only by hanging up. The password
/// must not go again over a new connection: an account locked after a few wrong ones (a domain,
/// fail2ban) would be locked twice as fast.
#[tokio::test]
async fn a_wrong_saved_password_goes_once_also_as_the_last_attempt() {
    let (port, seen) = server(Policy::LastAttempt).await;
    let methods = vec![key("a"), key("b"), password("wrong".into())];
    let err = connect(&[hop(port, methods)]).await;
    assert!(
        matches!(&err, Err(Error::AuthFailed { dropped: true, .. })),
        "{:?}",
        err.err()
    );
    assert_eq!(seen.passwords.load(Ordering::SeqCst), 1);
}

/// The server wants the password after the key and none is saved: a password asked before the
/// connection would replace the key, so the question comes during the login.
#[tokio::test]
async fn a_password_wanted_after_the_key_is_asked_for() {
    let (port, _) = server(Policy::KeyThenPassword).await;
    let login = |answer: Option<String>| async move {
        let verifier: HostKeyVerifier = Arc::new(|_| Box::pin(async { true }));
        let responder: KbdResponder = Arc::new(move |q| {
            assert_eq!(q.fields.len(), 1);
            assert!(!q.fields[0].echo);
            let answer = answer.clone().map(|a| vec![Zeroizing::new(a)]);
            Box::pin(async move { answer })
        });
        Session::connect_interactive(&[hop(port, vec![key("client")])], verifier, responder).await
    };
    let session = login(Some(test_password())).await.unwrap();
    assert!(matches!(session.auth_used(), [AuthUsed::Interactive]));
    let err = login(Some("wrong".into())).await.err().unwrap();
    assert!(
        matches!(&err, Error::AuthFailed { .. }) && !err.password_may_help(),
        "{err:?}"
    );
    let err = login(None).await.err().unwrap();
    assert!(matches!(err, Error::PromptCancelled(_)), "{err:?}");
}
