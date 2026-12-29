//! Logging in and opening channels against servers with an unusual policy, each one an SSH server
//! in the same process (`russh::server`): no external programs, so the tests run everywhere.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use russh::server::{Auth as ServerAuth, ChannelOpenHandle, Config, Handler, Msg};
use russh::{Channel, ChannelId, ChannelOpenFailure, MethodKind, MethodSet};
use ssh::{Auth, AuthUsed, Error, Hop, HostKeyVerifier, KeyOrigin, Session};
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
}

/// What the servers counted.
#[derive(Default)]
struct Seen {
    closed_channels: AtomicUsize,
    ended_sessions: AtomicUsize,
}

struct Server {
    policy: Policy,
    seen: Arc<Seen>,
    password_ok: bool,
    unanswered: Vec<ChannelOpenHandle>,
}

impl Handler for Server {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        _user: &str,
        password: &str,
    ) -> Result<ServerAuth, Self::Error> {
        if self.policy == Policy::HangUp {
            return Err(russh::Error::Disconnect);
        }
        if password != test_password() {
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

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<ServerAuth, Self::Error> {
        Ok(if self.password_ok {
            ServerAuth::Accept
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
    let config = Arc::new(Config {
        methods: MethodSet::from(&[MethodKind::Password][..]),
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
                    unanswered: Vec::new(),
                };
                if let Ok(session) = russh::server::run_stream(config, socket, handler).await {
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
