//! An SSH server that accepts only a password and disconnects after two failed attempts, like many
//! network switches. The server is `russh::server` in the same process.

mod common;

use std::sync::Arc;
use std::time::Duration;

use russh::server::{Auth as ServerAuth, Config, Handler};
use russh::{MethodKind, MethodSet};
use ssh::{Auth, AuthUsed, Error, Hop, HostKeyVerifier, KeyOrigin, Session};
use zeroize::Zeroizing;

const USER: &str = "admin";

/// Password of the test server, random on every run. It is not a constant in the code, because
/// secret scanners (GitGuardian) take literal passwords from tests for real ones.
fn test_password() -> &'static str {
    static P: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        format!("t{}-{nanos:x}", std::process::id())
    })
}

struct PasswordOnly;

impl Handler for PasswordOnly {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<ServerAuth, Self::Error> {
        Ok(if user == USER && password == test_password() {
            ServerAuth::Accept
        } else {
            ServerAuth::reject()
        })
    }
}

/// Starts the server on a local port and returns the port.
async fn server() -> u16 {
    let host = common::key("host");
    let config = Arc::new(Config {
        methods: MethodSet::from(&[MethodKind::Password][..]),
        max_auth_attempts: 2,
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        keys: vec![host],
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let config = config.clone();
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, socket, PasswordOnly).await {
                    let _ = session.await;
                }
            });
        }
    });
    port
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

/// Three keys that the server will not accept anyway (the publickey method is disabled).
fn keys() -> Vec<Auth> {
    (0..3)
        .map(|i| Auth::Key {
            key: ssh::parse_key(&common::key_text(&format!("k{i}")), None).unwrap(),
            origin: KeyOrigin::Stored,
        })
        .collect()
}

#[tokio::test]
async fn password_only_server_gets_the_password_despite_keys() {
    let (port, mut methods) = (server().await, keys());
    // Keys before the password, as in the program (key from the hosts file, key file, agent,
    // password). Without asking for the methods three keys would use up the limit of two attempts
    // and the server would disconnect.
    methods.push(password(test_password()));
    let session = Session::connect(&[hop(port, methods)], accept_all())
        .await
        .unwrap();
    assert!(matches!(session.auth_used(), [AuthUsed::Password]));
    session.disconnect().await;
}

#[tokio::test]
async fn failed_login_names_user_and_methods() {
    let (port, mut methods) = (server().await, keys());
    let wrong = format!("{}-other", test_password());
    methods.push(password(&wrong));
    let err = Session::connect(&[hop(port, methods)], accept_all())
        .await
        .err()
        .unwrap();
    match &err {
        Error::AuthFailed {
            user,
            offered,
            tried,
            password_possible,
            key_possible,
            dropped,
            tried_keys,
        } => {
            assert_eq!(
                (user.as_str(), offered.as_str(), tried.as_str()),
                (USER, "password", "password")
            );
            // The "none" request and the wrong password are the two attempts the server allows.
            assert!(*password_possible && !*key_possible && *dropped);
            assert!(tried_keys.is_empty());
        }
        other => panic!("{other:?}"),
    }
    let text = err.to_string();
    assert!(
        text.contains("user admin") && text.contains("the server accepts: password"),
        "{text}"
    );
    assert!(
        !text.contains(&wrong),
        "the password must not end up in the message: {text}"
    );

    // Keys only: no attempt at all, the message says what the server wants (the program will then
    // ask for the password).
    let err = Session::connect(&[hop(port, keys())], accept_all())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&err, Error::AuthFailed { tried, .. } if tried.is_empty()),
        "{err:?}"
    );
    assert!(
        err.to_string().contains("the server accepts only password"),
        "{err}"
    );
    assert!(err.password_may_help());
}
