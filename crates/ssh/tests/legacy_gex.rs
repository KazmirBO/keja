//! An SSH server like an old switch: of key exchanges it knows only
//! `diffie-hellman-group-exchange-sha1` and `diffie-hellman-group1-sha1`, and in group-exchange it
//! gives a 1024-bit group regardless of what the client asks for. The server is `russh::server` in
//! the same process.

mod common;

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use russh::kex::dh::groups::{DH_GROUP1, DhGroup};
use russh::server::{Auth as ServerAuth, Config, Handler};
use russh::{MethodKind, MethodSet};
use ssh::{Auth, AuthUsed, Error, Hop, HostKeyVerifier, Session};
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
        format!("g{}-{nanos:x}", std::process::id())
    })
}

struct OldSwitch;

impl Handler for OldSwitch {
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

    /// A 1024-bit group regardless of the requested range, as in old network devices.
    async fn lookup_dh_gex_group(
        &mut self,
        _gex_params: &russh::client::GexParams,
    ) -> Result<Option<DhGroup>, Self::Error> {
        Ok(Some(DH_GROUP1))
    }
}

/// Starts the server on a local port and returns the port.
async fn server() -> u16 {
    let host = common::key("host");
    let config = Arc::new(Config {
        methods: MethodSet::from(&[MethodKind::Password][..]),
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        keys: vec![host],
        preferred: russh::Preferred {
            kex: Cow::Owned(vec![russh::kex::DH_GEX_SHA1, russh::kex::DH_G1_SHA1]),
            ..russh::Preferred::DEFAULT
        },
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let config = config.clone();
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, socket, OldSwitch).await {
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

fn hop(port: u16, legacy: bool) -> Hop {
    Hop {
        host: "127.0.0.1".into(),
        port,
        username: USER.into(),
        methods: vec![Auth::Password(Arc::new(Zeroizing::new(
            test_password().to_owned(),
        )))],
        legacy,
        keepalive: None,
    }
}

/// Without legacy algorithms there is no common key exchange, and the message says what to enable.
#[tokio::test]
async fn modern_mode_points_at_legacy_algorithms() {
    let port = server().await;
    let err = Session::connect(&[hop(port, false)], accept_all())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(
            &err,
            Error::NoCommonAlgorithm {
                legacy_helps: true,
                ..
            }
        ),
        "{err:?}"
    );
    let text = err.to_string();
    assert!(text.contains("Legacy SSH algorithms"), "{text}");
    assert!(
        text.contains("diffie-hellman-group-exchange-sha1, diffie-hellman-group1-sha1"),
        "{text}"
    );
    assert!(!err.password_may_help());
}

/// With legacy algorithms the program first chooses group-exchange, gets a 1024-bit group that it
/// does not accept, and connects a second time with a fixed group. Until now this ended with the
/// "Key exchange init failed" error. The next connection skips group-exchange right away.
#[tokio::test]
async fn legacy_mode_falls_back_from_group_exchange() {
    let port = server().await;
    let session = Session::connect(&[hop(port, true)], accept_all())
        .await
        .unwrap();
    assert!(matches!(session.auth_used(), [AuthUsed::Password]));
    assert!(
        matches!(session.notes(), [note] if note.contains("group-exchange key exchange failed")),
        "{:?}",
        session.notes()
    );
    session.disconnect().await;

    let session = Session::connect(&[hop(port, true)], accept_all())
        .await
        .unwrap();
    assert!(
        matches!(session.notes(), [note] if note.contains("skipped group-exchange key exchange")),
        "{:?}",
        session.notes()
    );
    session.disconnect().await;
}
