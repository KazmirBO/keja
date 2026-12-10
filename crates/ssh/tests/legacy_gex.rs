//! An SSH server like an old switch: of key exchanges it knows only
//! `diffie-hellman-group-exchange-sha1` and `diffie-hellman-group1-sha1`, and in group-exchange it
//! gives a 1024-bit group regardless of what the client asks for. The server is `russh::server` in
//! the same process; the host key is made by `ssh-keygen` (without it the tests are skipped).
#![cfg(unix)]

use std::borrow::Cow;
use std::path::PathBuf;
use std::process::Command;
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

/// Directory with the host key, removed after the test.
struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(tag: &str) -> Dir {
    let d = std::env::temp_dir().join(format!("keja-gex-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    Dir(d)
}

/// Text of an Ed25519 host key without a passphrase; `None` without `ssh-keygen`.
fn host_key(dir: &Dir) -> Option<String> {
    let path = dir.0.join("host");
    let ok = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&path)
        .stdin(std::process::Stdio::null())
        .status()
        .ok()?
        .success();
    ok.then(|| std::fs::read_to_string(&path).ok()).flatten()
}

/// Starts the server on a local port and returns the port.
async fn server(dir: &Dir) -> Option<u16> {
    let host = russh::keys::decode_secret_key(&host_key(dir)?, None).ok()?;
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.ok()?;
    let port = listener.local_addr().ok()?.port();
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
    Some(port)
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
    let dir = temp_dir("modern");
    let Some(port) = server(&dir).await else {
        return eprintln!("skipped: no ssh-keygen");
    };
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
    let dir = temp_dir("legacy");
    let Some(port) = server(&dir).await else {
        return eprintln!("skipped: no ssh-keygen");
    };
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
