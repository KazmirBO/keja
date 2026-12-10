//! An SSH server that accepts only a password and disconnects after two failed attempts, like many
//! network switches. The server is `russh::server` in the same process; keys are made by
//! `ssh-keygen` (without it the tests are skipped).
#![cfg(unix)]

use std::path::PathBuf;
use std::process::Command;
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

/// Directory with keys, removed after the test.
struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Creates an Ed25519 key without a passphrase and returns its OpenSSH text; `None` without
/// `ssh-keygen`. Every key gets a new name, and the input is closed: with an existing file
/// `ssh-keygen` asks about overwriting and would wait forever.
fn keygen(dir: &Dir, name: &str) -> Option<String> {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = dir.0.join(format!("{name}-{n}"));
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
    let host = russh::keys::decode_secret_key(&keygen(dir, "host")?, None).ok()?;
    let config = Arc::new(Config {
        methods: MethodSet::from(&[MethodKind::Password][..]),
        max_auth_attempts: 2,
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        keys: vec![host],
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.ok()?;
    let port = listener.local_addr().ok()?.port();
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
    Some(port)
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
fn keys(dir: &Dir) -> Option<Vec<Auth>> {
    (0..3)
        .map(|i| {
            let text = keygen(dir, &format!("k{i}"))?;
            Some(Auth::Key {
                key: ssh::parse_key(&text, None).ok()?,
                origin: KeyOrigin::Stored,
            })
        })
        .collect()
}

fn temp_dir(tag: &str) -> Dir {
    let d = std::env::temp_dir().join(format!("keja-pw-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    Dir(d)
}

#[tokio::test]
async fn password_only_server_gets_the_password_despite_keys() {
    let dir = temp_dir("ok");
    let (Some(port), Some(mut methods)) = (server(&dir).await, keys(&dir)) else {
        return eprintln!("skipped: no ssh-keygen");
    };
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
    let dir = temp_dir("bad");
    let (Some(port), Some(mut methods)) = (server(&dir).await, keys(&dir)) else {
        return eprintln!("skipped: no ssh-keygen");
    };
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
            dropped,
        } => {
            assert_eq!(
                (user.as_str(), offered.as_str(), tried.as_str()),
                (USER, "password", "password")
            );
            assert!(*password_possible && !*dropped);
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
    let err = Session::connect(&[hop(port, keys(&dir).unwrap())], accept_all())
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
