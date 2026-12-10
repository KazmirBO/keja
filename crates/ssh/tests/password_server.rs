//! Serwer SSH, który przyjmuje tylko hasło i rozłącza po dwóch nieudanych próbach, jak wiele
//! przełączników sieciowych. Serwer to `russh::server` w tym samym procesie; klucze tworzy
//! `ssh-keygen` (bez niego testy się pomijają).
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

/// Hasło serwera testowego, losowe przy każdym uruchomieniu. Nie jest stałą w kodzie, bo skanery
/// sekretów (GitGuardian) biorą dosłowne hasła z testów za prawdziwe.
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

/// Katalog z kluczami usuwany po teście.
struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Tworzy klucz Ed25519 bez hasła i zwraca jego tekst OpenSSH; `None` bez `ssh-keygen`. Każdy
/// klucz dostaje nową nazwę, a wejście jest zamknięte: przy istniejącym pliku `ssh-keygen` pyta
/// o nadpisanie i czekałby w nieskończoność.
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

/// Uruchamia serwer na porcie lokalnym i zwraca port.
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

/// Trzy klucze, których serwer i tak nie przyjmie (metoda publickey jest wyłączona).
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
        return eprintln!("pominięto: brak ssh-keygen");
    };
    // Klucze przed hasłem, jak w programie (klucz z pliku hostów, plik klucza, agent, hasło).
    // Bez pytania o metody trzy klucze wyczerpałyby limit dwóch prób i serwer by się rozłączył.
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
        return eprintln!("pominięto: brak ssh-keygen");
    };
    let wrong = format!("{}-inne", test_password());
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
        "hasło nie może trafić do komunikatu: {text}"
    );

    // Same klucze: żadnej próby, komunikat mówi, czego serwer chce (program zapyta wtedy o hasło).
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
