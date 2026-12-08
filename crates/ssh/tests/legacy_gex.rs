//! Serwer SSH jak stary przełącznik: z wymian kluczy zna tylko
//! `diffie-hellman-group-exchange-sha1` i `diffie-hellman-group1-sha1`, a w group-exchange podaje
//! grupę 1024-bitową niezależnie od tego, o jaką prosi klient. Serwer to `russh::server` w tym samym
//! procesie; klucz hosta tworzy `ssh-keygen` (bez niego testy się pomijają).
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

/// Hasło serwera testowego, losowe przy każdym uruchomieniu (patrz `password_server.rs`).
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

    /// Grupa 1024-bitowa bez względu na żądany zakres, jak w starych urządzeniach sieciowych.
    async fn lookup_dh_gex_group(
        &mut self,
        _gex_params: &russh::client::GexParams,
    ) -> Result<Option<DhGroup>, Self::Error> {
        Ok(Some(DH_GROUP1))
    }
}

/// Katalog z kluczem hosta usuwany po teście.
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

/// Tekst klucza hosta Ed25519 bez hasła; `None` bez `ssh-keygen`.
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

/// Uruchamia serwer na porcie lokalnym i zwraca port.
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

/// Bez starszych algorytmów nie ma wspólnej wymiany kluczy, a komunikat mówi, co włączyć.
#[tokio::test]
async fn modern_mode_points_at_legacy_algorithms() {
    let dir = temp_dir("modern");
    let Some(port) = server(&dir).await else {
        return eprintln!("pominięto: brak ssh-keygen");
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
    assert!(text.contains("Starsze algorytmy SSH"), "{text}");
    assert!(
        text.contains("diffie-hellman-group-exchange-sha1, diffie-hellman-group1-sha1"),
        "{text}"
    );
    assert!(!err.password_may_help());
}

/// Ze starszymi algorytmami program wybiera najpierw group-exchange, dostaje grupę 1024-bitową,
/// której nie przyjmuje, i łączy się drugi raz ze stałą grupą. Dotąd kończyło się to błędem
/// "Key exchange init failed". Kolejne połączenie pomija group-exchange od razu.
#[tokio::test]
async fn legacy_mode_falls_back_from_group_exchange() {
    let dir = temp_dir("legacy");
    let Some(port) = server(&dir).await else {
        return eprintln!("pominięto: brak ssh-keygen");
    };
    let session = Session::connect(&[hop(port, true)], accept_all())
        .await
        .unwrap();
    assert!(matches!(session.auth_used(), [AuthUsed::Password]));
    assert!(
        matches!(session.notes(), [note] if note.contains("group-exchange nie powiodła się")),
        "{:?}",
        session.notes()
    );
    session.disconnect().await;

    let session = Session::connect(&[hop(port, true)], accept_all())
        .await
        .unwrap();
    assert!(
        matches!(session.notes(), [note] if note.contains("pominięto wymianę kluczy group-exchange")),
        "{:?}",
        session.notes()
    );
    session.disconnect().await;
}
