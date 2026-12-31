//! Logging in with post-quantum hybrid keys (ML-DSA with Ed25519 or P-384) against an SSH server in
//! the same process: no OpenSSH 10.7 is needed, so the test runs everywhere.

mod common;

use std::sync::Arc;
use std::time::Duration;

use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::private::{MlDsa44Ed25519Keypair, MlDsa87P384Keypair};
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{Auth as ServerAuth, Config, Handler, PublicKeyOffer, VerifiedPublicKey};
use russh::{MethodKind, MethodSet};
use ssh::{Auth, AuthUsed, Error, Hop, HostKeyVerifier, KeyOrigin, Session};

/// Lets in one key; `russh` has checked the signature before `auth_publickey`.
struct Server {
    allowed: PublicKey,
}

impl Server {
    fn answer(&self, key: &PublicKey) -> ServerAuth {
        if key.key_data() == self.allowed.key_data() {
            ServerAuth::Accept
        } else {
            ServerAuth::reject()
        }
    }
}

impl Handler for Server {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<ServerAuth, Self::Error> {
        Ok(self.answer(offer.public_key))
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<ServerAuth, Self::Error> {
        Ok(self.answer(key.public_key))
    }
}

/// Starts a server that lets in `allowed`; returns its port.
async fn server(allowed: PublicKey) -> u16 {
    let config = Arc::new(Config {
        methods: MethodSet::from(&[MethodKind::PublicKey][..]),
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        keys: vec![common::key("host")],
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let handler = Server {
                allowed: allowed.clone(),
            };
            let config = config.clone();
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, socket, handler).await {
                    let _ = session.await;
                }
            });
        }
    });
    port
}

async fn connect(port: u16, key: &PrivateKey) -> Result<Session, Error> {
    let text = key.to_openssh(LineEnding::LF).unwrap();
    let hop = Hop {
        host: "127.0.0.1".into(),
        port,
        username: "user".into(),
        methods: vec![Auth::Key {
            key: ssh::parse_key(&text, None).unwrap(),
            origin: KeyOrigin::Stored,
        }],
        legacy: false,
        keepalive: None,
    };
    let verifier: HostKeyVerifier = Arc::new(|_| Box::pin(async { true }));
    Session::connect(&[hop], verifier).await
}

#[tokio::test]
async fn hybrid_keys_log_in() {
    let mut rng = russh::keys::key::safe_rng();
    let small = PrivateKey::from(MlDsa44Ed25519Keypair::random(&mut rng).unwrap());
    let large = PrivateKey::from(MlDsa87P384Keypair::random(&mut rng));
    for (key, other, algorithm) in [
        (&small, &large, "ssh-mldsa44-ed25519"),
        (&large, &small, "ssh-mldsa87-p384"),
    ] {
        let port = server(key.public_key().clone()).await;
        let session = connect(port, key)
            .await
            .unwrap_or_else(|e| panic!("{algorithm}: {e}"));
        assert!(
            matches!(session.auth_used(), [AuthUsed::StoredKey(i)] if i.algorithm == algorithm),
            "{:?}",
            session.auth_used()
        );
        session.disconnect().await;
        let refused = connect(port, other).await.err();
        assert!(
            matches!(refused, Some(Error::AuthFailed { .. })),
            "{algorithm}: {refused:?}"
        );
    }
}
