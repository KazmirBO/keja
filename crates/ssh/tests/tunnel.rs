//! The local tunnel (`Session::tunnel`) against an SSH server in the same process (`russh::server`)
//! that forwards `direct-tcpip` channels only to one allowed port. It needs no external programs,
//! so it runs everywhere; `sshd.rs` repeats the main case with OpenSSH.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::server::{Auth as ServerAuth, ChannelOpenHandle, Config, Handler, Msg, Session};
use russh::{Channel, ChannelOpenFailure, MethodKind, MethodSet};
use ssh::{Auth, Error, Hop, HostKeyVerifier};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

const USER: &str = "tunnel";

/// Password of the test server, made at run time: secret scanners take literal passwords from
/// tests for real ones.
fn test_password() -> String {
    format!("p{}-{}", std::process::id(), USER.len())
}

/// Server that accepts the password and forwards only to `allowed` on `127.0.0.1`.
struct Forwarder {
    allowed: u16,
}

impl Handler for Forwarder {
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

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if host_to_connect != "127.0.0.1" || port_to_connect != u32::from(self.allowed) {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        let Ok(mut tcp) = tokio::net::TcpStream::connect(("127.0.0.1", self.allowed)).await else {
            reply.reject(ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            let mut stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut stream).await;
        });
        Ok(())
    }
}

/// SSH server with a fixed Ed25519 host key; returns its port.
async fn server(allowed: u16) -> u16 {
    let key = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[7; 32]);
    let config = Arc::new(Config {
        methods: MethodSet::from(&[MethodKind::Password][..]),
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        keys: vec![russh::keys::PrivateKey::from(key)],
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let config = config.clone();
            tokio::spawn(async move {
                let handler = Forwarder { allowed };
                if let Ok(session) = russh::server::run_stream(config, socket, handler).await {
                    let _ = session.await;
                }
            });
        }
    });
    port
}

/// Echo server on a free local port: the target of the tunnel.
async fn counting_echo_server() -> (u16, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    (port, count)
}

async fn echo_server() -> u16 {
    counting_echo_server().await.0
}

async fn echo_through(port: u16, text: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    s.write_all(text).await?;
    let mut buf = vec![0; text.len()];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut buf))
        .await
        .map_err(|_| std::io::Error::other("no echo"))??;
    Ok(buf)
}

async fn connect(port: u16) -> ssh::Session {
    let verifier: HostKeyVerifier = Arc::new(|_| Box::pin(async { true }));
    let hop = Hop {
        host: "127.0.0.1".into(),
        port,
        username: USER.into(),
        methods: vec![Auth::Password(Arc::new(Zeroizing::new(test_password())))],
        legacy: false,
        keepalive: None,
    };
    ssh::Session::connect(&[hop], verifier).await.unwrap()
}

#[tokio::test]
async fn tunnel_forwards_connections_and_closes_after_the_limit() {
    let (target, count) = counting_echo_server().await;
    let session = connect(server(target).await).await;
    let entries = Arc::new(Mutex::new(Vec::<String>::new()));
    let e2 = entries.clone();
    let tunnel = session
        .tunnel(
            "127.0.0.1".into(),
            target,
            Arc::new(move |e| e2.lock().unwrap().push(e)),
        )
        .await
        .unwrap();
    let port = tunnel.port();
    for i in 0..ssh::MAX_TUNNEL_CONNECTIONS {
        let text = format!("ping-{i}");
        assert_eq!(
            echo_through(port, text.as_bytes()).await.unwrap(),
            text.as_bytes()
        );
    }
    // The connections that came out at the target are counted, because another test may get the same
    // local port right after it is closed.
    let _ = echo_through(port, b"one too many").await;
    assert_eq!(
        count.load(Ordering::SeqCst),
        ssh::MAX_TUNNEL_CONNECTIONS,
        "after the limit the local port is closed"
    );
    assert!(
        entries
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.contains("limit of")),
        "{:?}",
        entries.lock().unwrap()
    );
    tunnel.close().await;
}

#[tokio::test]
async fn refused_forwarding_is_reported_before_listening() {
    let target = echo_server().await;
    // The server forwards only to another port.
    let session = connect(server(target.wrapping_add(1)).await).await;
    let result = session
        .tunnel("127.0.0.1".into(), target, Arc::new(|_| {}))
        .await;
    match result {
        Err(Error::Forward { target: t, .. }) => assert_eq!(t, format!("127.0.0.1:{target}")),
        other => panic!("{:?}", other.err()),
    }
}

#[tokio::test]
async fn closing_the_tunnel_ends_forwarded_connections() {
    let (target, count) = counting_echo_server().await;
    let session = connect(server(target).await).await;
    let tunnel = session
        .tunnel("127.0.0.1".into(), target, Arc::new(|_| {}))
        .await
        .unwrap();
    let port = tunnel.port();
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    s.write_all(b"x").await.unwrap();
    let mut one = [0u8; 1];
    s.read_exact(&mut one).await.unwrap();
    drop(tunnel);
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut rest)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_))),
        "the forwarded connection ends with the tunnel"
    );
    let _ = echo_through(port, b"after the end").await;
    assert_eq!(count.load(Ordering::SeqCst), 1, "the local port is closed");
}

#[tokio::test]
async fn an_established_session_closes_the_port_and_keeps_its_connection() {
    let target = echo_server().await;
    let session = connect(server(target).await).await;
    let tunnel = session
        .tunnel("127.0.0.1".into(), target, Arc::new(|_| {}))
        .await
        .unwrap();
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", tunnel.port()))
        .await
        .unwrap();
    let mut one = [0u8; 1];
    s.write_all(b"a").await.unwrap();
    s.read_exact(&mut one).await.unwrap();
    tunnel.stop_listening();
    let mut closed = false;
    for _ in 0..50 {
        if echo_through(tunnel.port(), b"x").await.is_err() {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(closed, "the local port is closed");
    s.write_all(b"b").await.unwrap();
    s.read_exact(&mut one).await.unwrap();
    assert_eq!(&one, b"b");
    tunnel.close().await;
}

#[tokio::test]
async fn a_direct_connection_needs_no_port() {
    let target = echo_server().await;
    let session = connect(server(target).await).await;
    let mut direct = session.direct("127.0.0.1", target).await.unwrap();
    direct.stream.write_all(b"ping").await.unwrap();
    let mut got = [0u8; 4];
    direct.stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");
    direct.session.disconnect().await;
    let session = connect(server(target).await).await;
    assert!(matches!(
        session.direct("127.0.0.1", target.wrapping_add(1)).await,
        Err(Error::Forward { .. })
    ));
}
