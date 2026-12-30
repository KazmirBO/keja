//! Port forwards of a session (`Session::forward`) against an SSH server in the same process
//! (`russh::server`): local and dynamic forwards through `direct-tcpip`, remote forwards through
//! `tcpip-forward` and the `forwarded-tcpip` channels the server opens. No external programs.

use std::sync::Arc;
use std::time::Duration;

use russh::server::{Auth as ServerAuth, ChannelOpenHandle, Config, Handler, Msg, Session};
use russh::{Channel, ChannelOpenFailure, MethodKind, MethodSet};
use ssh::{Auth, ForwardSpec, ForwardState, Hop, HostKeyVerifier};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

const USER: &str = "forward";

/// Password made at run time: secret scanners take literal passwords from tests for real ones.
fn test_password() -> String {
    format!("f{}-{}", std::process::id(), USER.len())
}

/// Server that forwards `direct-tcpip` only to `127.0.0.1` and serves `tcpip-forward` on
/// `127.0.0.1` (port 0 gets a free one).
///
/// A session channel answers every `exec` with `EXEC_ANSWER`.
#[derive(Default)]
struct Server {
    sessions: std::collections::HashMap<russh::ChannelId, Channel<Msg>>,
    listeners: std::collections::HashMap<u32, tokio::task::AbortHandle>,
}

const EXEC_ANSWER: &[u8] = b"still here";

impl Handler for Server {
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
        let port = u16::try_from(port_to_connect).unwrap_or(0);
        let tcp = if host_to_connect == "127.0.0.1" {
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .ok()
        } else {
            None
        };
        let Some(mut tcp) = tcp else {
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

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.sessions.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        id: russh::ChannelId,
        _command: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(id)?;
        if let Some(channel) = self.sessions.remove(&id) {
            tokio::spawn(async move {
                let _ = channel.data(EXEC_ANSWER).await;
                let _ = channel.exit_status(0).await;
                let _ = channel.close().await;
            });
        }
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        if address != "127.0.0.1" {
            return Ok(false);
        }
        let Ok(listener) =
            tokio::net::TcpListener::bind(("127.0.0.1", u16::try_from(*port).unwrap_or(0))).await
        else {
            return Ok(false);
        };
        let bound = u32::from(listener.local_addr().unwrap().port());
        *port = bound;
        let handle = session.handle();
        let address = address.to_owned();
        let listening = tokio::spawn(async move {
            while let Ok((mut tcp, from)) = listener.accept().await {
                let Ok(channel) = handle
                    .channel_open_forwarded_tcpip(
                        address.clone(),
                        bound,
                        from.ip().to_string(),
                        u32::from(from.port()),
                    )
                    .await
                else {
                    continue;
                };
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut stream).await;
                });
            }
        });
        self.listeners.insert(bound, listening.abort_handle());
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        _address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let listening = self.listeners.remove(&port);
        if let Some(l) = &listening {
            l.abort();
        }
        Ok(listening.is_some())
    }
}

async fn server() -> u16 {
    let key = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[9; 32]);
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
                if let Ok(session) =
                    russh::server::run_stream(config, socket, Server::default()).await
                {
                    let _ = session.await;
                }
            });
        }
    });
    port
}

async fn echo_server() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}

async fn echo_on(mut s: tokio::net::TcpStream, text: &[u8]) -> std::io::Result<Vec<u8>> {
    s.write_all(text).await?;
    let mut buf = vec![0; text.len()];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut buf))
        .await
        .map_err(|_| std::io::Error::other("no echo"))??;
    Ok(buf)
}

async fn echo_through(port: u16, text: &[u8]) -> std::io::Result<Vec<u8>> {
    echo_on(
        tokio::net::TcpStream::connect(("127.0.0.1", port)).await?,
        text,
    )
    .await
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

fn port_of(state: &ForwardState) -> u16 {
    match state {
        ForwardState::Listening { port } => *port,
        ForwardState::Failed(e) => panic!("{e}"),
    }
}

#[tokio::test]
async fn local_remote_and_dynamic_forwards_carry_connections() {
    let target = echo_server().await;
    let session = connect(server().await).await;
    let specs = [
        ForwardSpec::Local {
            bind: "127.0.0.1".into(),
            port: 0,
            host: "127.0.0.1".into(),
            host_port: target,
        },
        ForwardSpec::Remote {
            bind: "127.0.0.1".into(),
            port: 0,
            host: "127.0.0.1".into(),
            host_port: target,
        },
        ForwardSpec::Dynamic {
            bind: "localhost".into(),
            port: 0,
        },
    ];
    let (forwards, states) = session.forward(&specs, Arc::new(|_| {})).await;
    assert_eq!(states.len(), 3);
    let (local, remote, socks) = (
        port_of(&states[0]),
        port_of(&states[1]),
        port_of(&states[2]),
    );
    assert_ne!(remote, 0, "the server gives the remote port");

    assert_eq!(echo_through(local, b"local").await.unwrap(), b"local");
    // The remote port listens on the "server", which here is this process.
    assert_eq!(echo_through(remote, b"remote").await.unwrap(), b"remote");

    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", socks))
        .await
        .unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet).await.unwrap();
    assert_eq!(greet, [5, 0]);
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&target.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut answer = [0u8; 10];
    s.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer[..2], [5, 0]);
    assert_eq!(echo_on(s, b"socks").await.unwrap(), b"socks");

    forwards.close().await;
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", local))
            .await
            .is_err(),
        "the local port closes with the forwards"
    );
}

#[tokio::test]
async fn a_failed_forward_does_not_stop_the_others() {
    let target = echo_server().await;
    let session = connect(server().await).await;
    let taken = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let taken_port = taken.local_addr().unwrap().port();
    let specs = [
        ForwardSpec::Local {
            bind: "127.0.0.1".into(),
            port: taken_port,
            host: "127.0.0.1".into(),
            host_port: target,
        },
        // The server serves remote forwards only on 127.0.0.1.
        ForwardSpec::Remote {
            bind: "0.0.0.0".into(),
            port: 0,
            host: "127.0.0.1".into(),
            host_port: target,
        },
        ForwardSpec::Local {
            bind: "example.com".into(),
            port: 0,
            host: "127.0.0.1".into(),
            host_port: target,
        },
        ForwardSpec::Local {
            bind: "127.0.0.1".into(),
            port: 0,
            host: "127.0.0.1".into(),
            host_port: target,
        },
    ];
    let (_forwards, states) = session.forward(&specs, Arc::new(|_| {})).await;
    assert!(
        matches!(&states[0], ForwardState::Failed(e) if e.contains("cannot listen")),
        "{states:?}"
    );
    assert!(
        matches!(&states[1], ForwardState::Failed(e) if e.contains("refused")),
        "{states:?}"
    );
    assert!(
        matches!(&states[2], ForwardState::Failed(e) if e.contains("not an IP address")),
        "{states:?}"
    );
    let ok = port_of(&states[3]);
    assert_eq!(echo_through(ok, b"still").await.unwrap(), b"still");
}

/// The client on the server must see a refused connection, not an open one without an answer.
#[tokio::test]
async fn a_remote_forward_to_a_dead_target_closes_the_connection() {
    let session = connect(server().await).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = listener.local_addr().unwrap().port();
    drop(listener);
    let specs = [ForwardSpec::Remote {
        bind: "127.0.0.1".into(),
        port: 0,
        host: "127.0.0.1".into(),
        host_port: dead,
    }];
    let (_forwards, states) = session.forward(&specs, Arc::new(|_| {})).await;
    let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port_of(&states[0])))
        .await
        .unwrap();
    let mut one = [0u8; 1];
    let got = tokio::time::timeout(Duration::from_secs(20), client.read(&mut one)).await;
    assert!(
        matches!(got, Ok(Ok(0) | Err(_))),
        "the connection hangs: {got:?}"
    );
}

/// After `close` the same remote port can lead somewhere else.
#[tokio::test]
async fn a_closed_remote_forward_gives_its_port_up() {
    let session = connect(server().await).await;
    let free = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let to = |host_port| {
        [ForwardSpec::Remote {
            bind: "127.0.0.1".into(),
            port,
            host: "127.0.0.1".into(),
            host_port,
        }]
    };
    let (first, states) = session.forward(&to(9), Arc::new(|_| {})).await;
    port_of(&states[0]);
    first.close().await;
    let target = echo_server().await;
    // The test server gives the port up a moment after its answer.
    let mut second = session.forward(&to(target), Arc::new(|_| {})).await;
    for _ in 0..100 {
        if matches!(second.1[0], ForwardState::Listening { .. }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        second = session.forward(&to(target), Arc::new(|_| {})).await;
    }
    let (_second, states) = second;
    port_of(&states[0]);
    assert_eq!(echo_through(port, b"second").await.unwrap(), b"second");
}

#[tokio::test]
async fn failed_socks_connections_do_not_name_the_target_in_the_log() {
    let session = connect(server().await).await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let entries = log.clone();
    let specs = [ForwardSpec::Dynamic {
        bind: "localhost".into(),
        port: 0,
    }];
    let (_forwards, states) = session
        .forward(
            &specs,
            Arc::new(move |e: String| entries.lock().unwrap().push(e)),
        )
        .await;
    // The test server refuses everything except 127.0.0.1.
    for _ in 0..3 {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port_of(&states[0])))
            .await
            .unwrap();
        let mut request = vec![5, 1, 0, 5, 1, 0, 3, 8];
        request.extend_from_slice(b"intranet");
        request.extend_from_slice(&443u16.to_be_bytes());
        s.write_all(&request).await.unwrap();
        let mut answer = Vec::new();
        s.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer[..4], [5, 0, 5, 5], "refused");
    }
    let log = log.lock().unwrap();
    assert!(!log.iter().any(|e| e.contains("intranet")), "{log:?}");
    let failed = log.iter().filter(|e| e.contains("failed connections"));
    assert_eq!(failed.count(), 1, "{log:?}");
}

/// A server that sends `total` bytes to every client at once and then keeps the connection open.
async fn sender(total: usize) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let block = vec![7u8; 1 << 16];
                for _ in 0..total / block.len() {
                    if s.write_all(&block).await.is_err() {
                        return;
                    }
                }
                std::future::pending::<()>().await;
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_does_not_read_does_not_stop_the_session() {
    let limit = Duration::from_secs(8);
    let to = |host_port| ForwardSpec::Local {
        bind: "127.0.0.1".into(),
        port: 0,
        host: "127.0.0.1".into(),
        host_port,
    };
    // One that fits into the buffer (it stays connected) and one that does not (it is closed).
    for (total, stays) in [(12 << 20, true), (200 << 20, false)] {
        let session = connect(server().await).await;
        let specs = [to(sender(total).await), to(echo_server().await)];
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let entries = log.clone();
        let (_forwards, states) = session
            .forward(&specs, Arc::new(move |e| entries.lock().unwrap().push(e)))
            .await;
        let mut stalled = tokio::net::TcpStream::connect(("127.0.0.1", port_of(&states[0])))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let (answer, ..) = session.exec_capture("x", 100, limit).await.unwrap();
        assert_eq!(answer, EXEC_ANSWER, "{total}");
        let echo = tokio::time::timeout(limit, async {
            loop {
                match echo_through(port_of(&states[1]), b"other").await {
                    // WSAENOBUFS: a busy Windows machine is short of socket buffers for a moment.
                    Err(e) if cfg!(windows) && e.raw_os_error() == Some(10055) => {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    other => break other,
                }
            }
        });
        assert_eq!(echo.await.unwrap().unwrap(), b"other", "{total}");
        let closed = || {
            let log = log.lock().unwrap();
            log.iter().any(|e| e.contains("does not read"))
        };
        // On a slow machine the buffer fills only after the checks above. A program that starts to
        // read before the connection is closed gets everything, so it reads after the entry.
        if !stays {
            let gives_up = async {
                while !closed() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(60), gives_up)
                .await
                .expect("the connection stays open");
        }
        let mut got = 0;
        let mut buf = vec![0u8; 1 << 16];
        while got < total {
            match tokio::time::timeout(limit, stalled.read(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => got += n,
                _ => break,
            }
        }
        assert_eq!(got == total, stays, "{got} of {total}");
        assert_eq!(closed(), !stays);
    }
}

#[tokio::test]
async fn a_target_the_server_cannot_reach_ends_only_that_connection() {
    let session = connect(server().await).await;
    let specs = [ForwardSpec::Local {
        bind: "127.0.0.1".into(),
        port: 0,
        // The test server forwards only to 127.0.0.1.
        host: "10.255.255.1".into(),
        host_port: 9,
    }];
    let (_forwards, states) = session.forward(&specs, Arc::new(|_| {})).await;
    let port = port_of(&states[0]);
    assert!(echo_through(port, b"x").await.is_err());
    // The listener still accepts.
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
    );
}
