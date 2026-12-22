//! A local tunnel through an SSH connection to one fixed target (like `ssh -L` with a single
//! forward): an RDP session through a bastion. The program listens on a free port of `127.0.0.1`,
//! and every accepted connection goes through its own `direct-tcpip` channel of the last hop.
//!
//! A client in the same process (VNC) needs no port: `Session::direct` gives it the channel itself,
//! so nothing else on the computer can use the way through the bastion.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use russh::ChannelStream;
use russh::client::{Handle, Msg};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, oneshot};
use tokio::task::{JoinHandle, JoinSet};

use crate::{Client, Error, Result, Session};

/// Most connections one tunnel accepts during its life. The RDP process connects once, and a second
/// time when the TLS handshake falls back to the system library; the limit leaves room for that and
/// keeps the port from serving other programs of the computer as a general way through the bastion
/// (after the limit the port is closed). `Tunnel::stop_listening` closes it as soon as the session is
/// established.
pub const MAX_TUNNEL_CONNECTIONS: usize = 4;

/// How often the tunnel checks whether the SSH connection still lives.
const WATCH: Duration = Duration::from_secs(1);

/// Wait after a failed `accept`: a lasting error (e.g. no free descriptors) must not spin the loop.
const ACCEPT_PAUSE: Duration = Duration::from_millis(200);

/// Diagnostic log of the tunnel: entries in English, without secrets.
pub type TunnelLog = Arc<dyn Fn(String) + Send + Sync>;

/// A running tunnel. Dropping it or `close` stops listening, ends the forwarded connections and
/// disconnects the SSH session the tunnel took over.
pub struct Tunnel {
    port: u16,
    stop: Option<oneshot::Sender<()>>,
    established: Arc<Notify>,
    task: Option<JoinHandle<()>>,
}

impl Tunnel {
    /// Port on `127.0.0.1` to connect to instead of the target.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Closes the local port: the program the tunnel is for has all its connections, which go on.
    /// Until then any other program of this computer could use the port.
    pub fn stop_listening(&self) {
        self.established.notify_one();
    }

    /// Stops the tunnel and waits until the SSH session is disconnected.
    pub async fn close(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        // The task sees the dropped sender as a stop and disconnects the session by itself.
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

/// Opens a channel `direct-tcpip` from the last hop to `host:port`, within the connection limit of
/// the session.
async fn open_direct(
    handles: &[Handle<Client>],
    limit: Duration,
    bastion: &str,
    host: &str,
    port: u16,
) -> Result<ChannelStream<Msg>> {
    let target = format!("{host}:{port}");
    let handle = handles.last().ok_or_else(|| {
        Error::Protocol(lang::pick("empty list of hops", "pusta lista przystanków").into())
    })?;
    let opening = handle.channel_open_direct_tcpip(host, u32::from(port), "127.0.0.1", 0);
    let channel = tokio::time::timeout(limit, opening)
        .await
        .map_err(|_| Error::Timeout(target.clone()))?
        .map_err(|_| Error::Forward {
            bastion: bastion.to_owned(),
            target,
        })?;
    Ok(channel.into_stream())
}

/// A connection to one target through a session, for a client in this process. The session lives as
/// long as `session` is held.
pub struct Direct {
    pub session: Session,
    pub stream: ChannelStream<Msg>,
}

impl Session {
    /// Turns the session into a single connection from its last hop (the last bastion) to
    /// `host:port`, without a local port.
    pub async fn direct(self, host: &str, port: u16) -> Result<Direct> {
        let stream = open_direct(&self.handles, self.limit, &self.target, host, port).await?;
        Ok(Direct {
            session: self,
            stream,
        })
    }

    /// Turns the session into a tunnel to `host:port`: the last hop of the session (the last
    /// bastion) opens the connection to the target. The first channel opens before this function
    /// returns, so a bastion that refuses forwarding or does not reach the target gives an error
    /// right away, before anything connects to the port. The session belongs to the tunnel from
    /// now on and is disconnected when it stops; the end of the SSH connection stops the tunnel
    /// too.
    pub async fn tunnel(self, host: String, port: u16, log: TunnelLog) -> Result<Tunnel> {
        let first = open_direct(&self.handles, self.limit, &self.target, &host, port).await?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| Error::Tunnel(e.to_string()))?;
        let local = listener
            .local_addr()
            .map_err(|e| Error::Tunnel(e.to_string()))?
            .port();
        let (stop, stopped) = oneshot::channel();
        let established = Arc::new(Notify::new());
        let task = tokio::spawn(serve(
            self,
            (host, port),
            listener,
            first,
            stopped,
            established.clone(),
            log,
        ));
        Ok(Tunnel {
            port: local,
            stop: Some(stop),
            established,
            task: Some(task),
        })
    }
}

/// Waits for a connection, or forever when the listener is already closed.
async fn accept(listener: Option<&TcpListener>) -> io::Result<(TcpStream, SocketAddr)> {
    match listener {
        Some(l) => l.accept().await,
        None => std::future::pending().await,
    }
}

async fn serve(
    session: Session,
    (host, port): (String, u16),
    listener: TcpListener,
    first: ChannelStream<Msg>,
    mut stopped: oneshot::Receiver<()>,
    established: Arc<Notify>,
    log: TunnelLog,
) {
    let target = format!("{host}:{port}");
    let mut first = Some(first);
    let mut listener = Some(listener);
    let mut accepted = 0usize;
    // Dropping the set at the end aborts the forwarded connections still running.
    let mut forwards = JoinSet::new();
    let mut watch = tokio::time::interval(WATCH);
    loop {
        tokio::select! {
            _ = &mut stopped => break,
            _ = watch.tick() => {
                if session.is_closed() {
                    log(format!("tunnel to {target}: the SSH connection ended"));
                    break;
                }
            }
            () = established.notified(), if listener.is_some() => {
                listener = None;
                log(format!("tunnel to {target}: the session is established, the local port is closed"));
            }
            Some(_) = forwards.join_next(), if !forwards.is_empty() => {}
            got = accept(listener.as_ref()) => {
                let (mut tcp, _) = match got {
                    Ok(c) => c,
                    Err(e) => {
                        log(format!("tunnel to {target}: accepting a connection failed: {e}"));
                        tokio::time::sleep(ACCEPT_PAUSE).await;
                        continue;
                    }
                };
                accepted += 1;
                if accepted >= MAX_TUNNEL_CONNECTIONS {
                    listener = None;
                    log(format!(
                        "tunnel to {target}: limit of {MAX_TUNNEL_CONNECTIONS} connections reached, the local port is closed"
                    ));
                }
                let first = first.take();
                let _ = tcp.set_nodelay(true);
                let (log, host, target) = (log.clone(), host.clone(), target.clone());
                let (handles, limit, bastion) =
                    (session.handles.clone(), session.limit, session.target.clone());
                // The channel opens in the task: a bastion that does not answer must not hold the
                // loop, which also waits for the stop.
                forwards.spawn(async move {
                    let mut channel = match first {
                        Some(c) => c,
                        None => match open_direct(&handles, limit, &bastion, &host, port).await {
                            Ok(c) => c,
                            Err(e) => return log(format!("tunnel to {target}: {e}")),
                        },
                    };
                    match tokio::io::copy_bidirectional(&mut tcp, &mut channel).await {
                        Ok((sent, received)) => log(format!(
                            "tunnel to {target}: connection {accepted} closed ({sent} bytes sent, {received} received)"
                        )),
                        Err(e) => log(format!(
                            "tunnel to {target}: connection {accepted} ended: {e}"
                        )),
                    }
                });
            }
        }
    }
    drop(listener);
    forwards.shutdown().await;
    session.disconnect().await;
}
