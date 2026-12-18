//! A local tunnel through an SSH connection to one fixed target (like `ssh -L` with a single
//! forward): an RDP session through a bastion. The program listens on a free port of `127.0.0.1`,
//! and every accepted connection goes through its own `direct-tcpip` channel of the last hop.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use russh::ChannelStream;
use russh::client::Msg;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};

use crate::{Error, Result, Session};

/// Most connections one tunnel accepts during its life. The RDP process connects once, and a second
/// time when the TLS handshake falls back to the system library; the limit leaves room for that and
/// keeps the port from serving other programs of the computer as a general way through the bastion
/// for the whole session (after the limit the port is closed).
pub const MAX_TUNNEL_CONNECTIONS: usize = 4;

/// How often the tunnel checks whether the SSH connection still lives.
const WATCH: Duration = Duration::from_secs(1);

/// Diagnostic log of the tunnel: entries in English, without secrets.
pub type TunnelLog = Arc<dyn Fn(String) + Send + Sync>;

/// A running tunnel. Dropping it or `close` stops listening, ends the forwarded connections and
/// disconnects the SSH session the tunnel took over.
pub struct Tunnel {
    port: u16,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl Tunnel {
    /// Port on `127.0.0.1` to connect to instead of the target.
    pub fn port(&self) -> u16 {
        self.port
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

impl Session {
    /// Opens a channel `direct-tcpip` from the last hop to `host:port`, within the connection
    /// limit of the session.
    async fn open_direct(&self, host: &str, port: u16) -> Result<ChannelStream<Msg>> {
        let target = format!("{host}:{port}");
        let handle = self.handles.last().ok_or_else(|| {
            Error::Protocol(lang::pick("empty list of hops", "pusta lista przystanków").into())
        })?;
        let opening = handle.channel_open_direct_tcpip(host, u32::from(port), "127.0.0.1", 0);
        let channel = tokio::time::timeout(self.limit, opening)
            .await
            .map_err(|_| Error::Timeout(target.clone()))?
            .map_err(|_| Error::Forward {
                bastion: self.target.clone(),
                target,
            })?;
        Ok(channel.into_stream())
    }

    /// Turns the session into a tunnel to `host:port`: the last hop of the session (the last
    /// bastion) opens the connection to the target. The first channel opens before this function
    /// returns, so a bastion that refuses forwarding or does not reach the target gives an error
    /// right away, before anything connects to the port. The session belongs to the tunnel from
    /// now on and is disconnected when it stops; the end of the SSH connection stops the tunnel
    /// too.
    pub async fn tunnel(self, host: String, port: u16, log: TunnelLog) -> Result<Tunnel> {
        let first = self.open_direct(&host, port).await?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| Error::Tunnel(e.to_string()))?;
        let local = listener
            .local_addr()
            .map_err(|e| Error::Tunnel(e.to_string()))?
            .port();
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(serve(self, host, port, listener, first, stopped, log));
        Ok(Tunnel {
            port: local,
            stop: Some(stop),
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
    host: String,
    port: u16,
    listener: TcpListener,
    first: ChannelStream<Msg>,
    mut stopped: oneshot::Receiver<()>,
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
            Some(_) = forwards.join_next(), if !forwards.is_empty() => {}
            got = accept(listener.as_ref()) => {
                let (mut tcp, _) = match got {
                    Ok(c) => c,
                    Err(e) => {
                        log(format!("tunnel to {target}: accepting a connection failed: {e}"));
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
                let channel = match first.take() {
                    Some(c) => c,
                    None => match session.open_direct(&host, port).await {
                        Ok(c) => c,
                        Err(e) => {
                            log(format!("tunnel to {target}: {e}"));
                            continue;
                        }
                    },
                };
                let _ = tcp.set_nodelay(true);
                let log = log.clone();
                let target = target.clone();
                forwards.spawn(async move {
                    let mut channel = channel;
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
