//! Port forwards saved with an SSH host, started with its session: local (`ssh -L`, a local port
//! to a target reached from the server), remote (`ssh -R`, a port on the server to a target reached
//! from this computer) and dynamic (`ssh -D`, a SOCKS5 proxy on a local port whose connections go
//! out from the server).
//!
//! Every forward stays within its session: dropping `Forwards` (with the session) closes the
//! listeners, cancels the remote ports and ends the forwarded connections. A forward that cannot
//! start (a taken port, a refusal of the server) does not end the session; its state says why.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use russh::client::{self, Handle, Msg};
use russh::{Channel, ChannelOpenFailure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};

use crate::relay::relay;
use crate::{Client, Session, TunnelLog};

/// Most forwards started for one session.
pub const MAX_FORWARDS: usize = 16;
/// Most connections one forward carries at a time. A local listener takes no further ones until one
/// ends (they wait in the queue of the system), a remote forward refuses them.
pub const MAX_FORWARD_CONNECTIONS: usize = 64;
/// The same for a SOCKS5 proxy: a browser keeps several idle connections to every server of every
/// open page.
pub const MAX_SOCKS_CONNECTIONS: usize = 512;
/// Time a SOCKS client has for its greeting and request.
pub const SOCKS_HANDSHAKE: Duration = Duration::from_secs(10);
/// Time for connecting to the local target of a remote forward.
const LOCAL_CONNECT: Duration = Duration::from_secs(10);

/// One forward to start. `bind` is the listening address: for local and dynamic forwards an IP
/// address or `localhost` on this computer, for a remote forward the address the server listens on
/// (as given to `ssh -R`; empty or `*` for every address of the server, as the server allows).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardSpec {
    Local {
        bind: String,
        port: u16,
        host: String,
        host_port: u16,
    },
    Remote {
        bind: String,
        port: u16,
        host: String,
        host_port: u16,
    },
    Dynamic {
        bind: String,
        port: u16,
    },
}

impl ForwardSpec {
    /// Short description for the log, without anything secret (`L 127.0.0.1:8080 -> db:5432`).
    pub fn describe(&self) -> String {
        match self {
            ForwardSpec::Local {
                bind,
                port,
                host,
                host_port,
            } => format!("L {bind}:{port} -> {host}:{host_port}"),
            ForwardSpec::Remote {
                bind,
                port,
                host,
                host_port,
            } => format!("R {bind}:{port} -> {host}:{host_port}"),
            ForwardSpec::Dynamic { bind, port } => format!("D {bind}:{port}"),
        }
    }
}

/// State of one forward after the start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardState {
    /// Listening; `port` is the port really bound (a remote forward with port 0 gets one from the
    /// server).
    Listening {
        port: u16,
    },
    Failed(String),
}

/// The running forwards of a session.
pub struct Forwards {
    tasks: Vec<JoinHandle<()>>,
    /// Remote ports registered with the target, cancelled when the forwards stop.
    remote: Vec<(String, u32)>,
    registry: Arc<RemoteForwards>,
    handles: Arc<Vec<Handle<Client>>>,
    stop: watch::Sender<bool>,
}

impl Forwards {
    /// Stops the forwards and asks the server to give up the remote ports (with a time limit).
    pub async fn close(self) {
        // A copy: `Drop` takes the same ports out of the registry.
        let remote = self.remote.clone();
        let handles = self.handles.clone();
        drop(self);
        if let Some(h) = handles.last() {
            for (bind, port) in remote {
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    h.cancel_tcpip_forward(bind, port),
                )
                .await;
            }
        }
    }
}

impl Drop for Forwards {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        for t in &self.tasks {
            t.abort();
        }
        self.registry.remove(&self.remote);
    }
}

/// A local address to listen on: an IP address or `localhost` (no name resolution, so a name in
/// the hosts file cannot make the program listen elsewhere than shown).
pub(crate) fn local_bind(bind: &str) -> Option<IpAddr> {
    let b = bind.trim();
    if b.is_empty() || b.eq_ignore_ascii_case("localhost") {
        return Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    b.trim_start_matches('[').trim_end_matches(']').parse().ok()
}

impl Session {
    /// Starts the forwards; returns them together with the state of each one, in the order of
    /// `specs` (above `MAX_FORWARDS` the rest fail).
    pub async fn forward(
        &self,
        specs: &[ForwardSpec],
        log: TunnelLog,
    ) -> (Forwards, Vec<ForwardState>) {
        let (stop, stopped) = watch::channel(false);
        let mut fw = Forwards {
            tasks: Vec::new(),
            remote: Vec::new(),
            registry: self.remote.clone(),
            handles: self.handles.clone(),
            stop,
        };
        let mut states = Vec::with_capacity(specs.len());
        for (i, spec) in specs.iter().enumerate() {
            let state = if i >= MAX_FORWARDS {
                ForwardState::Failed(lang::tr!(
                    "more than {} forwards for one host",
                    "więcej niż {} przekierowań dla jednego hosta",
                    MAX_FORWARDS
                ))
            } else {
                self.start_one(spec, &mut fw, stopped.clone(), log.clone())
                    .await
            };
            match &state {
                ForwardState::Listening { port } => log(format!(
                    "forward {}: listening on port {port}",
                    spec.describe()
                )),
                ForwardState::Failed(e) => log(format!("forward {}: {e}", spec.describe())),
            }
            states.push(state);
        }
        (fw, states)
    }

    async fn start_one(
        &self,
        spec: &ForwardSpec,
        fw: &mut Forwards,
        stopped: watch::Receiver<bool>,
        log: TunnelLog,
    ) -> ForwardState {
        match spec {
            ForwardSpec::Local {
                bind,
                port,
                host,
                host_port,
            } => match listen(bind, *port).await {
                Ok((listener, bound)) => {
                    let target = Target::Fixed(host.clone(), *host_port);
                    fw.tasks.push(tokio::spawn(serve_local(
                        self.handles.clone(),
                        self.limit,
                        listener,
                        target,
                        spec.describe(),
                        log,
                    )));
                    ForwardState::Listening { port: bound }
                }
                Err(e) => ForwardState::Failed(e),
            },
            ForwardSpec::Dynamic { bind, port } => match listen(bind, *port).await {
                Ok((listener, bound)) => {
                    fw.tasks.push(tokio::spawn(serve_local(
                        self.handles.clone(),
                        self.limit,
                        listener,
                        Target::Socks,
                        spec.describe(),
                        log,
                    )));
                    ForwardState::Listening { port: bound }
                }
                Err(e) => ForwardState::Failed(e),
            },
            ForwardSpec::Remote {
                bind,
                port,
                host,
                host_port,
            } => {
                let Some(handle) = self.handles.last() else {
                    return ForwardState::Failed("no connection".into());
                };
                let bind = if bind.trim() == "*" {
                    String::new()
                } else {
                    bind.trim().to_owned()
                };
                // Registered before the request: the server may open the first channel right
                // after its answer.
                let entry = self.remote.add(
                    bind.clone(),
                    u32::from(*port),
                    host.clone(),
                    *host_port,
                    stopped,
                    log,
                    spec.describe(),
                );
                let asked = handle.tcpip_forward(bind.clone(), u32::from(*port));
                match tokio::time::timeout(self.limit, asked).await {
                    Ok(Ok(got)) => {
                        let bound = if *port == 0 { got } else { u32::from(*port) };
                        self.remote.set_port(entry, bound);
                        fw.remote.push((bind, bound));
                        ForwardState::Listening {
                            port: u16::try_from(bound).unwrap_or(0),
                        }
                    }
                    Ok(Err(_)) => {
                        self.remote.remove_entry(entry);
                        ForwardState::Failed(lang::pick(
                            "the server refused the remote port (taken, not allowed by AllowTcpForwarding or GatewayPorts, or below 1024)",
                            "serwer odmówił zdalnego portu (zajęty, niedozwolony przez AllowTcpForwarding albo GatewayPorts lub poniżej 1024)",
                        ).into())
                    }
                    Err(_) => {
                        self.remote.remove_entry(entry);
                        ForwardState::Failed(
                            lang::pick(
                                "the server did not answer the request for a remote port",
                                "serwer nie odpowiedział na prośbę o zdalny port",
                            )
                            .into(),
                        )
                    }
                }
            }
        }
    }
}

async fn listen(bind: &str, port: u16) -> Result<(TcpListener, u16), String> {
    let Some(ip) = local_bind(bind) else {
        return Err(lang::tr!(
            "{} is not an IP address or localhost",
            "{} nie jest adresem IP ani localhost",
            bind
        ));
    };
    let listener = TcpListener::bind(SocketAddr::new(ip, port))
        .await
        .map_err(|e| {
            // WSAEACCES: Windows reserves ranges of ports for Hyper-V, WSL and Docker.
            if cfg!(windows) && e.raw_os_error() == Some(10013) {
                return lang::tr!(
                    "cannot listen on {}:{}: Windows has reserved this port or another program holds it; choose another one",
                    "nie można nasłuchiwać na {}:{}: Windows zarezerwował ten port albo zajmuje go inny program; wybierz inny",
                    ip,
                    port
                );
            }
            lang::tr!(
                "cannot listen on {}:{}: {}",
                "nie można nasłuchiwać na {}:{}: {}",
                ip,
                port,
                e
            )
        })?;
    let bound = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    Ok((listener, bound))
}

#[derive(Clone)]
enum Target {
    Fixed(String, u16),
    Socks,
}

/// Opens a `direct-tcpip` channel from the target of the session to `host:port`. The error does not
/// name the target: with SOCKS it is a site the user visits, and the entry goes to the log.
async fn open_direct(
    handles: &[Handle<Client>],
    limit: Duration,
    host: &str,
    port: u16,
    from: SocketAddr,
) -> io::Result<Channel<Msg>> {
    let handle = handles
        .last()
        .ok_or_else(|| io::Error::other("no connection"))?;
    let opening = handle.channel_open_direct_tcpip(
        host,
        u32::from(port),
        from.ip().to_string(),
        u32::from(from.port()),
    );
    tokio::time::timeout(limit, opening)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the server did not answer"))?
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "the server did not open the connection",
            )
        })
}

/// How often the failed connections of a SOCKS proxy go to the log. A browser with blocked sites
/// makes them all the time, and one entry for each would push everything else out of the log.
const SOCKS_REPORT: Duration = Duration::from_secs(60);

/// Failed connections of a SOCKS proxy since the last entry in the log.
#[derive(Default)]
struct Failures {
    count: usize,
    reported: Option<Instant>,
}

impl Failures {
    /// Counts one; returns the number to report when an entry is due.
    fn add(&mut self, now: Instant) -> Option<usize> {
        self.count += 1;
        if self.reported.is_some_and(|t| now < t + SOCKS_REPORT) {
            return None;
        }
        self.reported = Some(now);
        Some(std::mem::take(&mut self.count))
    }
}

/// Accepts connections on a local listener and carries each one through its own channel.
async fn serve_local(
    handles: Arc<Vec<Handle<Client>>>,
    limit: Duration,
    listener: TcpListener,
    target: Target,
    what: String,
    log: TunnelLog,
) {
    let most = match target {
        Target::Fixed(..) => MAX_FORWARD_CONNECTIONS,
        Target::Socks => MAX_SOCKS_CONNECTIONS,
    };
    // Dropping the set (an abort of this task) ends the connections still running.
    let mut conns = JoinSet::new();
    let mut told = false;
    let failures = Arc::new(Mutex::new(Failures::default()));
    loop {
        tokio::select! {
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            got = listener.accept(), if conns.len() < most => {
                let (tcp, from) = match got {
                    Ok(c) => c,
                    Err(e) => {
                        log(format!("forward {what}: accepting a connection failed: {e}"));
                        // A persistent error (e.g. no free descriptors) must not spin the loop.
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        continue;
                    }
                };
                let _ = tcp.set_nodelay(true);
                if conns.len() + 1 >= most && !told {
                    told = true;
                    log(format!(
                        "forward {what}: {most} connections at a time, further ones wait for one of them to end"
                    ));
                }
                let (handles, target, what, log) = (handles.clone(), target.clone(), what.clone(), log.clone());
                let failures = failures.clone();
                conns.spawn(async move {
                    match target {
                        Target::Fixed(host, port) => {
                            if let Err(e) = carry(&handles, limit, tcp, &host, port, from).await {
                                log(format!("forward {what}: connection from {from} ended: {e}"));
                            }
                        }
                        Target::Socks => {
                            let Err(e) = socks(&handles, limit, tcp, from).await else {
                                return;
                            };
                            let due = failures.lock().expect("failures").add(Instant::now());
                            if let Some(n) = due {
                                log(format!("forward {what}: failed connections: {n}, the last one: {e}"));
                            }
                        }
                    }
                });
            }
        }
    }
}

async fn carry(
    handles: &[Handle<Client>],
    limit: Duration,
    tcp: TcpStream,
    host: &str,
    port: u16,
    from: SocketAddr,
) -> io::Result<()> {
    let channel = open_direct(handles, limit, host, port, from).await?;
    relay(tcp, channel).await
}

// ---------- SOCKS5 (RFC 1928), CONNECT only, without authentication ----------

/// Where a SOCKS client wants to go.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SocksRequest {
    pub host: String,
    pub port: u16,
}

/// SOCKS5 reply codes used here.
const SOCKS_OK: u8 = 0;
const SOCKS_FAILURE: u8 = 1;
const SOCKS_REFUSED: u8 = 5;
const SOCKS_BAD_COMMAND: u8 = 7;
const SOCKS_BAD_ADDRESS: u8 = 8;

/// Reads the greeting and the request of a SOCKS5 client; on a request the program does not serve
/// it answers with the error itself and returns `None`.
pub(crate) async fn socks_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
) -> io::Result<Option<SocksRequest>> {
    let mut head = [0u8; 2];
    s.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a SOCKS5 client",
        ));
    }
    let mut methods = vec![0u8; usize::from(head[1])];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        // No acceptable method: the client wants authentication.
        s.write_all(&[5, 0xff]).await?;
        return Ok(None);
    }
    s.write_all(&[5, 0]).await?;
    let mut req = [0u8; 4];
    s.read_exact(&mut req).await?;
    if req[0] != 5 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad SOCKS5 request",
        ));
    }
    let host = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).await?;
            let mut name = vec![0u8; usize::from(len[0])];
            s.read_exact(&mut name).await?;
            match String::from_utf8(name) {
                Ok(n)
                    if !n.is_empty() && !n.chars().any(|c| c.is_control() || c.is_whitespace()) =>
                {
                    n
                }
                _ => {
                    reply(s, SOCKS_BAD_ADDRESS).await?;
                    return Ok(None);
                }
            }
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => {
            reply(s, SOCKS_BAD_ADDRESS).await?;
            return Ok(None);
        }
    };
    let mut port = [0u8; 2];
    s.read_exact(&mut port).await?;
    if req[1] != 1 {
        // Only CONNECT; BIND and UDP ASSOCIATE are not served.
        reply(s, SOCKS_BAD_COMMAND).await?;
        return Ok(None);
    }
    Ok(Some(SocksRequest {
        host,
        port: u16::from_be_bytes(port),
    }))
}

async fn reply<S: AsyncWrite + Unpin>(s: &mut S, code: u8) -> io::Result<()> {
    // The bound address is not known on the server side; 0.0.0.0:0 as most proxies send.
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

async fn socks(
    handles: &[Handle<Client>],
    limit: Duration,
    mut tcp: TcpStream,
    from: SocketAddr,
) -> io::Result<()> {
    let request = tokio::time::timeout(SOCKS_HANDSHAKE, socks_handshake(&mut tcp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no SOCKS request in time"))??;
    let Some(req) = request else {
        return Ok(());
    };
    let channel = match open_direct(handles, limit, &req.host, req.port, from).await {
        Ok(c) => c,
        Err(e) => {
            let code = if e.kind() == io::ErrorKind::ConnectionRefused {
                SOCKS_REFUSED
            } else {
                SOCKS_FAILURE
            };
            let _ = reply(&mut tcp, code).await;
            return Err(e);
        }
    };
    if let Err(e) = reply(&mut tcp, SOCKS_OK).await {
        // A dropped channel stays open on the server.
        let _ = channel.close().await;
        return Err(e);
    }
    relay(tcp, channel).await
}

// ---------- remote forwards ----------

struct RemoteEntry {
    id: u64,
    bind: String,
    port: u32,
    host: String,
    host_port: u16,
    active: Arc<AtomicUsize>,
    stopped: watch::Receiver<bool>,
    log: TunnelLog,
    what: String,
}

/// Remote forwards registered with the target: the channels `forwarded-tcpip` the server opens are
/// matched with them, and any other is refused.
#[derive(Default)]
pub(crate) struct RemoteForwards {
    entries: Mutex<Vec<RemoteEntry>>,
    next: AtomicUsize,
}

impl RemoteForwards {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &self,
        bind: String,
        port: u32,
        host: String,
        host_port: u16,
        stopped: watch::Receiver<bool>,
        log: TunnelLog,
        what: String,
    ) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed) as u64;
        self.entries
            .lock()
            .expect("remote forwards")
            .push(RemoteEntry {
                id,
                bind,
                port,
                host,
                host_port,
                active: Arc::new(AtomicUsize::new(0)),
                stopped,
                log,
                what,
            });
        id
    }

    fn set_port(&self, id: u64, port: u32) {
        if let Some(e) = self
            .entries
            .lock()
            .expect("remote forwards")
            .iter_mut()
            .find(|e| e.id == id)
        {
            e.port = port;
        }
    }

    fn remove_entry(&self, id: u64) {
        self.entries
            .lock()
            .expect("remote forwards")
            .retain(|e| e.id != id);
    }

    fn remove(&self, ports: &[(String, u32)]) {
        self.entries
            .lock()
            .expect("remote forwards")
            .retain(|e| !ports.iter().any(|(b, p)| *b == e.bind && *p == e.port));
    }

    /// A `forwarded-tcpip` channel from the server: accepted only for a registered port (the
    /// address as asked, or any address when the server reports another form of it, e.g.
    /// `0.0.0.0` for an empty one) and within the connection limit.
    pub(crate) async fn open(
        &self,
        channel: Channel<Msg>,
        address: &str,
        port: u32,
        reply: client::ChannelOpenHandle,
    ) {
        let found = {
            let entries = self.entries.lock().expect("remote forwards");
            entries
                .iter()
                .find(|e| e.port == port && e.bind == address)
                .or_else(|| entries.iter().find(|e| e.port == port))
                .map(|e| {
                    (
                        e.host.clone(),
                        e.host_port,
                        e.active.clone(),
                        e.stopped.clone(),
                        e.log.clone(),
                        e.what.clone(),
                    )
                })
        };
        let Some((host, host_port, active, mut stopped, log, what)) = found else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return;
        };
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_FORWARD_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            log(format!(
                "forward {what}: limit of {MAX_FORWARD_CONNECTIONS} connections, a connection refused"
            ));
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return;
        }
        // The channel opens only once the target answers: the client on the server then sees a
        // refused connection instead of an open one that says nothing. In a task, because the
        // caller is the loop of the session. A dropped `reply` refuses too.
        tokio::spawn(async move {
            let work = async {
                let connecting = TcpStream::connect((host.as_str(), host_port));
                let connected = tokio::time::timeout(LOCAL_CONNECT, connecting)
                    .await
                    .unwrap_or_else(|_| {
                        Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "connecting timed out",
                        ))
                    });
                let tcp = match connected {
                    Ok(tcp) => tcp,
                    Err(e) => {
                        reply.reject(ChannelOpenFailure::ConnectFailed).await;
                        return Err(e);
                    }
                };
                reply.accept().await;
                let _ = tcp.set_nodelay(true);
                relay(tcp, channel).await
            };
            tokio::select! {
                r = work => if let Err(e) = r {
                    log(format!("forward {what}: connection to {host}:{host_port} ended: {e}"));
                },
                _ = stopped.wait_for(|s| *s) => {}
            }
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_bind_takes_only_addresses() {
        assert_eq!(local_bind(""), Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert_eq!(
            local_bind("localhost"),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        assert_eq!(
            local_bind("0.0.0.0"),
            Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        );
        assert_eq!(local_bind("[::1]"), Some("::1".parse().unwrap()));
        assert_eq!(local_bind("example.com"), None);
    }

    #[test]
    fn failed_socks_connections_are_reported_once_a_minute() {
        let mut f = Failures::default();
        let start = Instant::now();
        assert_eq!(f.add(start), Some(1));
        assert_eq!(f.add(start + SOCKS_REPORT / 2), None);
        assert_eq!(f.add(start + SOCKS_REPORT / 2), None);
        assert_eq!(f.add(start + SOCKS_REPORT), Some(3));
        assert_eq!(f.add(start + SOCKS_REPORT), None);
    }

    async fn handshake(input: &[u8]) -> (io::Result<Option<SocksRequest>>, Vec<u8>) {
        let (mut client, mut server) = tokio::io::duplex(1024);
        client.write_all(input).await.unwrap();
        let r = socks_handshake(&mut server).await;
        drop(server);
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        (r, out)
    }

    #[tokio::test]
    async fn socks_connect_by_name_and_address() {
        let mut req = vec![5, 1, 0, 5, 1, 0, 3, 11];
        req.extend_from_slice(b"example.org");
        req.extend_from_slice(&443u16.to_be_bytes());
        let (r, out) = handshake(&req).await;
        assert_eq!(
            r.unwrap(),
            Some(SocksRequest {
                host: "example.org".into(),
                port: 443
            })
        );
        assert_eq!(out, [5, 0]);

        let (r, _) = handshake(&[5, 2, 2, 0, 5, 1, 0, 1, 10, 0, 0, 7, 0, 22]).await;
        assert_eq!(
            r.unwrap(),
            Some(SocksRequest {
                host: "10.0.0.7".into(),
                port: 22
            })
        );
    }

    #[tokio::test]
    async fn socks_refuses_what_it_does_not_serve() {
        // Only user and password offered.
        let (r, out) = handshake(&[5, 1, 2]).await;
        assert_eq!(r.unwrap(), None);
        assert_eq!(out, [5, 0xff]);
        // BIND.
        let (r, out) = handshake(&[5, 1, 0, 5, 2, 0, 1, 1, 2, 3, 4, 0, 80]).await;
        assert_eq!(r.unwrap(), None);
        assert_eq!(out[..4], [5, 0, 5, SOCKS_BAD_COMMAND]);
        // A name with a space.
        let mut req = vec![5, 1, 0, 5, 1, 0, 3, 3];
        req.extend_from_slice(b"a b");
        req.extend_from_slice(&80u16.to_be_bytes());
        let (r, out) = handshake(&req).await;
        assert_eq!(r.unwrap(), None);
        assert_eq!(out[..4], [5, 0, 5, SOCKS_BAD_ADDRESS]);
        // SOCKS4.
        let (r, _) = handshake(&[4, 1, 0, 80, 1, 2, 3, 4, 0]).await;
        assert!(r.is_err());
    }
}
