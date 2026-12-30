//! FTP client for the files tab: explicit FTPS (`AUTH TLS`, the default) or plain FTP, browsing
//! directories, a new folder, a new name, removal, uploads and downloads. It gives the same results
//! as the SFTP client of the `ssh` crate (`Listing`, `Tree`, `fetch_to`), so the application and the
//! interface treat both the same way.
//!
//! A session keeps one control connection for browsing and changes and separate connections for
//! transfers, so a running upload or download does not block the panel. Every connection logs in
//! with the same credentials, and with FTPS accepts only the certificate the user trusted at the
//! start of the session. A dead control connection is opened again on the next operation.
//!
//! Text from the interface never reaches the server as a command without a check: paths and names
//! with control characters (a line break would end the command and start another one) are refused.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use suppaftp::tokio::{AsyncRustlsConnector, AsyncRustlsStream, ImplAsyncFtpStream};
use suppaftp::types::FileType;
use suppaftp::{FtpError, Mode, Status};
use tokio::sync::{Mutex, MutexGuard};
use zeroize::Zeroizing;

mod files;
mod tls;

pub use files::{RemovalKind, RemovalPlan, Upload};
pub use ssh::{Entry, EntryKind, Listing, MAX_ENTRIES, Tree, TreeItem, TreeKind};

type Stream = ImplAsyncFtpStream<AsyncRustlsStream>;
type Transfer = suppaftp::tokio::TransferStream<AsyncRustlsStream>;

/// Limit of opening a TCP connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Limit of opening a data connection. The server answered on the control connection a moment ago,
/// so a longer silence means a firewall that lets only the control port through.
const DATA_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Limit of one exchange with the server (a command and its reply, a chunk of data).
const OP_TIMEOUT: Duration = Duration::from_secs(60);
/// Idle transfer connections kept for the next transfer.
const MAX_IDLE: usize = 2;
/// How long an idle transfer connection is used again. Servers drop idle connections (vsftpd after
/// 300 s, IIS after 120 s) and the pool gets no keepalive, so an older one is closed instead.
const IDLE_FRESH: Duration = Duration::from_secs(60);
/// Since when a connection is idle.
#[derive(Clone, Copy)]
struct Rest {
    mono: Instant,
    wall: SystemTime,
}

impl Rest {
    fn now() -> Self {
        Self {
            mono: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    /// The longer of the times by both clocks: on Linux the monotonic one stands still while the
    /// computer sleeps, and the server or a router has forgotten the connection by then.
    fn lasts(&self) -> Duration {
        self.mono
            .elapsed()
            .max(self.wall.elapsed().unwrap_or(Duration::ZERO))
    }
}

/// TCP keepalive of every connection: the control connection of a transfer is quiet for as long as
/// the data flows, and NAT routers drop quiet connections (some after 300 s).
const TCP_KEEPALIVE: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{}", lang::tr!("cannot connect to {0}", "nie można połączyć z {0}", .0))]
    Connect(String),
    /// The greeting was a refusal: the server, its text and the code of the reply.
    #[error("{}", lang::tr!("cannot connect to {0}: {1}", "nie można połączyć z {0}: {1}", .0, .1))]
    Greeting(String, String, Option<u32>),
    #[error("{}", lang::tr!("{0} does not offer FTPS (it refused AUTH TLS); a connection without encryption must be chosen in the host settings", "{0} nie obsługuje FTPS (odrzucił AUTH TLS); połączenie bez szyfrowania trzeba wybrać w ustawieniach hosta", .0))]
    NoTls(String),
    #[error("{}", lang::tr!("TLS: {0}", "TLS: {0}", .0))]
    Tls(String),
    #[error(
        "{}",
        lang::pick(
            "the server did not prove that it has the private key of the presented certificate. The connection was aborted: this may be an eavesdropping attempt or a server misconfiguration",
            "serwer nie dowiódł, że ma klucz prywatny z przedstawionego certyfikatu. Połączenie przerwano: to może być próba podsłuchu albo błędna konfiguracja serwera"
        )
    )]
    BadSignature,
    #[error(
        "{}",
        lang::pick(
            "the server presented a different certificate than at the start of the session; the connection was aborted",
            "serwer przedstawił inny certyfikat niż na początku sesji; połączenie przerwano"
        )
    )]
    CertChanged,
    #[error("{}", lang::tr!("the certificate of {0} was rejected", "certyfikat {0} został odrzucony", .0))]
    CertRejected(String),
    #[error("{}", lang::tr!("login to {0} failed: {1}", "logowanie do {0} nie powiodło się: {1}", .0, .1))]
    AuthFailed(String, String, Option<u32>),
    /// The server answered 530 to the password itself (not to the user name): the server and its
    /// text. Another password may help, although some servers say 530 also over their limit of
    /// connections.
    #[error("{}", lang::tr!("login to {0} failed: {1}", "logowanie do {0} nie powiodło się: {1}", .0, .1))]
    PasswordRejected(String, String),
    #[error("{}", lang::tr!("{0} does not respond (timed out)", "{0} nie odpowiada (przekroczono czas oczekiwania)", .0))]
    Timeout(String),
    #[error("{}", lang::tr!("the file {0} already exists", "plik {0} już istnieje", .0))]
    FileExists(String),
    #[error("{}", lang::tr!("the name {0} is already taken in this folder", "nazwa {0} jest już zajęta w tym katalogu", .0))]
    NameTaken(String),
    #[error("{}", lang::tr!("invalid file name (the characters / and \\, control characters and the names . and .. are not allowed)", "niepoprawna nazwa pliku (niedozwolone są znaki / i \\, znaki sterujące oraz nazwy . i ..)"))]
    InvalidFileName,
    #[error("{}", lang::tr!("the target directory {0} does not exist or is not a directory", "katalog docelowy {0} nie istnieje albo nie jest katalogiem", .0))]
    NotADirectory(String),
    /// The sent file kept its temporary name: the reason, the name and whether the file is still
    /// there.
    #[error("{}", no_rename_text(.0, .1, *.2))]
    NoRename(String, String, bool),
    #[error("{}", lang::tr!("FTP: {0}", "FTP: {0}", .0))]
    Server(String),
    #[error("{}", lang::tr!("the connection to {0} was lost: {1}", "połączenie z {0} zostało zerwane: {1}", .0, .1))]
    Lost(String, String),
    /// The control connection works, but the port for the data does not open.
    #[error("{}", lang::tr!("cannot open the data connection to {0} (passive mode): {1}. A firewall may block the ports the server uses for data", "nie udało się otworzyć połączenia danych z {0} (tryb pasywny): {1}. Zapora może blokować porty, których serwer używa do danych", .0, .1))]
    DataConnection(String, String),
    #[error(
        "{}",
        lang::pick("the scan was cancelled", "przegląd został anulowany")
    )]
    Cancelled,
    #[error(
        "{}",
        lang::pick("the FTP session has ended", "sesja FTP się zakończyła")
    )]
    Closed,
}

fn no_rename_text(reason: &str, temp: &str, left: bool) -> String {
    let mut text = lang::tr!(
        "the server refused to give the sent file its name: {reason}. Send it again: in this session new files now go straight under their names",
        "serwer odmówił nadania wysłanemu plikowi nazwy: {reason}. Wyślij go jeszcze raz: w tej sesji nowe pliki trafią od razu pod swoje nazwy"
    );
    if left {
        text += &left_text(temp);
    }
    text
}

/// The end of a message about a temporary file that could not be removed.
pub(crate) fn left_text(temp: &str) -> String {
    lang::tr!(
        ". The file {temp} stayed on the server",
        ". Na serwerze został plik {temp}"
    )
}

pub type Result<T> = std::result::Result<T, Error>;

/// Connection parameters. The password stays in memory for the whole session, because every
/// transfer connection and every reconnection logs in again.
pub struct Params {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Zeroizing<String>,
    /// Explicit FTPS (`AUTH TLS`); `false` is plain FTP, where the password and the data travel
    /// unencrypted.
    pub tls: bool,
}

impl std::fmt::Debug for Params {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Params")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

/// FTP session. Cloning gives another handle to the same session.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

struct Inner {
    params: Params,
    /// `host:port` for messages.
    target: String,
    addr: SocketAddr,
    tls: Option<(
        Arc<suppaftp::tokio_rustls::rustls::ClientConfig>,
        Arc<tls::Pinned>,
    )>,
    fingerprint: Option<String>,
    /// The server understands `MLSD` (a listing for programs, without guessing the `ls` format).
    mlsd: bool,
    /// The server announced `UTF8`; every new connection sends `OPTS UTF8 ON`.
    utf8: bool,
    home: String,
    /// `None` after the connection broke; the next operation opens a new one.
    control: Mutex<Option<Stream>>,
    idle: std::sync::Mutex<Vec<(Stream, Rest)>>,
    closed: AtomicBool,
    /// The server does not list hidden names on `LIST -a` (or refuses it), so `LIST` goes plain.
    plain_list: AtomicBool,
    /// `MLST` has found a hidden file that is surely there, so its "no such file" can be trusted
    /// without a listing of the directory.
    mlst_proven: AtomicBool,
    /// The account may not rename (a drop box, anonymous FTP): new files go straight under their
    /// names.
    no_rename: AtomicBool,
    /// The server refuses even to begin a rename (`RNFR`), so no file can be replaced.
    no_replace: AtomicBool,
}

/// Readable description of an error of the FTP library.
pub(crate) fn describe(e: &FtpError) -> String {
    match e {
        FtpError::UnexpectedResponse(r) => {
            let text = ssh::server_text(&String::from_utf8_lossy(&r.body));
            if text.is_empty() {
                lang::tr!(
                    "the server answered {}",
                    "serwer odpowiedział {}",
                    r.status.code()
                )
            } else {
                text
            }
        }
        // The text of the TLS library for this is an English sentence with an address of its manual.
        FtpError::ConnectionError(io) if io.kind() == std::io::ErrorKind::UnexpectedEof => {
            lang::pick(
                "the server closed the connection",
                "serwer zamknął połączenie",
            )
            .into()
        }
        FtpError::ConnectionError(io) => io.to_string(),
        FtpError::SecureError(s) => s.clone(),
        FtpError::BadResponse => lang::pick(
            "the server sent an invalid reply",
            "serwer wysłał niepoprawną odpowiedź",
        )
        .into(),
        FtpError::InvalidAddress(a) => a.to_string(),
        FtpError::DataConnectionAlreadyOpen => lang::pick(
            "a data connection is already open",
            "połączenie danych jest już otwarte",
        )
        .into(),
    }
}

/// The reply code of a refusal, if the error is one.
pub(crate) fn code(e: &FtpError) -> Option<u32> {
    match e {
        FtpError::UnexpectedResponse(r) => Some(r.status.code()),
        _ => None,
    }
}

/// An error after which the connection cannot be used any more.
pub(crate) fn is_broken(e: &FtpError) -> bool {
    match e {
        FtpError::UnexpectedResponse(r) => r.status == Status::NotAvailable,
        FtpError::DataConnectionAlreadyOpen | FtpError::InvalidAddress(_) => false,
        _ => true,
    }
}

/// `Error::Server` with what was being done and the description of the library error.
pub(crate) fn server(what: &str, e: &FtpError) -> Error {
    Error::Server(format!("{what}: {}", describe(e)))
}

/// Marks the error of a data connection that did not open, so that `op_err` does not take it for a
/// lost control connection.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct DataConnectionFailed(String);

/// Opens a data connection to the passive port.
async fn open_data(addr: SocketAddr) -> std::result::Result<tokio::net::TcpStream, FtpError> {
    let failed = |kind, text| {
        FtpError::ConnectionError(std::io::Error::new(kind, DataConnectionFailed(text)))
    };
    let connecting = tokio::net::TcpStream::connect(addr);
    match tokio::time::timeout(DATA_CONNECT_TIMEOUT, connecting).await {
        Ok(Ok(tcp)) => {
            keep_alive(&tcp);
            Ok(tcp)
        }
        Ok(Err(e)) => Err(failed(e.kind(), e.to_string())),
        Err(_) => Err(failed(
            std::io::ErrorKind::TimedOut,
            lang::pick("timed out", "przekroczono czas oczekiwania").into(),
        )),
    }
}

/// Error of an operation on the connection to `target`: `Error::Lost` when the connection cannot
/// be used any more, otherwise `Error::Server`.
pub(crate) fn op_err(target: &str, what: &str, e: &FtpError) -> Error {
    if let FtpError::ConnectionError(io) = e
        && io.get_ref().is_some_and(|e| e.is::<DataConnectionFailed>())
    {
        Error::DataConnection(target.to_string(), describe(e))
    } else if is_broken(e) {
        Error::Lost(target.to_string(), describe(e))
    } else {
        server(what, e)
    }
}

impl Error {
    /// Description for the diagnostic log: the kind and the code of the reply, without the text of
    /// the server, which may repeat anything it was sent (a careless one even the password).
    pub fn log(&self) -> String {
        let with_code = |what: &str, code: &Option<u32>| match code {
            Some(c) => format!("{what} (the server answered {c})"),
            None => what.to_string(),
        };
        match self {
            Error::Greeting(_, _, code) => with_code("the server refused the connection", code),
            Error::AuthFailed(_, _, code) => with_code("login failed", code),
            Error::PasswordRejected(..) => with_code("login failed", &Some(530)),
            Error::Server(_) => "the server refused a command".into(),
            Error::Lost(..) => "the connection was lost".into(),
            Error::DataConnection(..) => "the data connection did not open".into(),
            Error::FileExists(_) => "file already exists".into(),
            Error::NameTaken(_) => "name already taken".into(),
            Error::NotADirectory(_) => "the directory does not exist".into(),
            Error::NoRename(..) => "the server refused to rename the sent file".into(),
            // No text of the server in these.
            e => e.to_string(),
        }
    }

    /// The connection the error came from cannot be used any more. A data connection that did not
    /// open counts too: every other listing and file would wait for it again.
    fn breaks_connection(&self) -> bool {
        matches!(
            self,
            Error::Lost(..) | Error::Timeout(_) | Error::DataConnection(..)
        )
    }
}

/// Turns a TLS handshake failure into an error that says whether the certificate changed or the
/// signature is wrong (the cases in which the connection may have been intercepted).
fn tls_error(e: &FtpError) -> Error {
    let text = describe(e);
    if text.contains("ApplicationVerificationFailure") {
        Error::CertChanged
    } else if text.contains("BadSignature") {
        Error::BadSignature
    } else {
        Error::Tls(text)
    }
}

/// Runs `fut` with the time limit of one exchange.
pub(crate) async fn timed<T>(
    target: &str,
    fut: impl Future<Output = std::result::Result<T, FtpError>>,
) -> Result<std::result::Result<T, FtpError>> {
    tokio::time::timeout(OP_TIMEOUT, fut)
        .await
        .map_err(|_| Error::Timeout(target.to_string()))
}

impl Client {
    /// Connects and logs in. With FTPS, `verify` gets the fingerprint of the server certificate
    /// after the handshake and before the credentials are sent, and decides whether to go on
    /// (`false` gives `Error::CertRejected`).
    pub async fn connect<F, Fut>(params: Params, verify: F) -> Result<Client>
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = bool>,
    {
        let target = if params.host.contains(':') {
            format!("[{}]:{}", params.host, params.port)
        } else {
            format!("{}:{}", params.host, params.port)
        };
        let addrs: Vec<SocketAddr> = tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio::net::lookup_host((params.host.as_str(), params.port)),
        )
        .await
        .map_err(|_| Error::Timeout(target.clone()))?
        .map_err(|e| Error::Connect(format!("{target}: {e}")))?
        .collect();
        let tls = params.tls.then(tls::config);
        // Successive addresses from DNS: e.g. with a broken IPv6 route we still try IPv4.
        let mut last = None;
        let mut opened = None;
        for addr in addrs {
            match open_tcp(&target, addr).await {
                Ok(stream) => {
                    opened = Some((addr, stream));
                    break;
                }
                Err(e) => last = Some(e),
            }
        }
        let Some((addr, tcp)) = opened else {
            return Err(last.unwrap_or_else(|| Error::Connect(target.clone())));
        };
        let mut stream = greet(&target, tcp).await?;
        let mut fingerprint = None;
        if let Some((config, verifier)) = &tls {
            stream = secure(&target, stream, config).await?;
            let digest = verifier.take_seen().ok_or_else(|| {
                Error::Tls(lang::pick("no server certificate", "brak certyfikatu serwera").into())
            })?;
            let text = tls::fingerprint(&digest);
            if !verify(text.clone()).await {
                return Err(Error::CertRejected(target));
            }
            verifier.pin(digest);
            fingerprint = Some(text);
        }
        login(&target, &mut stream, &params, addr).await?;
        let features = features(&target, &mut stream).await?;
        let has = |name: &str| features.iter().any(|k| k.eq_ignore_ascii_case(name));
        let mlsd = has("MLST");
        let utf8 = has("UTF8");
        if utf8 {
            utf8_on(&target, &mut stream).await?;
        }
        let home = match timed(&target, stream.pwd()).await? {
            Ok(p) if p.starts_with('/') => p.replace("\"\"", "\""),
            _ => "/".to_string(),
        };
        Ok(Client {
            inner: Arc::new(Inner {
                params,
                target,
                addr,
                tls,
                fingerprint,
                mlsd,
                utf8,
                home,
                control: Mutex::new(Some(stream)),
                idle: std::sync::Mutex::new(Vec::new()),
                closed: AtomicBool::new(false),
                plain_list: AtomicBool::new(false),
                mlst_proven: AtomicBool::new(false),
                no_rename: AtomicBool::new(false),
                no_replace: AtomicBool::new(false),
            }),
        })
    }

    /// Fingerprint of the trusted server certificate (`None` for plain FTP).
    pub fn fingerprint(&self) -> Option<&str> {
        self.inner.fingerprint.as_deref()
    }

    /// The directory the server put the user in after login.
    pub fn home(&self) -> &str {
        &self.inner.home
    }

    /// Whether the session has ended (`close`, or a lost connection that could not be opened
    /// again by `keepalive`).
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::SeqCst)
    }

    /// Keeps the control connection alive (servers drop idle sessions): sends `NOOP`, and when the
    /// connection is gone opens a new one. When that fails too the session ends.
    pub async fn keepalive(&self) -> Result<()> {
        if self.is_closed() {
            return Err(Error::Closed);
        }
        let mut guard = self.inner.control.lock().await;
        // `close` may have run while this waited for the lock.
        if self.is_closed() {
            return Err(Error::Closed);
        }
        if let Some(stream) = guard.as_mut() {
            match timed(&self.inner.target, stream.noop()).await {
                Ok(Ok(())) => return Ok(()),
                _ => *guard = None,
            }
        }
        match self.open().await {
            Ok(stream) => {
                *guard = Some(stream);
                Ok(())
            }
            Err(e) => {
                self.inner.closed.store(true, Ordering::SeqCst);
                Err(e)
            }
        }
    }

    /// Ends the session: says goodbye on all connections (briefly, without waiting for a dead
    /// server).
    pub async fn close(&self) {
        self.inner.closed.store(true, Ordering::SeqCst);
        let control = self.inner.control.lock().await.take();
        let idle: Vec<Stream> = std::mem::take(&mut *self.inner.idle.lock().expect("idle"))
            .into_iter()
            .map(|(s, _)| s)
            .collect();
        for mut s in control.into_iter().chain(idle) {
            let _ = tokio::time::timeout(Duration::from_secs(2), s.quit()).await;
        }
    }

    /// Opens and logs in a new connection with the pinned certificate.
    async fn open(&self) -> Result<Stream> {
        let inner = &self.inner;
        let tcp = open_tcp(&inner.target, inner.addr).await?;
        let mut stream = greet(&inner.target, tcp).await?;
        if let Some((config, verifier)) = &inner.tls {
            stream = secure(&inner.target, stream, config).await?;
            // The verifier refused any other certificate already; this only clears the state.
            let _ = verifier.take_seen();
        }
        login(&inner.target, &mut stream, &inner.params, inner.addr).await?;
        if inner.utf8 {
            utf8_on(&inner.target, &mut stream).await?;
        }
        if self.is_closed() {
            // Closed while this connection was being opened: it must not outlive the session.
            let _ = tokio::time::timeout(Duration::from_secs(2), stream.quit()).await;
            return Err(Error::Closed);
        }
        Ok(stream)
    }

    /// The control connection, opened again when the previous one broke.
    pub(crate) async fn control(&self) -> Result<Control<'_>> {
        if self.is_closed() {
            return Err(Error::Closed);
        }
        let mut guard = self.inner.control.lock().await;
        // `close` may have run while this waited for the lock.
        if self.is_closed() {
            return Err(Error::Closed);
        }
        if guard.is_none() {
            *guard = Some(self.open().await?);
        }
        Ok(Control {
            guard,
            target: &self.inner.target,
        })
    }

    /// A connection for a transfer: an idle one or a new one.
    pub(crate) async fn take_conn(&self) -> Result<Stream> {
        if self.is_closed() {
            return Err(Error::Closed);
        }
        let fresh = {
            let mut idle = self.inner.idle.lock().expect("idle");
            idle.retain(|(_, since)| since.lasts() < IDLE_FRESH);
            idle.pop()
        };
        match fresh {
            Some((s, _)) => Ok(s),
            None => self.open().await,
        }
    }

    /// Returns a transfer connection after a completed transfer.
    pub(crate) fn put_conn(&self, stream: Stream) {
        if self.is_closed() {
            return;
        }
        let mut idle = self.inner.idle.lock().expect("idle");
        if idle.len() < MAX_IDLE {
            idle.push((stream, Rest::now()));
        }
    }

    pub(crate) fn target(&self) -> &str {
        &self.inner.target
    }

    pub(crate) fn mlsd(&self) -> bool {
        self.inner.mlsd
    }

    pub(crate) fn mlst_proven(&self) -> bool {
        self.inner.mlst_proven.load(Ordering::Relaxed)
    }

    pub(crate) fn set_mlst_proven(&self) {
        self.inner.mlst_proven.store(true, Ordering::Relaxed);
    }

    pub(crate) fn no_rename(&self) -> bool {
        self.inner.no_rename.load(Ordering::Relaxed)
    }

    pub(crate) fn set_no_rename(&self) {
        self.inner.no_rename.store(true, Ordering::Relaxed);
    }

    pub(crate) fn no_replace(&self) -> bool {
        self.inner.no_replace.load(Ordering::Relaxed)
    }

    pub(crate) fn set_no_replace(&self) {
        self.inner.no_replace.store(true, Ordering::Relaxed);
    }

    pub(crate) fn plain_list(&self) -> bool {
        self.inner.plain_list.load(Ordering::Relaxed)
    }

    pub(crate) fn set_plain_list(&self) {
        self.inner.plain_list.store(true, Ordering::Relaxed);
    }
}

/// The locked control connection. An error that breaks the connection drops it (`check`), so the
/// next operation opens a new one.
pub(crate) struct Control<'a> {
    guard: MutexGuard<'a, Option<Stream>>,
    pub(crate) target: &'a str,
}

impl Control<'_> {
    pub(crate) fn stream(&mut self) -> &mut Stream {
        self.guard
            .as_mut()
            .expect("control connection present while locked")
    }

    /// Passes the result on, and drops the connection after an error that broke it.
    pub(crate) fn check<T>(&mut self, res: Result<T>) -> Result<T> {
        if let Err(e) = &res
            && e.breaks_connection()
        {
            *self.guard = None;
        }
        res
    }
}

async fn open_tcp(target: &str, addr: SocketAddr) -> Result<tokio::net::TcpStream> {
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| Error::Timeout(target.to_string()))?
        .map_err(|e| Error::Connect(format!("{target}: {e}")))?;
    let _ = tcp.set_nodelay(true);
    keep_alive(&tcp);
    Ok(tcp)
}

fn keep_alive(tcp: &tokio::net::TcpStream) {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE)
        .with_interval(TCP_KEEPALIVE / 3);
    let _ = socket2::SockRef::from(tcp).set_tcp_keepalive(&keepalive);
}

/// Asks for names in UTF-8 (some servers, e.g. IIS and FileZilla Server, send them only after
/// this). A refusal is ignored; a connection that broke is an error.
async fn utf8_on(target: &str, stream: &mut Stream) -> Result<()> {
    match timed(target, stream.opts("UTF8", Some("ON"))).await? {
        Err(e) if is_broken(&e) => Err(Error::Lost(target.to_string(), describe(&e))),
        _ => Ok(()),
    }
}

/// Reads the greeting of the server.
async fn greet(target: &str, tcp: tokio::net::TcpStream) -> Result<Stream> {
    timed(target, Stream::connect_with_stream(tcp))
        .await?
        .map(|s| s.passive_stream_builder(|addr| Box::pin(open_data(addr))))
        .map_err(|e| Error::Greeting(target.to_string(), describe(&e), code(&e)))
}

/// Names of the extensions of the server. A server without them may answer `FEAT` in one line
/// (RFC 2389), and then `Stream::feat` waits for a second one that never comes. With `211` among the
/// expected codes the library also stops at the first line, so the code is not expected here and the
/// whole reply arrives as an unexpected one. A refusal means no extensions.
async fn features(target: &str, stream: &mut Stream) -> Result<Vec<String>> {
    let reply = timed(target, stream.custom_command("FEAT", &[Status::CommandOk])).await?;
    match reply {
        Err(FtpError::UnexpectedResponse(r)) if r.status == Status::System => {
            Ok(String::from_utf8_lossy(&r.body)
                .lines()
                .filter(|l| !l.starts_with("211"))
                .filter_map(|l| l.split_whitespace().next())
                .map(str::to_string)
                .collect())
        }
        Err(e) if is_broken(&e) => Err(Error::Lost(target.to_string(), describe(&e))),
        _ => Ok(Vec::new()),
    }
}

/// Switches the control connection to TLS (`AUTH TLS`, `PBSZ 0`, `PROT P`). A refusal is an
/// error, never a silent fallback to plain FTP.
async fn secure(
    target: &str,
    stream: Stream,
    config: &Arc<suppaftp::tokio_rustls::rustls::ClientConfig>,
) -> Result<Stream> {
    // Every control connection gets its own store of TLS sessions: servers that require the data
    // connections to resume the TLS session of the control connection (vsftpd, libunftp) refuse a
    // session of another connection of the same program.
    let mut config = (**config).clone();
    config.resumption = suppaftp::tokio_rustls::rustls::client::Resumption::in_memory_sessions(16);
    let connector =
        AsyncRustlsConnector::from(suppaftp::tokio_rustls::TlsConnector::from(Arc::new(config)));
    // The server name only goes into SNI; the certificate is checked by its fingerprint.
    let host = target
        .rsplit_once(':')
        .map(|(h, _)| h.trim_start_matches('[').trim_end_matches(']'))
        .unwrap_or(target)
        .to_string();
    match timed(target, stream.into_secure(connector, &host)).await? {
        Ok(s) => Ok(s),
        Err(e @ FtpError::UnexpectedResponse(_))
            if matches!(code(&e), Some(500..=504 | 530 | 534 | 431)) =>
        {
            Err(Error::NoTls(target.to_string()))
        }
        Err(e @ FtpError::SecureError(_)) => Err(tls_error(&e)),
        Err(e) => Err(server("AUTH TLS", &e)),
    }
}

/// Logs in and prepares the connection for transfers: binary type and passive mode with the
/// address of the control connection (`EPSV` for IPv6), so the server cannot point the program at
/// another machine.
async fn login(target: &str, stream: &mut Stream, params: &Params, addr: SocketAddr) -> Result<()> {
    let user = if params.username.is_empty() {
        "anonymous"
    } else {
        params.username.as_str()
    };
    if user.chars().any(char::is_control) || params.password.chars().any(char::is_control) {
        return Err(Error::AuthFailed(
            target.to_string(),
            lang::pick(
                "the user name or the password has control characters",
                "nazwa użytkownika albo hasło ma znaki sterujące",
            )
            .into(),
            None,
        ));
    }
    // Not `Stream::login`: it does not say whether the server refused the user name or the password.
    let refused = |e: FtpError, password: bool| match code(&e) {
        Some(530) if password => Error::PasswordRejected(target.to_string(), describe(&e)),
        Some(c) => Error::AuthFailed(target.to_string(), describe(&e), Some(c)),
        None => server(lang::pick("login", "logowanie"), &e),
    };
    let command = format!("USER {user}");
    let expected = [Status::LoggedIn, Status::NeedPassword];
    let reply = timed(target, stream.custom_command(command, &expected))
        .await?
        .map_err(|e| refused(e, false))?;
    if reply.status == Status::NeedPassword {
        let command = Zeroizing::new(format!("PASS {}", params.password.as_str()));
        timed(
            target,
            stream.custom_command(command.as_str(), &[Status::LoggedIn]),
        )
        .await?
        .map_err(|e| refused(e, true))?;
    }
    timed(target, stream.transfer_type(FileType::Binary))
        .await?
        .map_err(|e| server("TYPE I", &e))?;
    if addr.is_ipv6() {
        stream.set_mode(Mode::ExtendedPassive);
    } else {
        stream.set_mode(Mode::Passive);
        stream.set_passive_nat_workaround(true);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// During sleep only the wall clock moves on Linux.
    #[test]
    fn a_connection_from_before_a_sleep_is_not_fresh() {
        let hour = Duration::from_secs(3600);
        let mut rest = Rest::now();
        assert!(rest.lasts() < IDLE_FRESH);
        rest.wall = SystemTime::now() - hour;
        assert!(rest.lasts() >= hour);
        // A clock set back does not hide the monotonic time and does not fail.
        rest.wall = SystemTime::now() + hour;
        assert!(rest.lasts() < IDLE_FRESH);
    }

    /// A server that drops an idle connection is ordinary; its message must not quote the library.
    #[test]
    fn a_connection_closed_by_the_server_is_said_in_words() {
        let raw = std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "peer closed connection without sending TLS close_notify: https://docs.rs/rustls",
        );
        let e = FtpError::ConnectionError(raw);
        assert_eq!(describe(&e), "the server closed the connection");
        assert_eq!(
            lang::with(lang::Lang::Pl, || describe(&e)),
            "serwer zamknął połączenie"
        );
    }
}
