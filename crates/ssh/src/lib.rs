//! SSH sessions: authentication (private key, agent, password), bastions (ProxyJump through
//! `direct-tcpip`), host key verification through an injected callback, a shell with a PTY, sending
//! files over SFTP.

use std::future::Future;
use std::io::ErrorKind;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use russh::client::{self, Handle};
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::AgentClient;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{AgentAuthError, ChannelMsg, ChannelOpenFailure, Disconnect, SendError, Signer};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

mod dial;
mod explicit_ec;
mod identities;
mod keys;
pub use dial::{DialError, connect_tcp};
use identities::AgentKey;
pub use keys::{
    KeyError, KeyInfo, MAX_KEY_TEXT, SecretKey, encrypted_key_info, import_key, parse_key,
    read_key_file,
};
mod fetch;
pub use fetch::{
    FetchError, FetchOutcome, FetchRead, FetchSource, MAX_FETCH_DEPTH, MAX_FETCH_ITEMS, OpenError,
    RemoteFile, Tree, TreeItem, TreeKind, fetch_to, local_name, path_taken,
    remove_partial_downloads, unique_path,
};
mod remote;
pub use remote::{Entry, EntryKind, Listing, MAX_ENTRIES};
mod manage;
pub use manage::{RemovalKind, RemovalPlan};
mod tunnel;
pub use tunnel::{Direct, MAX_TUNNEL_CONNECTIONS, Tunnel, TunnelLog};
mod forward;
mod link;
mod relay;
pub use forward::{
    ForwardSpec, ForwardState, Forwards, MAX_FORWARD_CONNECTIONS, MAX_FORWARDS,
    MAX_SOCKS_CONNECTIONS, SOCKS_HANDSHAKE,
};
mod sftp;
pub use sftp::{
    MAX_DIR_LEN, MAX_NAME_LEN, Sftp, Upload, remote_dir, server_text, temp_name, valid_file_name,
};

/// Limit of authentication attempts per hop (sshd disconnects after 6 by default).
pub const MAX_AUTH_ATTEMPTS: usize = 5;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The name has no address (`lookup`) or nothing answered under it. The text of the system stays
    /// out of the message (it comes in the language of the system); `log_text` has the kind and the
    /// code of the error.
    #[error("{}", connect_text(.target, *.lookup, .error))]
    Connect {
        target: String,
        lookup: bool,
        error: std::io::Error,
    },
    /// The server took the connection and ended it before the login: it has too many of them (all
    /// lines of a switch, `MaxStartups`), it blocks this address, or it is not an SSH server.
    #[error("{}", lang::tr!("{0} closed the connection before the login (too many connections at a time, this computer blocked by the server, or something other than SSH on this port)", "{0} zamyka połączenie przed logowaniem (za dużo połączeń naraz, ten komputer zablokowany przez serwer albo na tym porcie działa coś innego niż SSH)", .target))]
    HungUp { target: String, error: russh::Error },
    #[error("{}", lang::tr!("the SSH agent is unavailable: {0}", "agent SSH jest niedostępny: {0}", .0))]
    AgentUnavailable(String),
    #[error("{}", lang::tr!("the SSH agent has no keys", "agent SSH nie ma żadnych kluczy"))]
    NoIdentities,
    /// No method worked. The fields are for diagnosis (the log, the message): the user name, the
    /// methods the server accepts and the methods the program tried. Without passwords and keys.
    /// `password_possible`: the server accepts a password (with the "password" method or
    /// keyboard-interactive) or did not give a list of methods, so asking for a password makes
    /// sense. `key_possible`: the same for a key. `dropped`: the server dropped the connection
    /// during the attempts (e.g. a low `MaxAuthTries`). `tried_keys`: fingerprints of the keys the
    /// server did not take.
    #[error("{}", auth_failed_text(.user, .offered, .tried, *.dropped))]
    AuthFailed {
        user: String,
        offered: String,
        tried: String,
        password_possible: bool,
        key_possible: bool,
        dropped: bool,
        tried_keys: Vec<String>,
    },
    #[error("{}", lang::tr!("the host key of {0} was rejected", "klucz hosta {0} został odrzucony", .0))]
    HostKeyRejected(String),
    #[error("{}", lang::tr!("SSH protocol error: {0}", "błąd protokołu SSH: {0}", .0))]
    Protocol(String),
    /// The program and the server have no common algorithm. `what`: the kind of algorithm in the
    /// current language, `theirs`: the list of the server, `legacy`: the hop already had the legacy
    /// algorithms on, `legacy_helps`: the legacy algorithms contain something from the list of the
    /// server, so turning them on makes sense.
    #[error("{}", no_common_text(.target, .what, .theirs, *.legacy, *.legacy_helps))]
    NoCommonAlgorithm {
        target: String,
        what: &'static str,
        theirs: String,
        legacy: bool,
        legacy_helps: bool,
    },
    #[error("{}", lang::tr!("{0} does not respond (timed out)", "{0} nie odpowiada (przekroczono czas oczekiwania)", .0))]
    Timeout(String),
    #[error("{}", lang::tr!("the SSH agent did not respond (timed out waiting for confirmation)", "agent SSH nie odpowiedział (przekroczono czas oczekiwania na potwierdzenie)"))]
    AgentTimeout,
    #[error("{}", lang::tr!("the server does not offer SFTP (no sftp subsystem)", "serwer nie udostępnia SFTP (brak podsystemu sftp)"))]
    SftpUnavailable,
    #[error("{}", lang::tr!("the file {0} already exists", "plik {0} już istnieje", .0))]
    FileExists(String),
    /// A new folder or a new name that is already taken in the directory (`manage.rs`).
    #[error("{}", lang::tr!("the name {0} is already taken in this folder", "nazwa {0} jest już zajęta w tym katalogu", .0))]
    NameTaken(String),
    #[error("{}", lang::tr!("invalid file name (the characters / and \\, control characters and the names . and .. are not allowed)", "niepoprawna nazwa pliku (niedozwolone są znaki / i \\, znaki sterujące oraz nazwy . i ..)"))]
    InvalidFileName,
    #[error("{}", lang::tr!("the target directory {0} does not exist or is not a directory", "katalog docelowy {0} nie istnieje albo nie jest katalogiem", .0))]
    NotADirectory(String),
    #[error("{}", lang::tr!("SFTP: {0}", "SFTP: {0}", .0))]
    Sftp(String),
    #[error("{}", lang::tr!("the server is not reading terminal data (pending data exceeded the limit)", "serwer nie odbiera danych z terminala (zaległe dane przekroczyły limit)"))]
    WriteBacklog,
    /// The user did not answer a keyboard-interactive question of the server (cancelled the window
    /// or the time ran out). Asking for a password makes no sense then, so this is a separate
    /// error, not `AuthFailed`.
    #[error("{}", lang::tr!("login to {0} cancelled: no answer to the server's question", "logowanie do {0} przerwane: brak odpowiedzi na pytanie serwera", .0))]
    PromptCancelled(String),
    /// The bastion did not open the forwarded connection to the target (forwarding refused by the
    /// server, e.g. `AllowTcpForwarding no`, or the target unreachable from the bastion).
    #[error("{}", forward_text(.bastion, .target, .reason))]
    Forward {
        bastion: String,
        target: String,
        /// What the bastion gave as the reason, if it answered at all.
        reason: Option<ChannelOpenFailure>,
    },
    /// Logging in to a bastion failed. Separate from the same error of the target, for which the
    /// program can ask the user for a password.
    #[error("{}", bastion_text(.host, .error))]
    Bastion { host: String, error: Box<Error> },
    /// The local end of a tunnel could not be opened.
    #[error("{}", lang::tr!("cannot open the local end of the tunnel: {0}", "nie można otworzyć lokalnego końca tunelu: {0}", .0))]
    Tunnel(String),
}

impl From<russh::Error> for Error {
    fn from(e: russh::Error) -> Self {
        Error::Protocol(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

fn connect_text(target: &str, lookup: bool, error: &std::io::Error) -> String {
    use std::io::ErrorKind as Kind;
    if lookup {
        return lang::tr!(
            "cannot find the address of {target} (check the host name, the DNS server and the VPN)",
            "nie można ustalić adresu {target} (sprawdź nazwę hosta, serwer DNS i VPN)"
        );
    }
    match error.kind() {
        Kind::ConnectionRefused => lang::tr!(
            "{target} refused the connection (nothing listens on this port or a firewall blocks it)",
            "{target} odrzuca połączenie (nic nie nasłuchuje na tym porcie albo blokuje je zapora)"
        ),
        Kind::HostUnreachable | Kind::NetworkUnreachable | Kind::NetworkDown => lang::tr!(
            "no route to {target} (check the network and the VPN)",
            "brak trasy do {target} (sprawdź sieć i VPN)"
        ),
        _ => lang::tr!(
            "cannot connect to {target}",
            "nie można połączyć z {target}"
        ),
    }
}

fn forward_text(bastion: &str, target: &str, reason: &Option<ChannelOpenFailure>) -> String {
    match reason {
        Some(ChannelOpenFailure::AdministrativelyProhibited) => lang::tr!(
            "the bastion {bastion} does not allow a connection to {target} (port forwarding is turned off or limited on it)",
            "bastion {bastion} nie pozwala na połączenie z {target} (przekierowanie portów jest na nim wyłączone albo ograniczone)"
        ),
        Some(ChannelOpenFailure::ConnectFailed) => lang::tr!(
            "the bastion {bastion} could not connect to {target}",
            "bastion {bastion} nie mógł połączyć się z {target}"
        ),
        _ => lang::tr!(
            "the bastion {bastion} did not open a connection to {target} (port forwarding refused or the host unreachable from the bastion)",
            "bastion {bastion} nie otworzył połączenia z {target} (przekierowanie portów odrzucone albo host nieosiągalny z bastionu)"
        ),
    }
}

fn bastion_text(host: &str, error: &Error) -> String {
    if error.password_may_help() {
        // The text of an agent error may end with a full stop of its own.
        let error = error.to_string();
        let error = error.trim_end_matches('.');
        lang::tr!(
            "bastion {host}: {error}. The program asks for a password only for the target host, so check the login data saved with the bastion",
            "bastion {host}: {error}. Program pyta o hasło tylko dla hosta docelowego, więc sprawdź dane logowania zapisane przy bastionie"
        )
    } else {
        format!("bastion {host}: {error}")
    }
}

/// Error of a refused `direct-tcpip` channel.
fn forward_refused(bastion: String, target: String, e: russh::Error) -> Error {
    Error::Forward {
        bastion,
        target,
        reason: match e {
            russh::Error::ChannelOpenFailure(reason) => Some(reason),
            _ => None,
        },
    }
}

fn shell_closed_text() -> String {
    lang::pick(
        "the shell channel is closed",
        "kanał powłoki jest zamknięty",
    )
    .into()
}

fn auth_failed_text(user: &str, offered: &str, tried: &str, dropped: bool) -> String {
    if tried.is_empty() {
        lang::tr!(
            "authentication failed: the server accepts only {offered}, and there is no matching method for user {user}",
            "uwierzytelnianie nie powiodło się: serwer przyjmuje tylko {offered}, a dla użytkownika {user} nie ma pasującej metody"
        )
    } else if dropped {
        lang::tr!(
            "authentication failed: the server dropped the connection after failed attempts (user {user}; the server accepts: {offered}; tried: {tried})",
            "uwierzytelnianie nie powiodło się: serwer zerwał połączenie po nieudanych próbach (użytkownik {user}; serwer przyjmuje: {offered}; próbowano: {tried})"
        )
    } else {
        lang::tr!(
            "authentication failed (user {user}; the server accepts: {offered}; tried: {tried})",
            "uwierzytelnianie nie powiodło się (użytkownik {user}; serwer przyjmuje: {offered}; próbowano: {tried})"
        )
    }
}

fn no_common_text(
    target: &str,
    what: &str,
    theirs: &str,
    legacy: bool,
    legacy_helps: bool,
) -> String {
    if legacy_helps {
        lang::tr!(
            "the server {target} offers only legacy algorithms ({what}: {theirs}). Turn on \"Legacy SSH algorithms\" in the settings of this host and connect again",
            "serwer {target} oferuje tylko starsze algorytmy ({what}: {theirs}). Włącz opcję \"Starsze algorytmy SSH\" w ustawieniach tego hosta i połącz ponownie"
        )
    } else if legacy {
        lang::tr!(
            "no common algorithm with {target}, also among the legacy ones ({what}; the server offers: {theirs})",
            "brak wspólnego algorytmu z {target} także wśród starszych ({what}; serwer oferuje: {theirs})"
        )
    } else {
        lang::tr!(
            "no common algorithm with {target} ({what}; the server offers: {theirs})",
            "brak wspólnego algorytmu z {target} ({what}; serwer oferuje: {theirs})"
        )
    }
}

/// Turns the `russh` error about no common algorithm into a message with a hint. The hint about the
/// legacy algorithms appears only when the hop does not have them and they contain an algorithm
/// from the list of the server (for host keys and compression both lists are the same).
fn no_common(
    target: String,
    legacy: bool,
    kind: &russh::AlgorithmKind,
    theirs: &[String],
) -> Error {
    let ours = legacy_preferred();
    let (what, in_legacy) = match kind {
        russh::AlgorithmKind::Kex => (
            lang::pick("key exchange", "wymiana kluczy"),
            any_common(&ours.kex, theirs),
        ),
        russh::AlgorithmKind::Cipher => (
            lang::pick("cipher", "szyfr"),
            any_common(&ours.cipher, theirs),
        ),
        russh::AlgorithmKind::Mac => (
            lang::pick("MAC", "kod uwierzytelniający MAC"),
            any_common(&ours.mac, theirs),
        ),
        russh::AlgorithmKind::Key => (lang::pick("host key", "klucz hosta"), false),
        russh::AlgorithmKind::Compression => (lang::pick("compression", "kompresja"), false),
    };
    Error::NoCommonAlgorithm {
        target,
        what,
        theirs: algorithm_list(theirs),
        legacy,
        legacy_helps: !legacy && in_legacy,
    }
}

/// Longest algorithm name, and most names, quoted from the list of the server in a message.
const MAX_ALGORITHM_NAME: usize = 64;
const MAX_ALGORITHMS: usize = 32;

/// The list of the server for a message and the diagnostic log: only printable ASCII names up to
/// `MAX_ALGORITHM_NAME` bytes (algorithm names are ASCII, RFC 4251, 6), at most `MAX_ALGORITHMS` of
/// them. The rest is counted, so a server cannot put arbitrary text into the message or make it
/// endless.
fn algorithm_list(theirs: &[String]) -> String {
    let valid = |n: &&String| {
        !n.is_empty() && n.len() <= MAX_ALGORITHM_NAME && n.bytes().all(|b| b.is_ascii_graphic())
    };
    let shown: Vec<&str> = theirs
        .iter()
        .filter(valid)
        .take(MAX_ALGORITHMS)
        .map(String::as_str)
        .collect();
    let mut out = shown.join(", ");
    let rest = theirs.len() - shown.len();
    if rest > 0 {
        if !out.is_empty() {
            out.push_str(", ");
        }
        out.push_str(&lang::tr!("{rest} more", "{rest} innych"));
    }
    out
}

/// Whether any name from `ours` is on the list of the server.
fn any_common<N: AsRef<str>>(ours: &[N], theirs: &[String]) -> bool {
    ours.iter()
        .any(|o| theirs.iter().any(|t| t.as_str() == o.as_ref()))
}

impl Error {
    /// Whether a password given when connecting can help (the frontend then asks for a password for
    /// one session): the agent is unavailable or empty, or no method worked and the server accepts
    /// a password. A server without password and keyboard-interactive (e.g. keys only) does not get
    /// a question whose answer would not be sent anyway.
    pub fn password_may_help(&self) -> bool {
        match self {
            Error::AgentUnavailable(_) | Error::NoIdentities => true,
            Error::AuthFailed {
                password_possible, ..
            } => *password_possible,
            _ => false,
        }
    }

    /// The message for the diagnostic log: with the kind and the code of the system error behind a
    /// failed connection, without the text of the system (its language varies).
    pub fn log_text(&self) -> String {
        let cause = match self {
            Error::Bastion { host, error } => {
                return format!("bastion {host}: {}", error.log_text());
            }
            Error::Connect { error, .. } => match error.raw_os_error() {
                Some(code) => format!("{:?}, os error {code}", error.kind()),
                None => format!("{:?}", error.kind()),
            },
            Error::HungUp { error, .. } => match error {
                russh::Error::IO(io) => format!("{:?}", io.kind()),
                other => format!("{other:?}"),
            },
            Error::Forward {
                reason: Some(reason),
                ..
            } => format!("{reason:?}"),
            _ => return self.to_string(),
        };
        format!("{self} [{cause}]")
    }
}

/// Names of the methods from the list of the server, e.g. "password, publickey"; an empty list
/// gives "unknown".
fn method_names(methods: &russh::MethodSet) -> String {
    if methods.is_empty() {
        return lang::pick("unknown", "nieznane").into();
    }
    methods
        .iter()
        .map(<&'static str>::from)
        .collect::<Vec<_>>()
        .join(", ")
}

#[derive(Clone)]
pub enum Auth {
    /// Agent from `SSH_AUTH_SOCK` (Unix) or the default agent of the system (Windows).
    Agent,
    /// The same agent, with the key of this fingerprint tried before its other keys: the key the
    /// user chose for the host. An agent with many keys would otherwise use up the attempts first.
    AgentFirst(String),
    /// Agent under the given path of a socket (Unix) or of a named pipe (Windows).
    AgentSocket(std::path::PathBuf),
    Password(Arc<Zeroizing<String>>),
    /// Private key (decrypted before `Session::connect`, so the key passphrase does not count
    /// towards the time limit).
    Key {
        key: SecretKey,
        origin: KeyOrigin,
    },
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Auth::Agent => f.write_str("Auth::Agent"),
            Auth::AgentFirst(key) => write!(f, "Auth::AgentFirst({key})"),
            Auth::AgentSocket(p) => write!(f, "Auth::AgentSocket({})", p.display()),
            Auth::Password(_) => f.write_str("Auth::Password(***)"),
            Auth::Key { origin, .. } => write!(f, "Auth::Key({origin:?}, ***)"),
        }
    }
}

impl Auth {
    fn is_agent(&self) -> bool {
        matches!(
            self,
            Auth::Agent | Auth::AgentFirst(_) | Auth::AgentSocket(_)
        )
    }
}

/// Where an `Auth::Key` key comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyOrigin {
    /// From the hosts file.
    Stored,
    /// From a path exactly as the user gave it (for the log).
    File(String),
}

/// One hop of the chain (a bastion or the target).
#[derive(Debug, Clone)]
pub struct Hop {
    pub host: String,
    pub port: u16,
    pub username: String,
    /// Methods in the order of the attempts.
    pub methods: Vec<Auth>,
    /// Allows legacy algorithms for servers that do not know the new ones (see `legacy_preferred`).
    pub legacy: bool,
    /// Interval of the keepalive packets (`keepalive@openssh.com`); `None` turns the keepalive off.
    pub keepalive: Option<Duration>,
}

/// Default keepalive interval (consistent with `Settings::ssh_keepalive_secs`).
pub const DEFAULT_KEEPALIVE: Duration = Duration::from_secs(30);

/// Longest command after login (in characters).
pub const MAX_LOGIN_COMMAND: usize = 1024;

/// Whether a command after login is valid: from 1 to `MAX_LOGIN_COMMAND` characters, without
/// control characters other than the tab.
pub fn valid_login_command(cmd: &str) -> bool {
    let n = cmd.chars().count();
    (1..=MAX_LOGIN_COMMAND).contains(&n) && !cmd.chars().any(|c| c.is_control() && c != '\t')
}

/// Method that worked on a given hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthUsed {
    StoredKey(KeyInfo),
    KeyFile {
        path: String,
        info: KeyInfo,
    },
    Agent(KeyInfo),
    Password,
    /// Answers of the user to the questions of the server (keyboard-interactive), e.g. a one-time
    /// code. In a chained login (a key or a password, then questions) this is the last of the
    /// methods.
    Interactive,
    /// The server let the user in without authentication (the "none" method).
    None,
}

/// Information about the host key shown at the trust decision.
#[derive(Debug, Clone)]
pub struct HostKeyInfo {
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    /// Fingerprint in the `SHA256:...` format.
    pub fingerprint: String,
    /// Index of the hop on the list given to `connect`: one address may stand for two servers, one
    /// of them behind the other.
    pub hop: usize,
}

/// Decision about trusting a key: `true` = continue.
pub type HostKeyVerifier =
    Arc<dyn Fn(HostKeyInfo) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// One field of a keyboard-interactive question of the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KbdField {
    /// Text of the field from the server (untrusted, cut to `MAX_KBD_TEXT` characters).
    pub prompt: String,
    /// `false`: the answer is secret (a password, a code) and should not be visible while it is
    /// typed.
    pub echo: bool,
}

/// A keyboard-interactive question of the server to which the program does not know the answer
/// (e.g. a one-time code after the password or after the key). The texts come from the server and
/// are untrusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KbdQuestion {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub name: String,
    pub instructions: String,
    /// From 1 to `MAX_KBD_FIELDS` fields.
    pub fields: Vec<KbdField>,
}

/// Answers of the user to a question of the server, one per field and in the order of the fields;
/// `None` when the user cancelled. The waiting time does not count towards the connection limit
/// (the separate limit `KBD_USER_TIMEOUT`).
pub type KbdResponder = Arc<
    dyn Fn(KbdQuestion) -> Pin<Box<dyn Future<Output = Option<Vec<Zeroizing<String>>>> + Send>>
        + Send
        + Sync,
>;

/// Maximum number of fields in one question of the server; a question with more ends the attempt.
pub const MAX_KBD_FIELDS: usize = 8;
/// Maximum number of questions to the user in one keyboard-interactive attempt (the server cannot
/// ask without end).
pub const MAX_KBD_QUESTIONS: usize = 3;
/// Longest text from the server (a name, an instruction, a field) passed to a question, in
/// characters.
pub const MAX_KBD_TEXT: usize = 512;
/// Longest wait for the answer of the user to a question of the server.
pub const KBD_USER_TIMEOUT: Duration = Duration::from_secs(120);

struct Client {
    host: String,
    port: u16,
    /// Index on the list of hops.
    hop: usize,
    verifier: HostKeyVerifier,
    rejected: Option<oneshot::Sender<()>>,
    /// Set for the time the user is asked about trust: that time does not count towards the
    /// connection limit.
    asking: Arc<AtomicBool>,
    /// Remote forwards (`ssh -R`) asked of this hop; only the target gets them, the bastions have
    /// an empty list, so a bastion cannot reach a local target.
    remote: Arc<forward::RemoteForwards>,
}

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let pk = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.key_data(),
            PublicKeyOrCertificate::Certificate(c) => c.public_key(),
        };
        let info = HostKeyInfo {
            host: self.host.clone(),
            port: self.port,
            algorithm: pk.algorithm().to_string(),
            fingerprint: pk.fingerprint(HashAlg::Sha256).to_string(),
            hop: self.hop,
        };
        self.asking.store(true, Ordering::Relaxed);
        let ok = (self.verifier)(info).await;
        self.asking.store(false, Ordering::Relaxed);
        if !ok && let Some(tx) = self.rejected.take() {
            let _ = tx.send(());
        }
        Ok(ok)
    }

    // We reject the channels opened by the server, except `forwarded-tcpip` for a remote forward
    // the program asked for (`forward.rs`, with a limit of connections): the program does not ask
    // for X11 or the agent, and the default russh methods accept every such channel and keep it
    // until the end of the connection (without a limit on their number), so a hostile server could
    // take any amount of memory with them. Dropping `reply` sends CHANNEL_OPEN_FAILURE
    // (AdministrativelyProhibited); an explicit `reject` does the same, but more clearly.

    async fn server_channel_open_session(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        refuse(reply).await;
        Ok(())
    }

    async fn server_channel_open_direct_tcpip(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        refuse(reply).await;
        Ok(())
    }

    async fn server_channel_open_direct_streamlocal(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _socket_path: &str,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        refuse(reply).await;
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        refuse(reply).await;
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        self.remote
            .open(channel, connected_address, connected_port, reply)
            .await;
        Ok(())
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _socket_path: &str,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        refuse(reply).await;
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        refuse(reply).await;
        Ok(())
    }
}

/// Rejects a channel opened by the server (see `impl client::Handler for Client`).
async fn refuse(reply: client::ChannelOpenHandle) {
    reply
        .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
        .await;
}

/// Terminal type reported to the server (the `TERM` variable) when the host does not set its own.
pub const DEFAULT_TERM: &str = "xterm-256color";

/// Whether the name of a terminal type is valid: from 1 to 64 ASCII characters made of letters,
/// digits and `-`, `_`, `.` and `+` (this is what the names in the terminfo database look like,
/// e.g. `vt100`, `aixterm`, `xterm-256color`).
pub fn valid_term(term: &str) -> bool {
    (1..=64).contains(&term.len())
        && term
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
}

/// Key exchange: the default `russh` list with ECDH on the NIST curves added (`ecdh-sha2-nistp256`,
/// `-nistp384`, `-nistp521`), in the same place as in OpenSSH, that is right after `curve25519`.
/// Some servers (network devices, systems in FIPS mode) offer only these. They are not weak
/// algorithms, so they do not need the legacy algorithms option; a server that knows `curve25519`
/// will still choose `curve25519`.
fn kex_order() -> Vec<russh::kex::Name> {
    let mut kex = russh::Preferred::DEFAULT.kex.to_vec();
    let ecdh = [
        russh::kex::ECDH_SHA2_NISTP256,
        russh::kex::ECDH_SHA2_NISTP384,
        russh::kex::ECDH_SHA2_NISTP521,
    ];
    let at = kex
        .iter()
        .rposition(|k| *k == russh::kex::CURVE25519 || *k == russh::kex::CURVE25519_PRE_RFC_8731)
        .map_or(0, |i| i + 1);
    kex.splice(at..at, ecdh);
    kex
}

/// Algorithms for ordinary connections: the `russh` defaults with the key exchange from
/// `kex_order`.
fn modern_preferred() -> russh::Preferred {
    russh::Preferred {
        kex: kex_order().into(),
        ..russh::Preferred::DEFAULT
    }
}

/// Algorithms for old servers (e.g. AIX with an old OpenSSH): the ordinary set, and after it key
/// exchange based on SHA-1, CBC ciphers and `hmac-sha1`. The legacy ones are at the end of the
/// list, so a server that knows the new ones will still choose them. These algorithms are weaker,
/// which is why they have to be turned on for a host.
fn legacy_preferred() -> russh::Preferred {
    let default = russh::Preferred::DEFAULT;
    let mut kex = kex_order();
    kex.extend([
        russh::kex::DH_G14_SHA1,
        russh::kex::DH_GEX_SHA1,
        russh::kex::DH_G1_SHA1,
    ]);
    let mut cipher = default.cipher.to_vec();
    cipher.extend([
        russh::cipher::AES_256_CBC,
        russh::cipher::AES_192_CBC,
        russh::cipher::AES_128_CBC,
    ]);
    let mut mac = default.mac.to_vec();
    mac.extend([russh::mac::HMAC_SHA1_ETM, russh::mac::HMAC_SHA1]);
    russh::Preferred {
        kex: kex.into(),
        cipher: cipher.into(),
        mac: mac.into(),
        ..default
    }
}

/// Whether the key exchange negotiates the DH group with the server (group-exchange, RFC 4419).
fn is_gex(kex: &russh::kex::Name) -> bool {
    *kex == russh::kex::DH_GEX_SHA256 || *kex == russh::kex::DH_GEX_SHA1
}

/// Algorithms of a hop. `gex: false` removes group-exchange from the key exchange: this is the
/// second attempt for a server with which that exchange failed (see
/// `Session::connect_with_timeout`).
fn preferred(legacy: bool, gex: bool) -> russh::Preferred {
    let mut preferred = if legacy {
        legacy_preferred()
    } else {
        modern_preferred()
    };
    if !gex {
        let kex: Vec<russh::kex::Name> = preferred
            .kex
            .iter()
            .copied()
            .filter(|k| !is_gex(k))
            .collect();
        preferred.kex = kex.into();
    }
    preferred
}

/// Range of the DH group in group-exchange for the legacy algorithms: from 2048 bits (the least
/// that `russh` and OpenSSH allow) instead of the default 3072, with a preferred size of 3072
/// instead of 8192. Old devices have at most 2048-bit groups in this exchange, and 8192 bits would
/// take them a few dozen seconds to compute.
fn legacy_gex() -> client::GexParams {
    client::GexParams::new(2048, 3072, 8192).unwrap_or_default()
}

/// Keepalives without an answer after which the connection is broken.
const KEEPALIVE_MAX: u32 = 3;

fn config(legacy: bool, gex: bool, keepalive: Option<Duration>) -> Arc<client::Config> {
    Arc::new(client::Config {
        nodelay: true,
        keepalive_interval: keepalive,
        keepalive_max: KEEPALIVE_MAX as usize,
        preferred: preferred(legacy, gex),
        gex: if legacy {
            legacy_gex()
        } else {
            client::GexParams::default()
        },
        ..Default::default()
    })
}

/// Servers (`route`) with which group-exchange failed in this run of the program. Further
/// connections skip this exchange right away, without a wasted first attempt (a retry after a
/// password question too).
static GEX_FAILED: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// The way to the last of `hops`: private addresses repeat, so behind another bastion the same
/// address is another server.
fn route(hops: &[Hop]) -> String {
    hops.iter()
        .map(|h| format!("{}:{}", h.host, h.port))
        .collect::<Vec<_>>()
        .join(" -> ")
}

fn gex_failed(route: &str) -> bool {
    GEX_FAILED
        .lock()
        .map(|set| set.contains(route))
        .unwrap_or(false)
}

fn remember_gex_failed(route: &str) {
    if let Ok(mut set) = GEX_FAILED.lock() {
        set.insert(route.to_owned());
    }
}

type DynAgent = AgentClient<Box<dyn russh::keys::agent::client::AgentStream + Send + Unpin>>;

async fn agent(socket: Option<&std::path::Path>) -> Result<DynAgent> {
    #[cfg(unix)]
    let a = match socket {
        Some(path) => AgentClient::connect_uds(path).await.map(|a| a.dynamic()),
        None => AgentClient::connect_env().await.map(|a| a.dynamic()),
    };
    #[cfg(windows)]
    let a = match socket {
        Some(path) => AgentClient::connect_named_pipe(path)
            .await
            .map(|a| a.dynamic()),
        None => match AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent").await {
            Ok(a) => Ok(a.dynamic()),
            Err(_) => AgentClient::connect_pageant().await.map(|a| a.dynamic()),
        },
    };
    a.map_err(|e| Error::AgentUnavailable(e.to_string()))
}

/// Description of an error of reading from the agent. A connection closed without an answer (from
/// the library as a bare "early eof") gets a clear description: on Windows this is how an attempt
/// ends when the OpenSSH agent service is not running and the fallback connection to Pageant has
/// nobody to talk to.
fn agent_error_text(e: &russh::keys::Error) -> String {
    match e {
        russh::keys::Error::IO(io) if io.kind() == std::io::ErrorKind::UnexpectedEof => {
            lang::pick(
                "the agent did not respond and closed the connection (on Windows this usually means that neither the OpenSSH agent service nor Pageant is running)",
                "agent nie odpowiedział i zamknął połączenie (w Windows zwykle znaczy to, że nie działa ani usługa agenta OpenSSH, ani Pageant)",
            )
            .into()
        }
        other => other.to_string(),
    }
}

/// Longest wait for the agent to take the binding to the connection; it does not ask the user.
const AGENT_BIND: Duration = Duration::from_secs(5);

/// Agent that knows which server it signs for. OpenSSH keeps back the keys limited to certain
/// destinations (`ssh-add -h`) until it gets this. An agent without the extension refuses it, which
/// changes nothing; one that breaks the conversation gets a new connection.
async fn bound_agent<H: client::Handler>(
    handle: &Handle<H>,
    socket: Option<&std::path::Path>,
) -> Result<DynAgent> {
    let mut client = agent(socket).await?;
    let Some(binding) = handle.agent_session_binding() else {
        return Ok(client);
    };
    let bound = tokio::time::timeout(AGENT_BIND, client.bind_session(binding, false)).await;
    match bound {
        Ok(Ok(()) | Err(russh::keys::Error::AgentFailure)) => Ok(client),
        _ => agent(socket).await,
    }
}

/// Longest wait for the list of the keys in `agent_has_key`.
const AGENT_LIST: Duration = Duration::from_secs(10);

/// Whether the default agent has the key with this fingerprint. `false` also when the agent is not
/// there or does not answer soon.
pub async fn agent_has_key(fingerprint: &str) -> bool {
    let listing = async {
        let (_, keys, _) = identities::list(agent(None).await.ok()?).await.ok()?;
        Some(keys.iter().any(
            |k| matches!(k, AgentKey::Key(k) if KeyInfo::of_public(k).fingerprint == fingerprint),
        ))
    };
    matches!(
        tokio::time::timeout(AGENT_LIST, listing).await,
        Ok(Some(true))
    )
}

/// Longest wait for an answer of the agent that may need an action of the user: unlocking the
/// agent, confirming the use of a key (`ssh-add -c`, 1Password, KeePassXC) or touching a security
/// key.
pub const AGENT_USER_TIMEOUT: Duration = Duration::from_secs(120);

/// Waits for an answer of the agent that may need an action of the user. For that time it sets
/// `asking`, so it does not count towards the connection limit (just like the question about
/// trusting a host key); the separate limit `AGENT_USER_TIMEOUT` protects against an agent that
/// does not answer at all.
async fn agent_reply<F: Future>(asking: &AtomicBool, f: F) -> Option<F::Output> {
    asking.store(true, Ordering::Relaxed);
    let out = tokio::time::timeout(AGENT_USER_TIMEOUT, f).await.ok();
    asking.store(false, Ordering::Relaxed);
    out
}

#[derive(Debug, thiserror::Error)]
enum SignError {
    #[error(transparent)]
    Agent(#[from] AgentAuthError),
    #[error(transparent)]
    Send(#[from] SendError),
    #[error("{}", lang::tr!("the SSH agent did not respond", "agent SSH nie odpowiedział"))]
    Timeout,
}

/// Signing through the agent with the connection limit paused for the time of the signature (see
/// `agent_reply`).
struct UserSigner<'a> {
    agent: &'a mut DynAgent,
    asking: &'a AtomicBool,
}

impl Signer for UserSigner<'_> {
    type Error = SignError;

    async fn auth_sign(
        &mut self,
        key: &AgentIdentity,
        hash_alg: Option<HashAlg>,
        to_sign: Vec<u8>,
    ) -> std::result::Result<Vec<u8>, SignError> {
        let signing = self.agent.auth_sign(key, hash_alg, to_sign);
        match agent_reply(self.asking, signing).await {
            Some(signed) => Ok(signed?),
            None => Err(SignError::Timeout),
        }
    }
}

/// Hash algorithm for RSA keys, determined at most once per hop (it waits up to 1 s for
/// `server-sig-algs`).
async fn rsa_hash<H: client::Handler>(
    handle: &Handle<H>,
    cache: &mut Option<Option<HashAlg>>,
    legacy: bool,
) -> Result<Option<HashAlg>> {
    if let Some(h) = cache {
        return Ok(*h);
    }
    let h = match handle.best_supported_rsa_hash().await? {
        // The server announced rsa-sha2-*.
        Some(Some(h)) => Some(h),
        // The server knows only ssh-rsa.
        Some(None) => None,
        // No server-sig-algs: rsa-sha2-512, because OpenSSH >= 8.8 rejects ssh-rsa. An old server
        // (the legacy algorithms mode) does not have this extension and knows only ssh-rsa.
        None if legacy => None,
        None => Some(HashAlg::Sha512),
    };
    *cache = Some(h);
    Ok(h)
}

/// State of the attempts on one hop.
struct Attempts {
    /// Attempts used (every signature with a key and every password).
    used: usize,
    rsa: Option<Option<HashAlg>>,
    /// Fingerprints of the keys tried so far without success. The agent often has the same key as
    /// the hosts file or a key file, and trying it again would only use up the attempts.
    keys: Vec<String>,
    /// Hop in the legacy algorithms mode.
    legacy: bool,
    /// Keys the agent did not sign with: the user refused, or the security key is not plugged in.
    unsigned: Vec<KeyInfo>,
    /// The server dropped the connection during the attempts. OpenSSH with a low `MaxAuthTries`
    /// disconnects after a few rejected keys; this is a failed authentication too, not a protocol
    /// error.
    dropped: bool,
    /// The saved password, when the connection was dropped before its turn. A password that was
    /// sent never lands here: sending a wrong one twice would lock an account twice as fast.
    password_left: Option<Auth>,
}

/// Whether a russh error means a dropped connection (the event loop finished its work or the server
/// disconnected).
fn connection_lost(e: &russh::Error) -> bool {
    matches!(
        e,
        russh::Error::Disconnect
            | russh::Error::HUP
            | russh::Error::SendError
            | russh::Error::RecvError
            | russh::Error::IO(_)
    )
}

/// Whether the server dropped the connection instead of answering an attempt. `russh` reports it as
/// a failure with an empty list of methods. The end of its task may show a moment later, hence the
/// short wait; an answering server always gives a list in a failure, so the wait is rare.
async fn hung_up<H: client::Handler>(handle: &Handle<H>, remaining: &russh::MethodSet) -> bool {
    remaining.is_empty() && closes_now(handle).await
}

/// Whether the connection is closed or closes within 0.1 s.
async fn closes_now<H: client::Handler>(handle: &Handle<H>) -> bool {
    for _ in 0..10 {
        if handle.is_closed() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

/// Result of the attempts with the agent.
enum AgentOutcome {
    Success(KeyInfo),
    /// The server accepted the key, but still demands one of the given methods.
    Partial(russh::MethodSet),
    /// No key worked or the server dropped the connection (`att.dropped`).
    Rejected,
}

/// The keys of the agent to try: without those `tried` already, with the key `first` in front of the
/// others, at most `budget`.
fn agent_order(
    mut keys: Vec<AgentKey>,
    tried: &[String],
    first: Option<&str>,
    budget: usize,
) -> Vec<AgentKey> {
    let fingerprint = |key: &AgentKey| match key {
        AgentKey::Key(k) => Some(KeyInfo::of_public(k).fingerprint),
        AgentKey::Cert(_) => None,
    };
    keys.retain(|key| fingerprint(key).is_none_or(|f| !tried.contains(&f)));
    // Stable: the other keys stay in their order.
    keys.sort_by_key(|key| first.is_none() || fingerprint(key).as_deref() != first);
    keys.truncate(budget);
    keys
}

/// Tries the keys of the agent, at most `budget` times: ordinary keys first, then certificates
/// (certificates at the end, so that they do not take attempts away from keys that worked before);
/// the key of `Auth::AgentFirst` before all of them. A key the agent refuses to sign with does not end
/// the attempts: the next one may work.
async fn try_agent<H: client::Handler>(
    handle: &mut Handle<H>,
    username: &str,
    method: &Auth,
    asking: &AtomicBool,
    budget: usize,
    att: &mut Attempts,
) -> Result<AgentOutcome> {
    let (socket, first) = match method {
        Auth::AgentSocket(path) => (Some(path.as_path()), None),
        Auth::AgentFirst(key) => (None, Some(key)),
        _ => (None, None),
    };
    let first = first.map(String::as_str);
    let agent = bound_agent(handle, socket).await?;
    // A locked agent may ask the user to unlock it when the keys are listed.
    let (mut agent, keys, unknown) = agent_reply(asking, identities::list(agent))
        .await
        .ok_or(Error::AgentTimeout)?
        .map_err(|e| Error::AgentUnavailable(agent_error_text(&e)))?;
    if keys.is_empty() {
        return Err(match unknown {
            0 => Error::NoIdentities,
            _ => Error::AgentUnavailable(
                lang::pick(
                    "it has only keys of types the program does not support",
                    "ma tylko klucze typów, których program nie obsługuje",
                )
                .into(),
            ),
        });
    }
    let mut signer = UserSigner {
        agent: &mut agent,
        asking,
    };
    let keys = agent_order(keys, &att.keys, first, budget);
    for key in keys {
        let rsa = match &key {
            AgentKey::Key(k) => k.algorithm().is_rsa(),
            AgentKey::Cert(c) => c.algorithm().is_rsa(),
        };
        let hash = if rsa {
            rsa_hash(handle, &mut att.rsa, att.legacy).await?
        } else {
            None
        };
        att.used += 1;
        let certificate = matches!(key, AgentKey::Cert(_));
        let user = username.to_owned();
        let (info, res) = match key {
            AgentKey::Key(k) => (
                KeyInfo::of_public(&k),
                handle
                    .authenticate_publickey_with(user, k, hash, &mut signer)
                    .await,
            ),
            AgentKey::Cert(c) => (
                KeyInfo::of_certificate(&c),
                handle
                    .authenticate_certificate_with(user, *c, hash, &mut signer)
                    .await,
            ),
        };
        let res = match res {
            Ok(res) => res,
            Err(SignError::Timeout) => return Err(Error::AgentTimeout),
            // The event loop of the connection no longer runs: the server disconnected during the
            // attempts.
            Err(SignError::Send(_) | SignError::Agent(AgentAuthError::Send(_))) => {
                att.dropped = true;
                return Ok(AgentOutcome::Rejected);
            }
            Err(SignError::Agent(AgentAuthError::Key(e))) => {
                att.unsigned.push(info);
                // An agent that is gone will not sign with another key either.
                if matches!(e, russh::keys::Error::IO(_)) {
                    break;
                }
                continue;
            }
        };
        match res {
            russh::client::AuthResult::Success => return Ok(AgentOutcome::Success(info)),
            // Further keys make no sense any more: the server waits for the next method.
            russh::client::AuthResult::Failure {
                remaining_methods,
                partial_success: true,
            } => return Ok(AgentOutcome::Partial(remaining_methods)),
            russh::client::AuthResult::Failure {
                remaining_methods, ..
            } => {
                if hung_up(handle, &remaining_methods).await {
                    att.dropped = true;
                    break;
                }
                if !certificate {
                    att.keys.push(info.fingerprint);
                }
            }
        }
    }
    Ok(AgentOutcome::Rejected)
}

/// Maximum number of keyboard-interactive rounds in one attempt (servers with PAM sometimes send
/// empty rounds before the actual password question and after it, and after the password there may
/// be a question about a code).
const KBD_ROUNDS: usize = 8;

/// Result of a keyboard-interactive attempt.
enum KbdOutcome {
    Success,
    Failure,
    /// The server accepted the answers, but still demands one of the given methods.
    Partial(russh::MethodSet),
}

/// Why a keyboard-interactive attempt did not run to the end.
enum KbdError {
    Russh(russh::Error),
    /// The user did not answer a question of the server.
    Cancelled,
}

impl From<russh::Error> for KbdError {
    fn from(e: russh::Error) -> Self {
        KbdError::Russh(e)
    }
}

/// Asking the user for answers for the server (see `KbdResponder`).
struct KbdAsk<'a> {
    responder: &'a KbdResponder,
    asking: &'a AtomicBool,
    hop: &'a Hop,
}

impl KbdAsk<'_> {
    /// The answers of the user, one per field; `None` when there are none. The time of the answer
    /// does not count towards the connection limit (like the question about the host key); a
    /// separate limit protects against a window that nobody answers.
    async fn answers(&self, question: KbdQuestion) -> Option<Vec<Zeroizing<String>>> {
        let fields = question.fields.len();
        self.asking.store(true, Ordering::Relaxed);
        let reply = tokio::time::timeout(KBD_USER_TIMEOUT, (self.responder)(question)).await;
        self.asking.store(false, Ordering::Relaxed);
        reply.ok().flatten().filter(|a| a.len() == fields)
    }
}

/// Text from the server cut to `MAX_KBD_TEXT` characters.
fn clip(text: &str) -> String {
    text.chars().take(MAX_KBD_TEXT).collect()
}

/// What to do with a keyboard-interactive round.
#[derive(Debug, PartialEq, Eq)]
enum KbdRound {
    /// A round without fields: an empty answer.
    Empty,
    /// One hidden field and the password has not been used yet: the password is the answer.
    Password,
    /// A question to which the program does not know the answer: it asks the user.
    Ask,
}

fn kbd_round(prompts: &[russh::client::Prompt], password_left: bool) -> KbdRound {
    match prompts {
        [] => KbdRound::Empty,
        [p] if !p.echo && password_left => KbdRound::Password,
        _ => KbdRound::Ask,
    }
}

/// Login with the keyboard-interactive method. `password` (for servers that do not accept the
/// "password" method, common in network devices) is the answer only once and only to a round with
/// one hidden field; rounds without fields are answered with an empty list. Every other question
/// (e.g. a one-time code) goes to the user through `ask`, and without `ask` it ends the attempt
/// with a failure, because we do not know the answer to it.
async fn try_keyboard_interactive<H: client::Handler>(
    handle: &mut Handle<H>,
    username: &str,
    password: Option<&str>,
    ask: Option<&KbdAsk<'_>>,
) -> std::result::Result<KbdOutcome, KbdError> {
    use russh::client::KeyboardInteractiveAuthResponse as Kbd;
    let mut res = handle
        .authenticate_keyboard_interactive_start(username.to_owned(), None)
        .await?;
    let mut password = password;
    let mut asked = 0;
    for _ in 0..KBD_ROUNDS {
        let answers = match res {
            Kbd::Success => return Ok(KbdOutcome::Success),
            Kbd::Failure {
                remaining_methods,
                partial_success: true,
            } => return Ok(KbdOutcome::Partial(remaining_methods)),
            Kbd::Failure { .. } => return Ok(KbdOutcome::Failure),
            Kbd::InfoRequest {
                name,
                instructions,
                prompts,
            } => match kbd_round(&prompts, password.is_some()) {
                KbdRound::Empty => Vec::new(),
                KbdRound::Password => vec![password.take().unwrap_or_default().to_owned()],
                KbdRound::Ask => {
                    let Some(ask) = ask else {
                        return Ok(KbdOutcome::Failure);
                    };
                    if asked >= MAX_KBD_QUESTIONS || prompts.len() > MAX_KBD_FIELDS {
                        return Ok(KbdOutcome::Failure);
                    }
                    asked += 1;
                    let question = KbdQuestion {
                        host: ask.hop.host.clone(),
                        port: ask.hop.port,
                        username: username.to_owned(),
                        name: clip(&name),
                        instructions: clip(&instructions),
                        fields: prompts
                            .iter()
                            .map(|p| KbdField {
                                prompt: clip(&p.prompt),
                                echo: p.echo,
                            })
                            .collect(),
                    };
                    match ask.answers(question).await {
                        Some(answers) => answers.iter().map(|a| a.as_str().to_owned()).collect(),
                        None => return Err(KbdError::Cancelled),
                    }
                }
            },
        };
        res = handle
            .authenticate_keyboard_interactive_respond(answers)
            .await?;
    }
    Ok(match res {
        Kbd::Success => KbdOutcome::Success,
        Kbd::Failure {
            remaining_methods,
            partial_success: true,
        } => KbdOutcome::Partial(remaining_methods),
        _ => KbdOutcome::Failure,
    })
}

/// Tries the methods of a hop in turn, at most `MAX_AUTH_ATTEMPTS` attempts. The agent is left with
/// one attempt for every other method, so that an agent with many keys does not use up the limit
/// before the key or the password (a server with a lower limit may still drop the connection first,
/// see `Session::connect_inner`). An unavailable agent (or an agent without keys) is skipped when
/// another method is on the list; as the only method it reports its error.
///
/// Chained login: when the server accepts a method but demands the next one (partial success, e.g.
/// `AuthenticationMethods publickey,keyboard-interactive` in OpenSSH), further attempts follow the
/// new list of the server, also with a method skipped before because the server did not accept it
/// then (`password,publickey`). Keyboard-interactive questions to which the program does not know the
/// answer (a one-time code), and a password the server wants next and that is not saved, go to the
/// user through `responder`; without it such a login fails as before.
async fn authenticate<H: client::Handler>(
    handle: &mut Handle<H>,
    hop: &Hop,
    asking: &AtomicBool,
    responder: Option<&KbdResponder>,
    notes: &mut Vec<String>,
) -> (Result<AuthUsed>, Option<Auth>) {
    let mut att = Attempts {
        used: 0,
        rsa: None,
        keys: Vec::new(),
        legacy: hop.legacy,
        unsigned: Vec::new(),
        dropped: false,
        password_left: None,
    };
    let result = try_methods(handle, hop, asking, responder, &mut att).await;
    for key in &att.unsigned {
        notes.push(format!(
            "{}:{}: the SSH agent did not sign with the key {} {}",
            hop.host, hop.port, key.algorithm, key.fingerprint
        ));
    }
    (result, att.password_left)
}

async fn try_methods<H: client::Handler>(
    handle: &mut Handle<H>,
    hop: &Hop,
    asking: &AtomicBool,
    responder: Option<&KbdResponder>,
    att: &mut Attempts,
) -> Result<AuthUsed> {
    use russh::MethodKind;
    use russh::client::AuthResult;
    if hop.methods.is_empty() {
        return Err(Error::Protocol(
            lang::pick("no authentication methods", "brak metod uwierzytelniania").into(),
        ));
    }
    // First we ask the server which methods it accepts (a "none" request, like OpenSSH) and skip
    // the others. Network devices often accept the password alone and disconnect after just a few
    // failed attempts, so keys from the agent sent before the password used up the limit before the
    // password arrived. An empty list (the server did not give it) means: we try everything as
    // before.
    let target = || format!("{}:{}", hop.host, hop.port);
    let mut offered = match handle.authenticate_none(hop.username.clone()).await {
        Ok(AuthResult::Success) => return Ok(AuthUsed::None),
        Ok(AuthResult::Failure {
            remaining_methods, ..
        }) => remaining_methods,
        Err(error) if connection_lost(&error) => {
            return Err(Error::HungUp {
                target: target(),
                error,
            });
        }
        Err(e) => return Err(e.into()),
    };
    let allows = |offered: &russh::MethodSet, kind: MethodKind| {
        offered.is_empty() || offered.contains(&kind)
    };
    let ask = responder.map(|responder| KbdAsk {
        responder,
        asking,
        hop,
    });
    let mut tried: Vec<String> = Vec::new();
    let mut skipped: Option<Error> = None;
    // The user has already answered, in this attempt, questions of the server asked without a
    // password.
    let mut questioned = false;
    // The server accepted one method and wants more: the password alone would not let in.
    let mut chained = false;
    let mut left: Vec<&Auth> = hop.methods.iter().collect();
    while att.used < MAX_AUTH_ATTEMPTS && !att.dropped {
        // The first of the methods not tried yet that the server accepts now. The password goes
        // with the "password" method, and when the server does not accept it, through
        // keyboard-interactive.
        let next = left.iter().position(|method| match method {
            Auth::Password(_) => {
                allows(&offered, MethodKind::Password)
                    || allows(&offered, MethodKind::KeyboardInteractive)
            }
            _ => allows(&offered, MethodKind::PublicKey),
        });
        let Some(next) = next else {
            break;
        };
        // Some servers answer the last attempt they allow and hang up only then. The password must
        // not go into such a connection: nobody could tell whether the server has judged it.
        if att.used > 1 && matches!(left[next], Auth::Password(_)) && closes_now(handle).await {
            att.dropped = true;
            break;
        }
        let method = left.remove(next);
        // List of the methods of the server after a partial success of this method.
        let mut partial: Option<russh::MethodSet> = None;
        match method {
            Auth::Password(p) => {
                tried.push(lang::pick("password", "hasło").into());
                att.used += 1;
                if allows(&offered, MethodKind::Password) {
                    match handle
                        .authenticate_password(hop.username.clone(), p.as_str())
                        .await
                    {
                        Ok(AuthResult::Success) => return Ok(AuthUsed::Password),
                        Ok(AuthResult::Failure {
                            remaining_methods,
                            partial_success: true,
                        }) => partial = Some(remaining_methods),
                        Ok(AuthResult::Failure {
                            remaining_methods, ..
                        }) => att.dropped = hung_up(handle, &remaining_methods).await,
                        Err(e) if connection_lost(&e) => att.dropped = true,
                        Err(e) => return Err(e.into()),
                    }
                } else {
                    let kbd = try_keyboard_interactive(
                        handle,
                        &hop.username,
                        Some(p.as_str()),
                        ask.as_ref(),
                    )
                    .await;
                    match kbd {
                        Ok(KbdOutcome::Success) => return Ok(AuthUsed::Password),
                        Ok(KbdOutcome::Partial(remaining)) => partial = Some(remaining),
                        Ok(KbdOutcome::Failure) => {}
                        Err(KbdError::Cancelled) => return Err(Error::PromptCancelled(target())),
                        Err(KbdError::Russh(e)) if connection_lost(&e) => att.dropped = true,
                        Err(KbdError::Russh(e)) => return Err(e.into()),
                    }
                }
            }
            Auth::Key { key, origin } => {
                let name = match origin {
                    KeyOrigin::Stored => {
                        lang::pick("key from the hosts file", "klucz z pliku z hostami")
                    }
                    KeyOrigin::File(_) => lang::pick("key file", "plik klucza"),
                };
                tried.push(name.into());
                let hash = if key.0.algorithm().is_rsa() {
                    rsa_hash(handle, &mut att.rsa, att.legacy).await?
                } else {
                    None
                };
                att.used += 1;
                att.keys.push(key.info().fingerprint);
                let signed = PrivateKeyWithHashAlg::new(key.0.clone(), hash);
                match handle
                    .authenticate_publickey(hop.username.clone(), signed)
                    .await
                {
                    Ok(AuthResult::Success) => {
                        let info = key.info();
                        return Ok(match origin {
                            KeyOrigin::Stored => AuthUsed::StoredKey(info),
                            KeyOrigin::File(path) => AuthUsed::KeyFile {
                                path: path.clone(),
                                info,
                            },
                        });
                    }
                    Ok(AuthResult::Failure {
                        remaining_methods,
                        partial_success: true,
                    }) => partial = Some(remaining_methods),
                    Ok(AuthResult::Failure {
                        remaining_methods, ..
                    }) => att.dropped = hung_up(handle, &remaining_methods).await,
                    Err(e) if connection_lost(&e) => att.dropped = true,
                    Err(e) => return Err(e.into()),
                }
            }
            Auth::Agent | Auth::AgentFirst(_) | Auth::AgentSocket(_) => {
                let others = left.iter().filter(|m| !m.is_agent()).count();
                let budget = MAX_AUTH_ATTEMPTS
                    .saturating_sub(att.used)
                    .saturating_sub(others);
                if budget == 0 {
                    continue;
                }
                match try_agent(handle, &hop.username, method, asking, budget, att).await {
                    Ok(AgentOutcome::Success(info)) => return Ok(AuthUsed::Agent(info)),
                    Ok(AgentOutcome::Partial(remaining)) => {
                        tried.push(lang::pick("SSH agent", "agent SSH").into());
                        partial = Some(remaining);
                    }
                    Ok(AgentOutcome::Rejected) => tried.push(match att.unsigned.len() {
                        0 => lang::pick("SSH agent", "agent SSH").into(),
                        n => lang::tr!(
                            "SSH agent (refused to sign, keys: {n})",
                            "agent SSH (odmowa podpisu, klucze: {n})"
                        ),
                    }),
                    Err(e @ (Error::AgentUnavailable(_) | Error::NoIdentities))
                        if hop.methods.len() > 1 =>
                    {
                        skipped = Some(e);
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        let Some(remaining) = partial else {
            continue;
        };
        // Partial success: the server demands another method. The later methods from the list
        // follow its new list, and keyboard-interactive questions go straight to the user. The
        // saved password is not the answer here: after a key the server usually asks for a one-time
        // code, also in a hidden field.
        chained = true;
        offered = remaining;
        let Some(asker) = ask.as_ref() else {
            continue;
        };
        if questioned || att.dropped || att.used >= MAX_AUTH_ATTEMPTS {
            continue;
        }
        if !offered.contains(&MethodKind::KeyboardInteractive) {
            // A password given before connecting replaces the other methods, so one that the server
            // wants after a key can only be asked for here.
            if !offered.contains(&MethodKind::Password)
                || hop.methods.iter().any(|m| matches!(m, Auth::Password(_)))
            {
                continue;
            }
            questioned = true;
            tried.push(lang::pick("password", "hasło").into());
            att.used += 1;
            let question = KbdQuestion {
                host: hop.host.clone(),
                port: hop.port,
                username: hop.username.clone(),
                name: String::new(),
                instructions: String::new(),
                fields: vec![KbdField {
                    prompt: lang::pick("Password:", "Hasło:").into(),
                    echo: false,
                }],
            };
            let Some(answers) = asker.answers(question).await else {
                return Err(Error::PromptCancelled(target()));
            };
            match handle
                .authenticate_password(hop.username.clone(), answers[0].as_str())
                .await
            {
                Ok(AuthResult::Success) => return Ok(AuthUsed::Interactive),
                Ok(AuthResult::Failure {
                    remaining_methods,
                    partial_success: true,
                }) => offered = remaining_methods,
                Ok(AuthResult::Failure {
                    remaining_methods, ..
                }) => att.dropped = hung_up(handle, &remaining_methods).await,
                Err(e) if connection_lost(&e) => att.dropped = true,
                Err(e) => return Err(e.into()),
            }
            continue;
        }
        questioned = true;
        tried.push(lang::pick("server questions", "pytania serwera").into());
        att.used += 1;
        match try_keyboard_interactive(handle, &hop.username, None, ask.as_ref()).await {
            Ok(KbdOutcome::Success) => return Ok(AuthUsed::Interactive),
            Ok(KbdOutcome::Partial(remaining)) => offered = remaining,
            Ok(KbdOutcome::Failure) => {}
            Err(KbdError::Cancelled) => return Err(Error::PromptCancelled(target())),
            Err(KbdError::Russh(e)) if connection_lost(&e) => att.dropped = true,
            Err(KbdError::Russh(e)) => return Err(e.into()),
        }
    }
    if att.dropped
        && !chained
        && (allows(&offered, MethodKind::Password)
            || allows(&offered, MethodKind::KeyboardInteractive))
    {
        att.password_left = left
            .iter()
            .find(|m| matches!(m, Auth::Password(_)))
            .map(|m| (*m).clone());
    }
    // The server accepts a password only through keyboard-interactive, and there is no password on
    // the list of methods: instead of asking for a password "blindly", we show the user the
    // questions of the server (password, code).
    let has_password = hop.methods.iter().any(|m| matches!(m, Auth::Password(_)));
    if ask.is_some()
        && !questioned
        && !has_password
        && !att.dropped
        && att.used < MAX_AUTH_ATTEMPTS
        && offered.contains(&MethodKind::KeyboardInteractive)
        && !offered.contains(&MethodKind::Password)
    {
        questioned = true;
        tried.push(lang::pick("server questions", "pytania serwera").into());
        att.used += 1;
        match try_keyboard_interactive(handle, &hop.username, None, ask.as_ref()).await {
            Ok(KbdOutcome::Success) => return Ok(AuthUsed::Interactive),
            Ok(KbdOutcome::Partial(remaining)) => offered = remaining,
            Ok(KbdOutcome::Failure) => {}
            Err(KbdError::Cancelled) => return Err(Error::PromptCancelled(target())),
            Err(KbdError::Russh(e)) if connection_lost(&e) => att.dropped = true,
            Err(KbdError::Russh(e)) => return Err(e.into()),
        }
    }
    // No attempt took place, because the only methods are unavailable agents: their error is
    // clearer than a general "authentication failed".
    match skipped {
        Some(e) if att.used == 0 && hop.methods.iter().all(Auth::is_agent) => Err(e),
        _ => {
            tried.dedup();
            // After questions of the server that the user has already answered, asking for a
            // password adds nothing: a new connection will ask the same questions.
            let password_possible = !questioned
                && (allows(&offered, MethodKind::Password)
                    || allows(&offered, MethodKind::KeyboardInteractive));
            Err(Error::AuthFailed {
                user: hop.username.clone(),
                offered: method_names(&offered),
                tried: tried.join(", "),
                password_possible,
                key_possible: allows(&offered, MethodKind::PublicKey),
                dropped: att.dropped,
                tried_keys: att.keys.clone(),
            })
        }
    }
}

/// Events from the shell.
#[derive(Debug)]
pub enum ShellEvent {
    Data(Vec<u8>),
    /// Exit code of the shell; at most once per session.
    Exit(u32),
    Closed,
}

/// Connected session. It holds the handles of all hops, so that the tunnel lives together with it.
/// The handles are shared with the port forwards of the session (`forward.rs`), which open their
/// channels from tasks of their own.
pub struct Session {
    handles: Arc<Vec<Handle<Client>>>,
    /// Remote forwards asked of the target (the last hop).
    remote: Arc<forward::RemoteForwards>,
    auth_used: Vec<AuthUsed>,
    /// Time limit from `connect_with_timeout`; it also applies when the shell is opened.
    limit: Duration,
    /// Address of the target ("host:port") for messages.
    target: String,
    /// Notes from connecting for the log (e.g. a skipped key exchange), without secrets.
    notes: Vec<String>,
}

/// Result of one attempt to set up a connection to a hop (before authentication).
enum Dialed {
    /// The hold keeps the connection open while the hop is being authenticated: dropped with an
    /// abandoned attempt, it ends the connection.
    Connected(Handle<Client>, link::Hold),
    /// `russh` aborted the key exchange with the general `KexInit` error. The most common cause
    /// with old devices: in group-exchange the server gave a DH group smaller than allowed.
    KexFailed,
}

/// What connecting one hop needs.
struct Way<'a> {
    /// Handles of the hops before it.
    connected: &'a [Handle<Client>],
    /// The hops up to this one.
    hops: &'a [Hop],
    verifier: &'a HostKeyVerifier,
    asking: &'a Arc<AtomicBool>,
    remote: &'a Arc<forward::RemoteForwards>,
    limit: Duration,
}

/// Sets up a connection to the last of the hops: directly or through a `direct-tcpip` channel of the
/// hop before it. `gex: false` skips group-exchange in the key exchange.
async fn dial(way: &Way<'_>, gex: bool) -> Result<Dialed> {
    let &Way {
        connected,
        hops,
        verifier,
        asking,
        remote,
        limit,
    } = way;
    let hop = hops.last().expect("at least one hop");
    let (rej_tx, rej_rx) = oneshot::channel();
    let handler = Client {
        host: hop.host.clone(),
        port: hop.port,
        hop: connected.len(),
        verifier: verifier.clone(),
        rejected: Some(rej_tx),
        asking: asking.clone(),
        remote: remote.clone(),
    };
    let target = format!("{}:{}", hop.host, hop.port);
    let cfg = config(hop.legacy, gex, hop.keepalive);
    let connecting = async {
        match connected.last() {
            None => {
                let tcp = connect_tcp(&hop.host, hop.port)
                    .await
                    .map_err(|e| match e {
                        DialError::Lookup(error) => Error::Connect {
                            target: hop.host.clone(),
                            lookup: true,
                            error,
                        },
                        DialError::Connect(error) if error.kind() == ErrorKind::TimedOut => {
                            Error::Timeout(target.clone())
                        }
                        DialError::Connect(error) => Error::Connect {
                            target: target.clone(),
                            lookup: false,
                            error,
                        },
                    })?;
                let _ = tcp.set_nodelay(true);
                // As long as `keepalive_max` unanswered keepalives; without keepalive the user wants
                // the session to outlast a silent network.
                let stall = hop.keepalive.map(|k| k * (KEEPALIVE_MAX + 1));
                let (tcp, hold) = link::Link::new(tcp, stall);
                Ok::<_, Error>((client::connect_stream(cfg, tcp, handler).await, hold))
            }
            Some(prev) => {
                let ch = prev
                    .channel_open_direct_tcpip(hop.host.clone(), hop.port as u32, "127.0.0.1", 0)
                    .await
                    .map_err(|e| {
                        let bastion = &hops[connected.len() - 1];
                        let bastion = format!("{}:{}", bastion.host, bastion.port);
                        forward_refused(bastion, target.clone(), e)
                    })?;
                let (ch, hold) = link::Link::new(ch.into_stream(), None);
                Ok((client::connect_stream(cfg, ch, handler).await, hold))
            }
        }
    };
    let (connected, hold) = within(connecting, limit, asking)
        .await
        .ok_or_else(|| Error::Timeout(target.clone()))??;
    let e = match connected {
        Ok(handle) => return Ok(Dialed::Connected(handle, hold)),
        Err(e) => e,
    };
    if rej_rx.await.is_ok() {
        return Err(Error::HostKeyRejected(target));
    }
    match e {
        russh::Error::KexInit => Ok(Dialed::KexFailed),
        // The TCP connection was there already (its own errors come from `connecting`).
        error if connection_lost(&error) => Err(Error::HungUp { target, error }),
        russh::Error::NoCommonAlgo { kind, theirs, .. } => {
            Err(no_common(target, hop.legacy, &kind, &theirs))
        }
        russh::Error::PacketSize(len) if is_text(len) => Err(plain_text(&target)),
        other => Err(other.into()),
    }
}

/// Whether the length of a packet is really four characters of text: a server that refuses with a
/// line of text after its greeting gives a "packet" of over 500 million bytes.
fn is_text(len: usize) -> bool {
    u32::try_from(len).is_ok_and(|len| {
        len.to_be_bytes()
            .iter()
            .all(|b| matches!(b, b' '..=b'~' | b'\r' | b'\n' | b'\t'))
    })
}

fn plain_text(target: &str) -> Error {
    Error::Protocol(lang::tr!(
        "{target} answered with plain text instead of starting the encryption, so it probably refused the connection (e.g. all its sessions are taken or this address is blocked)",
        "{target} odpowiada zwykłym tekstem zamiast rozpocząć szyfrowanie, więc prawdopodobnie odmawia połączenia (np. wszystkie sesje są zajęte albo ten adres jest zablokowany)"
    ))
}

/// Sets up a connection to the last of the hops, ready for the login.
///
/// Group-exchange fails on old devices that give in it a DH group smaller than allowed (`russh` then
/// reports only "Key exchange init failed"), and the program prefers this exchange to the fixed
/// SHA-1 groups. So after such an error we connect a second time without it: the list stays in the
/// same order, only without group-exchange, that is the server gets the best fixed group it knows.
/// The error arises before the host key is checked, so the trust question does not appear twice.
async fn reach(way: &Way<'_>, notes: &mut Vec<String>) -> Result<(Handle<Client>, link::Hold)> {
    let hop = way.hops.last().expect("at least one hop");
    let target = format!("{}:{}", hop.host, hop.port);
    let route = route(way.hops);
    let skip_gex = gex_failed(&route);
    match dial(way, !skip_gex).await? {
        Dialed::Connected(handle, hold) => {
            if skip_gex {
                notes.push(format!(
                    "{target}: skipped group-exchange key exchange (it failed on the previous connection)"
                ));
            }
            Ok((handle, hold))
        }
        Dialed::KexFailed if skip_gex => Err(kex_failed(&target)),
        Dialed::KexFailed => match dial(way, false).await {
            Ok(Dialed::Connected(handle, hold)) => {
                remember_gex_failed(&route);
                notes.push(format!(
                    "{target}: group-exchange key exchange failed (the server gave a DH group that is too small or aborted it), connected with a fixed DH group"
                ));
                Ok((handle, hold))
            }
            // Without group-exchange there is no common key exchange any more, or the fixed group
            // fails too: the first error is the real cause.
            Ok(Dialed::KexFailed) | Err(Error::NoCommonAlgorithm { .. }) => {
                Err(kex_failed(&target))
            }
            Err(e) => Err(e),
        },
    }
}

/// `authenticate` within the time limit. Next to the result it gives the saved password when the
/// server dropped the connection before the password was sent.
async fn log_in(
    handle: &mut Handle<Client>,
    hop: &Hop,
    asking: &AtomicBool,
    responder: Option<&KbdResponder>,
    limit: Duration,
    notes: &mut Vec<String>,
) -> (Result<AuthUsed>, Option<Auth>) {
    let authenticating = authenticate(handle, hop, asking, responder, notes);
    within(authenticating, limit, asking)
        .await
        .unwrap_or_else(|| {
            let target = format!("{}:{}", hop.host, hop.port);
            (Err(Error::Timeout(target)), None)
        })
}

/// A verifier that does not ask again about a key accepted during the same connecting: a hop may be
/// reached twice (see `Session::connect_inner`), and "for this connection only" covers both.
fn asked_once(verifier: HostKeyVerifier) -> HostKeyVerifier {
    let accepted = Arc::new(std::sync::Mutex::new(Vec::new()));
    Arc::new(move |info| {
        let (asking, accepted) = (verifier.clone(), accepted.clone());
        Box::pin(async move {
            let key = (info.hop, info.algorithm.clone(), info.fingerprint.clone());
            if accepted.lock().expect("accepted keys").contains(&key) {
                return true;
            }
            let ok = asking(info).await;
            if ok {
                accepted.lock().expect("accepted keys").push(key);
            }
            ok
        })
    })
}

/// Key exchange error that skipping group-exchange did not rescue.
fn kex_failed(target: &str) -> Error {
    Error::Protocol(lang::tr!(
        "key exchange with {target} failed ({})",
        "wymiana kluczy z {target} nie powiodła się ({})",
        russh::Error::KexInit
    ))
}

/// Command for the shell writer. Data and a resize go through one queue, so a resize does not
/// overtake the data sent before it.
enum ShellCmd {
    Write(Vec<u8>),
    Resize(u32, u32),
}

impl ShellCmd {
    /// Cost of a command in the queue: the data bytes and a fixed overhead of the entry, so that
    /// many small writes (e.g. answers of the terminal to queries of the server) count fairly.
    fn cost(&self) -> usize {
        QUEUED_COST
            + match self {
                ShellCmd::Write(d) => d.len(),
                ShellCmd::Resize(..) => 0,
            }
    }
}

/// Maximum number of bytes (with the `QUEUED_COST` overhead per command) waiting in the queue of
/// the shell writer. A server that does not open the channel window stops the writer, and xterm
/// answers terminal queries (DSR, DA) by itself: without a limit a hostile server would fill the
/// queue without end.
pub const MAX_WRITE_BACKLOG: usize = 8 * 1024 * 1024;
/// Overhead of one command in the writer queue.
const QUEUED_COST: usize = 64;

/// Counter of the bytes in the queue of the shell writer.
#[derive(Default)]
struct Backlog {
    bytes: std::sync::atomic::AtomicUsize,
    /// Whether the overflow has already been reported (`ShellHandle::first_backlog_report`).
    reported: AtomicBool,
}

impl Backlog {
    /// Reserves room for `cost` bytes. A single write to an empty queue always passes (a large
    /// paste), further ones only within `MAX_WRITE_BACKLOG`. A resize (`force`) always passes, but
    /// it counts.
    fn reserve(&self, cost: usize, force: bool) -> bool {
        let prev = self.bytes.fetch_add(cost, Ordering::Relaxed);
        if force || prev == 0 || prev + cost <= MAX_WRITE_BACKLOG {
            return true;
        }
        self.release(cost);
        false
    }

    fn release(&self, cost: usize) {
        self.bytes.fetch_sub(cost, Ordering::Relaxed);
    }
}

/// Handle for sending data and resizing the window. `write` and `resize` only put a command into
/// the queue (the order of the calls = the order in the channel); a single writer task sends them,
/// and it ends after all handles are dropped, after a write error or after the channel is closed.
/// The queue has the limit `MAX_WRITE_BACKLOG`; above it `write` returns `Error::WriteBacklog`.
#[derive(Clone)]
pub struct ShellHandle {
    writer: Arc<russh::ChannelWriteHalf<client::Msg>>,
    queue: mpsc::UnboundedSender<ShellCmd>,
    backlog: Arc<Backlog>,
    /// Reason why the writer stopped; once it is set, further writes return an error.
    failed: Arc<std::sync::OnceLock<String>>,
    /// End signal for the writer (the shell was closed or the channel ended); it also wakes a
    /// writer blocked on a zero channel window, which would not return by itself.
    stop: Arc<tokio::sync::Notify>,
}

impl ShellHandle {
    fn enqueue(&self, cmd: ShellCmd) -> Result<()> {
        if let Some(why) = self.failed.get() {
            return Err(Error::Protocol(why.clone()));
        }
        let cost = cmd.cost();
        if !self
            .backlog
            .reserve(cost, matches!(cmd, ShellCmd::Resize(..)))
        {
            return Err(Error::WriteBacklog);
        }
        self.queue.send(cmd).map_err(|_| {
            self.backlog.release(cost);
            Error::Protocol(shell_closed_text())
        })
    }

    /// `true` only on the first call in this session: an overflow of the write queue
    /// (`Error::WriteBacklog`) goes to the log once, not at every key.
    pub fn first_backlog_report(&self) -> bool {
        !self.backlog.reported.swap(true, Ordering::Relaxed)
    }

    /// Queues bytes to send; does not wait for the network. An error means the channel is already
    /// dead.
    pub fn write(&self, data: Vec<u8>) -> Result<()> {
        self.enqueue(ShellCmd::Write(data))
    }

    /// Queues `line` with the Enter key after it (like `write`): "\r" as in the terminal, which a
    /// Unix PTY turns into "\n". A Windows console and some network devices do not run a line that
    /// ends with "\n". An invalid command (`valid_login_command`) gives an error and sends nothing.
    pub fn send_line(&self, line: &str) -> Result<()> {
        if !valid_login_command(line) {
            return Err(Error::Protocol(
                lang::pick(
                    "invalid command after login",
                    "niepoprawne polecenie po zalogowaniu",
                )
                .into(),
            ));
        }
        let mut data = line.as_bytes().to_vec();
        data.push(b'\r');
        self.write(data)
    }

    pub fn resize(&self, cols: u32, rows: u32) -> Result<()> {
        self.enqueue(ShellCmd::Resize(cols, rows))
    }

    pub async fn close(&self) -> Result<()> {
        let _ = self.failed.set(shell_closed_text());
        // `notify_one` remembers the signal, so the writer will see it also when it is not waiting
        // yet.
        self.stop.notify_one();
        self.writer.close().await.map_err(Into::into)
    }
}

/// Writer task: sends the commands from the queue in turn, until an error or the end of the queue.
async fn run_writer(
    writer: Arc<russh::ChannelWriteHalf<client::Msg>>,
    mut queue: mpsc::UnboundedReceiver<ShellCmd>,
    backlog: Arc<Backlog>,
    failed: Arc<std::sync::OnceLock<String>>,
    stop: Arc<tokio::sync::Notify>,
) {
    while let Some(cmd) = queue.recv().await {
        if failed.get().is_some() {
            return;
        }
        // A command frees its room in the queue only after it is sent (until then it takes memory).
        let cost = cmd.cost();
        let send = async {
            match cmd {
                ShellCmd::Write(data) => writer.data_bytes(data).await,
                ShellCmd::Resize(cols, rows) => writer.window_change(cols, rows, 0, 0).await,
            }
        };
        let res = tokio::select! {
            biased;
            _ = stop.notified() => return,
            res = send => res,
        };
        backlog.release(cost);
        if let Err(e) = res {
            let _ = failed.set(lang::tr!(
                "writing to the shell failed: {e}",
                "zapis do powłoki nie powiódł się: {e}"
            ));
            return;
        }
    }
}

/// Default time limit for connecting to and authenticating on one hop, and also for opening the
/// shell.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Time limit for disconnecting one hop (`Session::disconnect`).
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Waits for `f`, but at most `limit` of time during which `paused` was false (the time the user is
/// asked about trust is not counted). `None` means the limit was exceeded.
async fn within<F: Future>(f: F, limit: Duration, paused: &AtomicBool) -> Option<F::Output> {
    const TICK: Duration = Duration::from_millis(250);
    tokio::pin!(f);
    let mut waited = Duration::ZERO;
    loop {
        tokio::select! {
            out = &mut f => return Some(out),
            _ = tokio::time::sleep(TICK) => {
                if !paused.load(Ordering::Relaxed) {
                    waited += TICK;
                    if waited >= limit {
                        return None;
                    }
                }
            }
        }
    }
}

impl Session {
    /// Connects through the successive hops; the last element of `hops` is the target.
    pub async fn connect(hops: &[Hop], verifier: HostKeyVerifier) -> Result<Self> {
        Self::connect_with_timeout(hops, verifier, CONNECT_TIMEOUT).await
    }

    /// Like `connect`, but keyboard-interactive questions of the server to which the program does
    /// not know the answer (e.g. a one-time code) go to the user through `responder`.
    pub async fn connect_interactive(
        hops: &[Hop],
        verifier: HostKeyVerifier,
        responder: KbdResponder,
    ) -> Result<Self> {
        Self::connect_inner(hops, verifier, Some(responder), CONNECT_TIMEOUT).await
    }

    /// Like `connect`, with its own time limit per hop. A server that accepts the TCP connection
    /// and stays silent ends with the `Timeout` error instead of an endless "Connecting...".
    pub async fn connect_with_timeout(
        hops: &[Hop],
        verifier: HostKeyVerifier,
        limit: Duration,
    ) -> Result<Self> {
        Self::connect_inner(hops, verifier, None, limit).await
    }

    async fn connect_inner(
        hops: &[Hop],
        verifier: HostKeyVerifier,
        responder: Option<KbdResponder>,
        limit: Duration,
    ) -> Result<Self> {
        let verifier = asked_once(verifier);
        let mut handles: Vec<Handle<Client>> = Vec::new();
        let mut auth_used = Vec::new();
        let mut notes = Vec::new();
        let target_remote = Arc::new(forward::RemoteForwards::default());
        for (i, hop) in hops.iter().enumerate() {
            let asking = Arc::new(AtomicBool::new(false));
            let remote = if i + 1 == hops.len() {
                target_remote.clone()
            } else {
                Arc::new(forward::RemoteForwards::default())
            };
            let target = format!("{}:{}", hop.host, hop.port);
            let way = Way {
                connected: &handles,
                hops: &hops[..=i],
                verifier: &verifier,
                asking: &asking,
                remote: &remote,
                limit,
            };
            let responder = responder.as_ref();
            let (mut handle, mut hold) = reach(&way, &mut notes).await?;
            let (mut result, password_left) =
                log_in(&mut handle, hop, &asking, responder, limit, &mut notes).await;
            // The server hung up after a few keys, before the saved password was sent: every next
            // connection would end the same way. The password goes alone over a new one, once.
            if let (Err(Error::AuthFailed { .. }), Some(password)) = (&result, password_left)
                && let Ok(again) = reach(&way, &mut notes).await
            {
                (handle, hold) = again;
                notes.push(format!(
                    "{target}: the server dropped the connection after the keys, connected again for the password"
                ));
                let hop = Hop {
                    methods: vec![password],
                    ..hop.clone()
                };
                let (mut second, _) =
                    log_in(&mut handle, &hop, &asking, responder, limit, &mut notes).await;
                // The error names the methods of both connections and the keys the first one tried.
                if let (
                    Err(Error::AuthFailed {
                        tried: first,
                        tried_keys: keys,
                        ..
                    }),
                    Err(Error::AuthFailed {
                        tried, tried_keys, ..
                    }),
                ) = (&result, &mut second)
                {
                    *tried = format!("{first}, {tried}");
                    tried_keys.extend_from_slice(keys);
                }
                result = second;
            }
            let used = result.map_err(|e| {
                if i + 1 < hops.len() {
                    Error::Bastion {
                        host: target,
                        error: Box::new(e),
                    }
                } else {
                    e
                }
            })?;
            hold.keep();
            auth_used.push(used);
            handles.push(handle);
        }
        if handles.is_empty() {
            return Err(Error::Protocol(
                lang::pick("empty list of hops", "pusta lista przystanków").into(),
            ));
        }
        let target = hops
            .last()
            .map(|h| format!("{}:{}", h.host, h.port))
            .unwrap_or_default();
        Ok(Self {
            handles: Arc::new(handles),
            remote: target_remote,
            auth_used,
            limit,
            target,
            notes,
        })
    }

    /// Whether the connection has ended (the server closed it, the network broke or keepalive
    /// found no answer). A session without a shell (the files tab) checks this, because it has no
    /// channel whose end would say so.
    pub fn is_closed(&self) -> bool {
        self.handles.iter().any(|h| h.is_closed())
    }

    /// Notes from connecting meant for the log, e.g. a skipped group-exchange key exchange.
    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    /// Authentication method that worked: one entry per hop, in the order of `hops`.
    pub fn auth_used(&self) -> &[AuthUsed] {
        &self.auth_used
    }

    /// Opens a shell with a PTY of the type `term` (a name that is invalid according to
    /// `valid_term` is replaced with `DEFAULT_TERM`). The events flow through a channel; the
    /// channel closes when the session ends. A server that does not confirm the channel within the
    /// connection limit gives the `Timeout` error (without the limit the tab would hang in
    /// "Connecting..." with the connection held until the end of the program).
    pub async fn open_shell(
        &self,
        term: &str,
        cols: u32,
        rows: u32,
    ) -> Result<(ShellHandle, mpsc::Receiver<ShellEvent>)> {
        self.open_pty(term, cols, rows, None).await
    }

    /// Like `open_shell`, but it runs `command` in the PTY (an `exec` request) instead of the
    /// default shell of the account, e.g. `powershell.exe` on an OpenSSH server for Windows. The
    /// command passes through the shell of the server, so it must not be assembled from untrusted
    /// text.
    pub async fn open_command(
        &self,
        term: &str,
        cols: u32,
        rows: u32,
        command: &str,
    ) -> Result<(ShellHandle, mpsc::Receiver<ShellEvent>)> {
        self.open_pty(term, cols, rows, Some(command)).await
    }

    async fn open_pty(
        &self,
        term: &str,
        cols: u32,
        rows: u32,
        command: Option<&str>,
    ) -> Result<(ShellHandle, mpsc::Receiver<ShellEvent>)> {
        let target = self.handles.last().expect("at least one hop");
        let term = if valid_term(term) { term } else { DEFAULT_TERM };
        let opening = async {
            let channel = target.channel_open_session().await?;
            channel
                .request_pty(true, term, cols, rows, 0, 0, &[])
                .await?;
            match command {
                Some(cmd) => channel.exec(true, cmd).await?,
                None => channel.request_shell(true).await?,
            }
            Ok::<_, Error>(channel)
        };
        let channel = tokio::time::timeout(self.limit, opening)
            .await
            .map_err(|_| Error::Timeout(self.target.clone()))??;
        let (mut reader, writer) = channel.split();
        // A short queue: what waits in it is still printed after the command is interrupted.
        let (tx, rx) = mpsc::channel(32);
        let failed = Arc::new(std::sync::OnceLock::new());
        let closed = failed.clone();
        let stop = Arc::new(tokio::sync::Notify::new());
        let reader_stop = stop.clone();
        tokio::spawn(async move {
            // We pass the exit code on only once: the server may repeat "exit-status" without end,
            // and every event would be a separate message to the interface.
            let mut exited = false;
            // Answers to the two requests, in order: the PTY, then the shell or the command. A
            // refused PTY still leaves a working session (e.g. `no-pty` in `authorized_keys`), a
            // refused shell or command does not: without this the tab would wait for nothing.
            let mut replies = 0u8;
            while let Some(msg) = reader.wait().await {
                let ev = match msg {
                    ChannelMsg::Success => {
                        replies = replies.saturating_add(1);
                        continue;
                    }
                    ChannelMsg::Failure => {
                        replies = replies.saturating_add(1);
                        if replies != 2 {
                            continue;
                        }
                        let text = lang::pick(
                            "\r\n[The server refused to start the shell or the command.]\r\n",
                            "\r\n[Serwer odmówił uruchomienia powłoki albo polecenia.]\r\n",
                        );
                        let _ = tx.send(ShellEvent::Data(text.as_bytes().to_vec())).await;
                        break;
                    }
                    ChannelMsg::Data { data } => ShellEvent::Data(data.to_vec()),
                    ChannelMsg::ExtendedData { data, .. } => ShellEvent::Data(data.to_vec()),
                    ChannelMsg::ExitStatus { exit_status } if !exited => {
                        exited = true;
                        ShellEvent::Exit(exit_status)
                    }
                    ChannelMsg::Close => break,
                    _ => continue,
                };
                if tx.send(ev).await.is_err() {
                    break;
                }
            }
            // The channel is closed (by the server or locally): further writes are to return an
            // error.
            let _ = closed.set(shell_closed_text());
            reader_stop.notify_one();
            let _ = tx.send(ShellEvent::Closed).await;
        });
        let writer = Arc::new(writer);
        let (queue, queue_rx) = mpsc::unbounded_channel();
        let backlog = Arc::new(Backlog::default());
        tokio::spawn(run_writer(
            writer.clone(),
            queue_rx,
            backlog.clone(),
            failed.clone(),
            stop.clone(),
        ));
        Ok((
            ShellHandle {
                writer,
                queue,
                backlog,
                failed,
                stop,
            },
            rx,
        ))
    }

    /// Disconnects all hops, starting from the target. Every disconnect has a time limit: a server
    /// that stopped receiving cannot hold up the closing (the connection ends anyway when the
    /// handles disappear).
    pub async fn disconnect(&self) {
        for h in self.handles.iter().rev() {
            let _ = tokio::time::timeout(
                DISCONNECT_TIMEOUT,
                // The language tag of an empty description is empty (RFC 4253, 11.1): the
                // interface language is not the server's business.
                h.disconnect(Disconnect::ByApplication, "", ""),
            )
            .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyboard_interactive_round_uses_the_password_once_and_asks_for_the_rest() {
        let field = |echo| russh::client::Prompt {
            prompt: "field".into(),
            echo,
        };
        assert_eq!(kbd_round(&[], true), KbdRound::Empty);
        assert_eq!(kbd_round(&[field(false)], true), KbdRound::Password);
        // The password is already used or there is none: another hidden field is e.g. a one-time
        // code.
        assert_eq!(kbd_round(&[field(false)], false), KbdRound::Ask);
        // A visible field and a round with several fields never get the password.
        assert_eq!(kbd_round(&[field(true)], true), KbdRound::Ask);
        assert_eq!(
            kbd_round(&[field(false), field(false)], true),
            KbdRound::Ask
        );
    }

    #[test]
    fn the_chosen_key_of_the_agent_goes_first() {
        let key = |seed: u8| {
            let pair = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]);
            russh::keys::PrivateKey::from(pair).public_key().clone()
        };
        let print = |seed| KeyInfo::of_public(&key(seed)).fingerprint;
        let order = |tried: &[String], first: Option<&str>, budget| {
            let keys = (1..=5).map(|n| AgentKey::Key(key(n))).collect();
            agent_order(keys, tried, first, budget)
                .iter()
                .map(|k| match k {
                    AgentKey::Key(k) => KeyInfo::of_public(k).fingerprint,
                    AgentKey::Cert(_) => unreachable!(),
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(order(&[], None, 2), [print(1), print(2)]);
        assert_eq!(order(&[], Some(&print(5)), 3), [5, 1, 2].map(print));
        assert_eq!(order(&[print(1)], Some("other"), 2), [2, 3].map(print));
    }

    #[test]
    fn server_text_is_clipped_by_characters() {
        let long = "ż".repeat(MAX_KBD_TEXT + 10);
        assert_eq!(clip(&long).chars().count(), MAX_KBD_TEXT);
        assert_eq!(clip("Kod: "), "Kod: ");
    }

    #[test]
    fn ecdh_follows_curve25519_and_precedes_dh_groups() {
        let order = kex_order();
        let names: Vec<&str> = order.iter().map(|k| k.as_ref()).collect();
        let pos = |n: &str| names.iter().position(|x| *x == n).unwrap();
        assert!(pos("curve25519-sha256@libssh.org") < pos("ecdh-sha2-nistp256"));
        assert!(pos("ecdh-sha2-nistp256") < pos("ecdh-sha2-nistp384"));
        assert!(pos("ecdh-sha2-nistp384") < pos("ecdh-sha2-nistp521"));
        assert!(pos("ecdh-sha2-nistp521") < pos("diffie-hellman-group-exchange-sha256"));
        // The key exchange resistant to quantum computers stays first.
        assert_eq!(names[0], "mlkem768x25519-sha256");
        // The legacy algorithms option keeps ECDH and adds SHA-1 at the end.
        let legacy = legacy_preferred();
        let legacy: Vec<&str> = legacy.kex.iter().map(|k| k.as_ref()).collect();
        assert!(legacy.contains(&"ecdh-sha2-nistp384"));
        assert!(
            legacy.iter().position(|x| *x == "ecdh-sha2-nistp256")
                < legacy
                    .iter()
                    .position(|x| *x == "diffie-hellman-group1-sha1")
        );
    }

    #[test]
    fn group_exchange_memory_tells_the_ways_to_an_address_apart() {
        let hop = |host: &str| Hop {
            host: host.into(),
            port: 22,
            username: String::new(),
            methods: Vec::new(),
            legacy: false,
            keepalive: None,
        };
        let (a, b, inner) = (hop("gw-a"), hop("gw-b"), hop("10.0.0.5"));
        let way = route(&[a, inner.clone()]);
        remember_gex_failed(&way);
        assert!(gex_failed(&way));
        assert!(!gex_failed(&route(&[b, inner.clone()])));
        assert!(!gex_failed(&route(&[inner])));
    }

    #[test]
    fn a_failed_connection_names_the_cause_without_the_text_of_the_system() {
        let connect = |lookup, kind| Error::Connect {
            target: "srv".into(),
            lookup,
            error: std::io::Error::new(kind, "system text"),
        };
        for (e, en, pl) in [
            (
                connect(true, ErrorKind::Other),
                "cannot find the address",
                "nie można ustalić adresu",
            ),
            (
                connect(false, ErrorKind::ConnectionRefused),
                "refused",
                "odrzuca",
            ),
            (
                connect(false, ErrorKind::HostUnreachable),
                "no route",
                "brak trasy",
            ),
            (
                connect(false, ErrorKind::ConnectionReset),
                "cannot connect",
                "nie można połączyć",
            ),
        ] {
            let polish = lang::with(lang::Lang::Pl, || e.to_string());
            assert!(
                e.to_string().contains(en) && polish.contains(pl),
                "{e} / {polish}"
            );
            let log = e.log_text();
            assert!(!log.contains("system text"), "{log}");
        }
        let log = connect(false, ErrorKind::ConnectionReset).log_text();
        assert!(log.ends_with("[ConnectionReset]"), "{log}");
    }

    #[test]
    fn write_backlog_is_bounded() {
        let b = Backlog::default();
        // The first write passes regardless of its size (a large paste).
        assert!(b.reserve(MAX_WRITE_BACKLOG * 2, false));
        assert!(
            !b.reserve(1, false),
            "with a full queue further writes are rejected"
        );
        assert!(b.reserve(QUEUED_COST, true), "a resize always gets through");
        b.release(MAX_WRITE_BACKLOG * 2);
        b.release(QUEUED_COST);
        // Many small writes: the overhead of an entry counts towards the limit.
        let small = ShellCmd::Write(vec![0; 8]).cost();
        let fits = MAX_WRITE_BACKLOG / small;
        for _ in 0..fits {
            assert!(b.reserve(small, false));
        }
        assert!(!b.reserve(small, false));
        b.release(small);
        assert!(b.reserve(small, false), "a freed slot can be taken again");
    }

    #[test]
    fn keepalive_goes_into_config() {
        assert_eq!(config(false, true, None).keepalive_interval, None);
        let five = Duration::from_secs(5);
        assert_eq!(
            config(false, true, Some(five)).keepalive_interval,
            Some(five)
        );
        assert_eq!(config(true, true, Some(five)).keepalive_max, 3);
    }

    #[test]
    fn group_exchange_can_be_left_out() {
        let names = |p: &russh::Preferred| -> Vec<String> {
            p.kex.iter().map(|k| k.as_ref().to_owned()).collect()
        };
        for legacy in [false, true] {
            let with = names(&preferred(legacy, true));
            let without = names(&preferred(legacy, false));
            assert!(with.iter().any(|k| k.contains("group-exchange")));
            assert!(!without.iter().any(|k| k.contains("group-exchange")));
            // The rest of the list stays in the same order.
            let kept: Vec<String> = with
                .into_iter()
                .filter(|k| !k.contains("group-exchange"))
                .collect();
            assert_eq!(kept, without);
        }
        // The fixed SHA-1 groups stay for servers that besides group-exchange know only them.
        let legacy = names(&preferred(true, false));
        assert!(legacy.contains(&"diffie-hellman-group14-sha1".to_owned()));
        assert!(legacy.contains(&"diffie-hellman-group1-sha1".to_owned()));
    }

    #[test]
    fn legacy_accepts_smaller_group_exchange_groups() {
        let modern = config(false, true, None);
        assert_eq!(modern.gex.min_group_size(), 3072);
        let legacy = config(true, true, None);
        assert_eq!(legacy.gex.min_group_size(), 2048);
        assert_eq!(legacy.gex.preferred_group_size(), 3072);
        assert_eq!(legacy.gex.max_group_size(), 8192);
    }

    #[test]
    fn algorithm_list_from_the_server_is_filtered_and_bounded() {
        let names = |v: &[&str]| -> Vec<String> { v.iter().map(|n| (*n).to_owned()).collect() };
        assert_eq!(algorithm_list(&names(&["a", "b"])), "a, b");
        // Names that are not algorithm names (spaces, control and non-ASCII characters, too long)
        // are not quoted, only counted.
        let forged = names(&["ok", "x\nfake entry", "\u{202e}rev", "a b", &"z".repeat(65)]);
        assert_eq!(algorithm_list(&forged), "ok, 4 more");
        let many: Vec<String> = (0..100).map(|i| format!("alg{i}")).collect();
        let text = algorithm_list(&many);
        assert!(
            text.starts_with("alg0, alg1,") && text.ends_with("alg31, 68 more"),
            "{text}"
        );
    }

    #[test]
    fn no_common_algorithm_suggests_legacy_only_when_it_helps() {
        let list =
            |names: &[&str]| -> Vec<String> { names.iter().map(|n| (*n).to_owned()).collect() };
        // List from the log: the device knows only SHA-1 exchanges.
        let old = list(&[
            "diffie-hellman-group-exchange-sha1",
            "diffie-hellman-group1-sha1",
        ]);
        let kex = russh::AlgorithmKind::Kex;
        let e = no_common("10.0.0.1:22".into(), false, &kex, &old);
        assert!(
            matches!(
                &e,
                Error::NoCommonAlgorithm {
                    legacy_helps: true,
                    ..
                }
            ),
            "{e:?}"
        );
        let text = e.to_string();
        assert!(text.contains("Legacy SSH algorithms"), "{text}");
        let polish = lang::with(lang::Lang::Pl, || e.to_string());
        assert!(polish.contains("Starsze algorytmy SSH"), "{polish}");
        assert!(text.contains("diffie-hellman-group1-sha1"), "{text}");
        assert!(!e.password_may_help());

        // The legacy algorithms are already on, or the server knows only something that the program
        // does not have at all.
        let e = no_common("10.0.0.1:22".into(), true, &kex, &old);
        assert!(!e.to_string().contains("Turn on"), "{e}");
        let unknown = list(&["sntrup761x25519-sha512"]);
        let e = no_common("10.0.0.1:22".into(), false, &kex, &unknown);
        assert!(
            matches!(
                &e,
                Error::NoCommonAlgorithm {
                    legacy_helps: false,
                    ..
                }
            ),
            "{e:?}"
        );

        // Ciphers and MACs have legacy counterparts too, host keys do not.
        let cbc = list(&["aes128-cbc", "3des-cbc"]);
        let e = no_common("h:22".into(), false, &russh::AlgorithmKind::Cipher, &cbc);
        assert!(e.to_string().contains("Legacy SSH algorithms"), "{e}");
        let dss = list(&["ssh-dss"]);
        let e = no_common("h:22".into(), false, &russh::AlgorithmKind::Key, &dss);
        assert!(!e.to_string().contains("Turn on"), "{e}");
    }

    #[test]
    fn closed_agent_connection_is_described() {
        let eof = russh::keys::Error::IO(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "early eof",
        ));
        let text = agent_error_text(&eof);
        assert!(!text.contains("early eof"), "{text}");
        assert!(text.contains("Pageant"), "{text}");
        let other = russh::keys::Error::IO(std::io::Error::other("another error"));
        assert_eq!(agent_error_text(&other), "another error");
    }

    #[test]
    fn failed_group_exchange_is_remembered_per_server() {
        assert!(!gex_failed("gex-test.invalid:22"));
        remember_gex_failed("gex-test.invalid:22");
        assert!(gex_failed("gex-test.invalid:22"));
        assert!(!gex_failed("gex-test.invalid:2222"));
    }

    #[test]
    fn login_command_validation() {
        for ok in ["tmux attach", "cd /srv\t&& ls", &"a".repeat(1024)] {
            assert!(valid_login_command(ok), "{ok:?}");
        }
        for bad in [
            "",
            &"a".repeat(1025),
            "ls\n",
            "ls\r",
            "a\u{1b}[0m",
            "a\u{7f}",
        ] {
            assert!(!valid_login_command(bad), "{bad:?}");
        }
    }
}
