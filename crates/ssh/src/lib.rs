//! Sesje SSH: uwierzytelnianie (klucz prywatny, agent, hasło), bastiony (ProxyJump przez `direct-tcpip`),
//! weryfikacja klucza hosta przez wstrzyknięty callback, powłoka z PTY, wysyłanie plików przez SFTP.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use russh::client::{self, Handle};
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::AgentClient;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{AgentAuthError, ChannelMsg, Disconnect, SendError, Signer};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

mod keys;
pub use keys::{KeyError, KeyInfo, MAX_KEY_TEXT, SecretKey, import_key, parse_key, read_key_file};
mod fetch;
pub use fetch::{
    FetchError, FetchOutcome, MAX_FETCH_DEPTH, MAX_FETCH_ITEMS, RemoteFile, Tree, TreeItem,
    TreeKind, fetch_to, local_name, path_taken, remove_partial_downloads, unique_path,
};
mod remote;
pub use remote::{Entry, EntryKind, Listing, MAX_ENTRIES};
mod sftp;
pub use sftp::{MAX_DIR_LEN, MAX_NAME_LEN, Sftp, Upload, remote_dir, valid_file_name};

/// Limit prób uwierzytelniania na jeden przystanek (sshd domyślnie rozłącza po 6).
pub const MAX_AUTH_ATTEMPTS: usize = 5;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{}", lang::tr!("cannot connect to {0}", "nie można połączyć z {0}", .0))]
    Connect(String),
    #[error("{}", lang::tr!("the SSH agent is unavailable: {0}", "agent SSH jest niedostępny: {0}", .0))]
    AgentUnavailable(String),
    #[error("{}", lang::tr!("the SSH agent has no keys", "agent SSH nie ma żadnych kluczy"))]
    NoIdentities,
    /// Żadna metoda nie zadziałała. Pola służą diagnozie (dziennik, komunikat): nazwa użytkownika,
    /// metody, które przyjmuje serwer, i metody, których próbował program. Bez haseł i kluczy.
    /// `password_possible`: serwer przyjmuje hasło (metodą "password" albo keyboard-interactive)
    /// albo nie podał listy metod, więc pytanie o hasło ma sens. `dropped`: serwer zerwał połączenie
    /// w trakcie prób (np. niski `MaxAuthTries`).
    #[error("{}", auth_failed_text(.user, .offered, .tried, *.dropped))]
    AuthFailed {
        user: String,
        offered: String,
        tried: String,
        password_possible: bool,
        dropped: bool,
    },
    #[error("{}", lang::tr!("the host key of {0} was rejected", "klucz hosta {0} został odrzucony", .0))]
    HostKeyRejected(String),
    #[error("{}", lang::tr!("SSH protocol error: {0}", "błąd protokołu SSH: {0}", .0))]
    Protocol(String),
    /// Program i serwer nie mają wspólnego algorytmu. `what`: rodzaj algorytmu w bieżącym języku, `theirs`:
    /// lista serwera, `legacy`: przystanek miał już włączone starsze algorytmy, `legacy_helps`:
    /// starsze algorytmy zawierają coś z listy serwera, więc ich włączenie ma sens.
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
    #[error("{}", lang::tr!("invalid file name (the characters / and \\, control characters and the names . and .. are not allowed)", "niepoprawna nazwa pliku (niedozwolone są znaki / i \\, znaki sterujące oraz nazwy . i ..)"))]
    InvalidFileName,
    #[error("{}", lang::tr!("the target directory {0} does not exist or is not a directory", "katalog docelowy {0} nie istnieje albo nie jest katalogiem", .0))]
    NotADirectory(String),
    #[error("{}", lang::tr!("SFTP: {0}", "SFTP: {0}", .0))]
    Sftp(String),
    #[error("{}", lang::tr!("the server is not reading terminal data (pending data exceeded the limit)", "serwer nie odbiera danych z terminala (zaległe dane przekroczyły limit)"))]
    WriteBacklog,
    /// Użytkownik nie odpowiedział na pytanie serwera z keyboard-interactive (anulował okno albo
    /// minął czas). Pytanie o hasło nie ma wtedy sensu, więc to osobny błąd, a nie `AuthFailed`.
    #[error("{}", lang::tr!("login to {0} cancelled: no answer to the server's question", "logowanie do {0} przerwane: brak odpowiedzi na pytanie serwera", .0))]
    PromptCancelled(String),
}

impl From<russh::Error> for Error {
    fn from(e: russh::Error) -> Self {
        Error::Protocol(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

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

/// Zamienia błąd `russh` o braku wspólnego algorytmu na komunikat z podpowiedzią. Podpowiedź
/// o starszych algorytmach pojawia się tylko wtedy, gdy przystanek ich nie ma, a zawierają one
/// algorytm z listy serwera (dla kluczy hosta i kompresji obie listy są takie same).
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
        theirs: theirs.join(", "),
        legacy,
        legacy_helps: !legacy && in_legacy,
    }
}

/// Czy którakolwiek nazwa z `ours` jest na liście serwera.
fn any_common<N: AsRef<str>>(ours: &[N], theirs: &[String]) -> bool {
    ours.iter()
        .any(|o| theirs.iter().any(|t| t.as_str() == o.as_ref()))
}

impl Error {
    /// Czy hasło podane przy łączeniu może pomóc (frontend pyta wtedy o hasło na jedną sesję):
    /// agent jest niedostępny albo pusty, albo żadna metoda nie zadziałała, a serwer przyjmuje
    /// hasło. Serwer bez hasła i keyboard-interactive (np. same klucze) nie dostaje pytania, którego
    /// odpowiedź i tak nie zostałaby wysłana.
    pub fn password_may_help(&self) -> bool {
        match self {
            Error::AgentUnavailable(_) | Error::NoIdentities => true,
            Error::AuthFailed {
                password_possible, ..
            } => *password_possible,
            _ => false,
        }
    }
}

/// Nazwy metod z listy serwera, np. "password, publickey"; pusta lista daje "nieznane".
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
    /// Agent z `SSH_AUTH_SOCK` (Unix) albo domyślny agent systemu (Windows).
    Agent,
    /// Agent pod wskazaną ścieżką gniazda (Unix) albo potoku nazwanego (Windows).
    AgentSocket(std::path::PathBuf),
    Password(Arc<Zeroizing<String>>),
    /// Klucz prywatny (odszyfrowany przed `Session::connect`, więc hasło klucza nie liczy się do
    /// limitu czasu).
    Key {
        key: SecretKey,
        origin: KeyOrigin,
    },
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Auth::Agent => f.write_str("Auth::Agent"),
            Auth::AgentSocket(p) => write!(f, "Auth::AgentSocket({})", p.display()),
            Auth::Password(_) => f.write_str("Auth::Password(***)"),
            Auth::Key { origin, .. } => write!(f, "Auth::Key({origin:?}, ***)"),
        }
    }
}

impl Auth {
    fn is_agent(&self) -> bool {
        matches!(self, Auth::Agent | Auth::AgentSocket(_))
    }
}

/// Skąd pochodzi klucz `Auth::Key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyOrigin {
    /// Z pliku hostów.
    Stored,
    /// Ze ścieżki dokładnie tak, jak podał ją użytkownik (do dziennika).
    File(String),
}

/// Jeden przystanek łańcucha (bastion albo cel).
#[derive(Debug, Clone)]
pub struct Hop {
    pub host: String,
    pub port: u16,
    pub username: String,
    /// Metody w kolejności prób.
    pub methods: Vec<Auth>,
    /// Dopuszcza starsze algorytmy dla serwerów, które nie znają nowych (patrz `legacy_preferred`).
    pub legacy: bool,
    /// Odstęp pakietów podtrzymujących (`keepalive@openssh.com`); `None` wyłącza podtrzymywanie.
    pub keepalive: Option<Duration>,
}

/// Domyślny odstęp podtrzymywania połączenia (zgodny z `Settings::ssh_keepalive_secs`).
pub const DEFAULT_KEEPALIVE: Duration = Duration::from_secs(30);

/// Najdłuższe polecenie po zalogowaniu (w znakach).
pub const MAX_LOGIN_COMMAND: usize = 1024;

/// Czy polecenie po zalogowaniu jest poprawne: od 1 do `MAX_LOGIN_COMMAND` znaków, bez znaków
/// sterujących poza tabulatorem.
pub fn valid_login_command(cmd: &str) -> bool {
    let n = cmd.chars().count();
    (1..=MAX_LOGIN_COMMAND).contains(&n) && !cmd.chars().any(|c| c.is_control() && c != '\t')
}

/// Metoda, która zadziałała na danym przystanku.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthUsed {
    StoredKey(KeyInfo),
    KeyFile {
        path: String,
        info: KeyInfo,
    },
    Agent(KeyInfo),
    Password,
    /// Odpowiedzi użytkownika na pytania serwera (keyboard-interactive), np. kod jednorazowy.
    /// Przy logowaniu łańcuchowym (klucz albo hasło, potem pytania) to ostatnia z metod.
    Interactive,
    /// Serwer wpuścił bez uwierzytelniania (metoda "none").
    None,
}

/// Informacje o kluczu hosta pokazywane przy decyzji o zaufaniu.
#[derive(Debug, Clone)]
pub struct HostKeyInfo {
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    /// Odcisk w formacie `SHA256:...`.
    pub fingerprint: String,
}

/// Decyzja o zaufaniu kluczowi: `true` = kontynuuj.
pub type HostKeyVerifier =
    Arc<dyn Fn(HostKeyInfo) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// Jedno pole pytania serwera w keyboard-interactive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KbdField {
    /// Tekst pola od serwera (niezaufany, przycięty do `MAX_KBD_TEXT` znaków).
    pub prompt: String,
    /// `false`: odpowiedź jest tajna (hasło, kod) i nie powinna być widoczna przy wpisywaniu.
    pub echo: bool,
}

/// Pytanie serwera w keyboard-interactive, na które program nie zna odpowiedzi (np. kod
/// jednorazowy po haśle albo po kluczu). Teksty pochodzą z serwera i są niezaufane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KbdQuestion {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub name: String,
    pub instructions: String,
    /// Od 1 do `MAX_KBD_FIELDS` pól.
    pub fields: Vec<KbdField>,
}

/// Odpowiedzi użytkownika na pytanie serwera, po jednej na pole i w kolejności pól; `None`, gdy
/// użytkownik anulował. Czas czekania nie liczy się do limitu łączenia (osobny limit
/// `KBD_USER_TIMEOUT`).
pub type KbdResponder = Arc<
    dyn Fn(KbdQuestion) -> Pin<Box<dyn Future<Output = Option<Vec<Zeroizing<String>>>> + Send>>
        + Send
        + Sync,
>;

/// Najwięcej pól w jednym pytaniu serwera; pytanie z większą liczbą kończy próbę.
pub const MAX_KBD_FIELDS: usize = 8;
/// Najwięcej pytań do użytkownika w jednej próbie keyboard-interactive (serwer nie może pytać bez końca).
pub const MAX_KBD_QUESTIONS: usize = 3;
/// Najdłuższy tekst z serwera (nazwa, instrukcja, pole) przekazywany do pytania, w znakach.
pub const MAX_KBD_TEXT: usize = 512;
/// Najdłuższe czekanie na odpowiedź użytkownika na pytanie serwera.
pub const KBD_USER_TIMEOUT: Duration = Duration::from_secs(120);

struct Client {
    host: String,
    port: u16,
    verifier: HostKeyVerifier,
    rejected: Option<oneshot::Sender<()>>,
    /// Ustawiane na czas pytania użytkownika o zaufanie: ten czas nie liczy się do limitu łączenia.
    asking: Arc<AtomicBool>,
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
        };
        self.asking.store(true, Ordering::Relaxed);
        let ok = (self.verifier)(info).await;
        self.asking.store(false, Ordering::Relaxed);
        if !ok && let Some(tx) = self.rejected.take() {
            let _ = tx.send(());
        }
        Ok(ok)
    }

    // Kanały otwierane przez serwer odrzucamy wszystkie: program nie prosi o przekierowanie portów,
    // X11 ani agenta, a domyślne metody russh przyjmują każdy taki kanał i trzymają go do końca
    // połączenia (bez limitu liczby), więc wrogi serwer mógłby nimi zająć dowolnie dużo pamięci.
    // Upuszczenie `reply` wysyła CHANNEL_OPEN_FAILURE (AdministrativelyProhibited); jawne
    // `reject` robi to samo, ale czytelniej.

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
        _channel: russh::Channel<client::Msg>,
        _connected_address: &str,
        _connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        refuse(reply).await;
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

/// Odrzuca kanał otwierany przez serwer (patrz `impl client::Handler for Client`).
async fn refuse(reply: client::ChannelOpenHandle) {
    reply
        .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
        .await;
}

/// Typ terminala zgłaszany serwerowi (zmienna `TERM`), gdy host nie ustawia własnego.
pub const DEFAULT_TERM: &str = "xterm-256color";

/// Czy nazwa typu terminala jest poprawna: od 1 do 64 znaków ASCII z liter, cyfr oraz `-`, `_`,
/// `.` i `+` (tak wyglądają nazwy w bazie terminfo, np. `vt100`, `aixterm`, `xterm-256color`).
pub fn valid_term(term: &str) -> bool {
    (1..=64).contains(&term.len())
        && term
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
}

/// Wymiana kluczy: domyślna lista `russh` uzupełniona o ECDH na krzywych NIST
/// (`ecdh-sha2-nistp256`, `-nistp384`, `-nistp521`), w tym samym miejscu co w OpenSSH, czyli zaraz
/// po `curve25519`. Część serwerów (urządzenia sieciowe, systemy w trybie FIPS) oferuje tylko je.
/// To nie są słabe algorytmy, więc nie wymagają opcji starszych algorytmów; serwer, który zna
/// `curve25519`, nadal wybierze `curve25519`.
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

/// Algorytmy dla zwykłych połączeń: domyślne `russh` z wymianą kluczy z `kex_order`.
fn modern_preferred() -> russh::Preferred {
    russh::Preferred {
        kex: kex_order().into(),
        ..russh::Preferred::DEFAULT
    }
}

/// Algorytmy dla starych serwerów (np. AIX ze starym OpenSSH): zestaw zwykły, a po nim wymiana
/// kluczy oparta na SHA-1, szyfry CBC i `hmac-sha1`. Starsze są na końcu listy, więc serwer, który
/// zna nowe, nadal je wybierze. Te algorytmy są słabsze, dlatego wymagają włączenia dla hosta.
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

/// Czy wymiana kluczy uzgadnia grupę DH z serwerem (group-exchange, RFC 4419).
fn is_gex(kex: &russh::kex::Name) -> bool {
    *kex == russh::kex::DH_GEX_SHA256 || *kex == russh::kex::DH_GEX_SHA1
}

/// Algorytmy przystanku. `gex: false` usuwa group-exchange z wymiany kluczy: to druga próba dla
/// serwera, z którym ta wymiana zawiodła (patrz `Session::connect_with_timeout`).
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

/// Zakres grupy DH w group-exchange dla starszych algorytmów: od 2048 bitów (najmniej, ile
/// dopuszczają `russh` i OpenSSH) zamiast domyślnych 3072, z preferowanym rozmiarem 3072 zamiast
/// 8192. Stare urządzenia mają w tej wymianie najwyżej grupy 2048-bitowe, a 8192 bity liczyłyby
/// na nich kilkadziesiąt sekund.
fn legacy_gex() -> client::GexParams {
    client::GexParams::new(2048, 3072, 8192).unwrap_or_default()
}

fn config(legacy: bool, gex: bool, keepalive: Option<Duration>) -> Arc<client::Config> {
    Arc::new(client::Config {
        nodelay: true,
        keepalive_interval: keepalive,
        keepalive_max: 3,
        preferred: preferred(legacy, gex),
        gex: if legacy {
            legacy_gex()
        } else {
            client::GexParams::default()
        },
        ..Default::default()
    })
}

/// Serwery ("host:port"), z którymi group-exchange zawiodło w tym uruchomieniu programu. Kolejne
/// połączenia pomijają tę wymianę od razu, bez straconej pierwszej próby (także ponowienie po
/// pytaniu o hasło).
static GEX_FAILED: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

fn gex_failed(target: &str) -> bool {
    GEX_FAILED
        .lock()
        .map(|set| set.contains(target))
        .unwrap_or(false)
}

fn remember_gex_failed(target: &str) {
    if let Ok(mut set) = GEX_FAILED.lock() {
        set.insert(target.to_owned());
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

/// Opis błędu odczytu z agenta. Połączenie zamknięte bez odpowiedzi (z biblioteki jako samo
/// "early eof") dostaje czytelny opis: w Windows tak kończy się próba, gdy nie działa usługa
/// agenta OpenSSH, a zapasowe połączenie z Pageantem nie ma z kim rozmawiać.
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

/// Najdłuższe czekanie na odpowiedź agenta, która może wymagać działania użytkownika: odblokowania
/// agenta, potwierdzenia użycia klucza (`ssh-add -c`, 1Password, KeePassXC) albo dotknięcia klucza
/// sprzętowego.
pub const AGENT_USER_TIMEOUT: Duration = Duration::from_secs(120);

/// Czeka na odpowiedź agenta, która może wymagać działania użytkownika. Na ten czas ustawia `asking`,
/// więc nie liczy się on do limitu łączenia (tak samo jak pytanie o zaufanie do klucza hosta);
/// osobny limit `AGENT_USER_TIMEOUT` chroni przed agentem, który nie odpowiada wcale.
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

/// Podpisywanie przez agenta z wstrzymaniem limitu łączenia na czas podpisu (patrz `agent_reply`).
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

/// Algorytm skrótu dla kluczy RSA, ustalany najwyżej raz na przystanek (czeka do 1 s na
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
        // Serwer ogłosił rsa-sha2-*.
        Some(Some(h)) => Some(h),
        // Serwer zna tylko ssh-rsa.
        Some(None) => None,
        // Brak server-sig-algs: rsa-sha2-512, bo OpenSSH >= 8.8 odrzuca ssh-rsa. Stary serwer
        // (tryb starszych algorytmów) tego rozszerzenia nie ma i zna tylko ssh-rsa.
        None if legacy => None,
        None => Some(HashAlg::Sha512),
    };
    *cache = Some(h);
    Ok(h)
}

/// Stan prób na jednym przystanku.
struct Attempts {
    /// Zużyte próby (każdy podpis kluczem i każde hasło).
    used: usize,
    rsa: Option<Option<HashAlg>>,
    /// Przystanek w trybie starszych algorytmów.
    legacy: bool,
    /// Serwer zerwał połączenie w trakcie prób. OpenSSH z niskim `MaxAuthTries` rozłącza po kilku
    /// odrzuconych kluczach; to też jest nieudane uwierzytelnianie, a nie błąd protokołu.
    dropped: bool,
}

/// Czy błąd russh oznacza zerwane połączenie (pętla zdarzeń skończyła pracę albo serwer rozłączył).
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

/// Tożsamość z agenta: zwykły klucz albo certyfikat OpenSSH.
enum AgentKey {
    Key(russh::keys::PublicKey),
    Cert(Box<russh::keys::Certificate>),
}

/// Wynik prób z agentem.
enum AgentOutcome {
    Success(KeyInfo),
    /// Serwer przyjął klucz, ale żąda jeszcze jednej z podanych metod.
    Partial(russh::MethodSet),
    /// Żaden klucz nie zadziałał albo serwer zerwał połączenie (`att.dropped`).
    Rejected,
}

/// Próbuje kluczy agenta, najwyżej `budget` razy: najpierw zwykłych kluczy, potem certyfikatów
/// (certyfikaty na końcu, żeby nie zabierały prób kluczom, które działały wcześniej).
async fn try_agent<H: client::Handler>(
    handle: &mut Handle<H>,
    username: &str,
    socket: Option<&std::path::Path>,
    asking: &AtomicBool,
    budget: usize,
    att: &mut Attempts,
) -> Result<AgentOutcome> {
    let mut agent = agent(socket).await?;
    // Zablokowany agent może przy liście kluczy poprosić użytkownika o odblokowanie.
    let ids = agent_reply(asking, agent.request_identities())
        .await
        .ok_or(Error::AgentTimeout)?
        .map_err(|e| Error::AgentUnavailable(agent_error_text(&e)))?;
    let (mut keys, mut certs) = (Vec::new(), Vec::new());
    for id in ids {
        match id {
            AgentIdentity::PublicKey { key, .. } => keys.push(AgentKey::Key(key)),
            AgentIdentity::Certificate { certificate, .. } => {
                certs.push(AgentKey::Cert(Box::new(certificate)));
            }
        }
    }
    keys.append(&mut certs);
    if keys.is_empty() {
        return Err(Error::NoIdentities);
    }
    let mut signer = UserSigner {
        agent: &mut agent,
        asking,
    };
    for key in keys.into_iter().take(budget) {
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
            // Pętla zdarzeń połączenia już nie działa: serwer rozłączył się w trakcie prób.
            Err(SignError::Send(_) | SignError::Agent(AgentAuthError::Send(_))) => {
                att.dropped = true;
                return Ok(AgentOutcome::Rejected);
            }
            Err(other) => return Err(Error::Protocol(other.to_string())),
        };
        match res {
            russh::client::AuthResult::Success => return Ok(AgentOutcome::Success(info)),
            // Kolejne klucze nie mają już sensu: serwer czeka na następną metodę.
            russh::client::AuthResult::Failure {
                remaining_methods,
                partial_success: true,
            } => return Ok(AgentOutcome::Partial(remaining_methods)),
            russh::client::AuthResult::Failure { .. } => {}
        }
    }
    Ok(AgentOutcome::Rejected)
}

/// Najwięcej rund keyboard-interactive w jednej próbie (serwery z PAM wysyłają czasem puste
/// rundy przed właściwym pytaniem o hasło i po nim, a po haśle bywa jeszcze pytanie o kod).
const KBD_ROUNDS: usize = 8;

/// Wynik próby keyboard-interactive.
enum KbdOutcome {
    Success,
    Failure,
    /// Serwer przyjął odpowiedzi, ale żąda jeszcze jednej z podanych metod.
    Partial(russh::MethodSet),
}

/// Dlaczego próba keyboard-interactive się nie odbyła do końca.
enum KbdError {
    Russh(russh::Error),
    /// Użytkownik nie odpowiedział na pytanie serwera.
    Cancelled,
}

impl From<russh::Error> for KbdError {
    fn from(e: russh::Error) -> Self {
        KbdError::Russh(e)
    }
}

/// Pytanie użytkownika o odpowiedzi dla serwera (patrz `KbdResponder`).
struct KbdAsk<'a> {
    responder: &'a KbdResponder,
    asking: &'a AtomicBool,
    hop: &'a Hop,
}

/// Tekst z serwera przycięty do `MAX_KBD_TEXT` znaków.
fn clip(text: &str) -> String {
    text.chars().take(MAX_KBD_TEXT).collect()
}

/// Co zrobić z rundą keyboard-interactive.
#[derive(Debug, PartialEq, Eq)]
enum KbdRound {
    /// Runda bez pól: pusta odpowiedź.
    Empty,
    /// Jedno ukryte pole, a hasło jeszcze nie było użyte: odpowiedzią jest hasło.
    Password,
    /// Pytanie, na które program nie zna odpowiedzi: pyta użytkownika.
    Ask,
}

fn kbd_round(prompts: &[russh::client::Prompt], password_left: bool) -> KbdRound {
    match prompts {
        [] => KbdRound::Empty,
        [p] if !p.echo && password_left => KbdRound::Password,
        _ => KbdRound::Ask,
    }
}

/// Logowanie metodą keyboard-interactive. `password` (dla serwerów, które nie przyjmują metody
/// "password", częste w urządzeniach sieciowych) jest odpowiedzią tylko raz i tylko na rundę
/// z jednym ukrytym polem; rundy bez pól odpowiadają pustą listą. Każde inne pytanie (np. kod
/// jednorazowy) idzie do użytkownika przez `ask`, a bez `ask` kończy próbę niepowodzeniem, bo
/// nie znamy na nie odpowiedzi.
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
                    let fields = question.fields.len();
                    // Czas odpowiedzi użytkownika nie liczy się do limitu łączenia (jak pytanie
                    // o klucz hosta); osobny limit chroni przed oknem, na które nikt nie odpowie.
                    ask.asking.store(true, Ordering::Relaxed);
                    let reply =
                        tokio::time::timeout(KBD_USER_TIMEOUT, (ask.responder)(question)).await;
                    ask.asking.store(false, Ordering::Relaxed);
                    match reply {
                        Ok(Some(answers)) if answers.len() == fields => {
                            answers.iter().map(|a| a.as_str().to_owned()).collect()
                        }
                        _ => return Err(KbdError::Cancelled),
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

/// Próbuje metod przystanku po kolei, najwyżej `MAX_AUTH_ATTEMPTS` prób. Agentowi zostawia się
/// po jednej próbie na każdą późniejszą metodę, żeby agent z wieloma kluczami nie wyczerpał
/// limitu przed kluczem albo hasłem. Niedostępny agent (albo agent bez kluczy) jest pomijany,
/// gdy na liście jest inna metoda; jako jedyna metoda zgłasza swój błąd.
///
/// Logowanie łańcuchowe: gdy serwer przyjmie metodę, ale żąda następnej (częściowy sukces, np.
/// `AuthenticationMethods publickey,keyboard-interactive` w OpenSSH), dalsze próby idą według
/// nowej listy serwera. Pytania keyboard-interactive, na które program nie zna odpowiedzi (kod
/// jednorazowy), trafiają do użytkownika przez `responder`; bez niego takie logowanie kończy się
/// niepowodzeniem jak dotąd.
async fn authenticate<H: client::Handler>(
    handle: &mut Handle<H>,
    hop: &Hop,
    asking: &AtomicBool,
    responder: Option<&KbdResponder>,
) -> Result<AuthUsed> {
    use russh::MethodKind;
    use russh::client::AuthResult;
    if hop.methods.is_empty() {
        return Err(Error::Protocol(
            lang::pick("no authentication methods", "brak metod uwierzytelniania").into(),
        ));
    }
    let mut att = Attempts {
        used: 0,
        rsa: None,
        legacy: hop.legacy,
        dropped: false,
    };
    // Najpierw pytamy serwer, jakie metody przyjmuje (żądanie "none", jak OpenSSH), i pomijamy
    // pozostałe. Urządzenia sieciowe często przyjmują samo hasło i rozłączają już po kilku nieudanych
    // próbach, więc klucze z agenta wysłane przed hasłem wyczerpywały limit, zanim hasło dotarło.
    // Pusta lista (serwer jej nie podał) oznacza: próbujemy wszystkiego jak dotąd.
    let mut offered = match handle.authenticate_none(hop.username.clone()).await? {
        AuthResult::Success => return Ok(AuthUsed::None),
        AuthResult::Failure {
            remaining_methods, ..
        } => remaining_methods,
    };
    let allows = |offered: &russh::MethodSet, kind: MethodKind| {
        offered.is_empty() || offered.contains(&kind)
    };
    let ask = responder.map(|responder| KbdAsk {
        responder,
        asking,
        hop,
    });
    let target = || format!("{}:{}", hop.host, hop.port);
    let mut tried: Vec<&str> = Vec::new();
    let mut skipped: Option<Error> = None;
    // Użytkownik odpowiadał już w tej próbie na pytania serwera zadane bez hasła.
    let mut questioned = false;
    for (i, method) in hop.methods.iter().enumerate() {
        if att.used >= MAX_AUTH_ATTEMPTS || att.dropped {
            break;
        }
        // Hasło idzie metodą "password", a gdy serwer jej nie przyjmuje, przez keyboard-interactive.
        let allowed = match method {
            Auth::Password(_) => {
                allows(&offered, MethodKind::Password)
                    || allows(&offered, MethodKind::KeyboardInteractive)
            }
            _ => allows(&offered, MethodKind::PublicKey),
        };
        if !allowed {
            continue;
        }
        // Lista metod serwera po częściowym sukcesie tej metody.
        let mut partial: Option<russh::MethodSet> = None;
        match method {
            Auth::Password(p) => {
                tried.push(lang::pick("password", "hasło"));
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
                        Ok(AuthResult::Failure { .. }) => {}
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
                tried.push(match origin {
                    KeyOrigin::Stored => {
                        lang::pick("key from the hosts file", "klucz z pliku z hostami")
                    }
                    KeyOrigin::File(_) => lang::pick("key file", "plik klucza"),
                });
                let hash = if key.0.algorithm().is_rsa() {
                    rsa_hash(handle, &mut att.rsa, att.legacy).await?
                } else {
                    None
                };
                att.used += 1;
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
                    Ok(AuthResult::Failure { .. }) => {}
                    Err(e) if connection_lost(&e) => att.dropped = true,
                    Err(e) => return Err(e.into()),
                }
            }
            Auth::Agent | Auth::AgentSocket(_) => {
                let later = hop.methods[i + 1..]
                    .iter()
                    .filter(|m| !m.is_agent())
                    .count();
                let budget = MAX_AUTH_ATTEMPTS
                    .saturating_sub(att.used)
                    .saturating_sub(later);
                if budget == 0 {
                    continue;
                }
                let socket = match method {
                    Auth::AgentSocket(p) => Some(p.as_path()),
                    _ => None,
                };
                match try_agent(handle, &hop.username, socket, asking, budget, &mut att).await {
                    Ok(AgentOutcome::Success(info)) => return Ok(AuthUsed::Agent(info)),
                    Ok(AgentOutcome::Partial(remaining)) => {
                        tried.push(lang::pick("SSH agent", "agent SSH"));
                        partial = Some(remaining);
                    }
                    Ok(AgentOutcome::Rejected) => tried.push(lang::pick("SSH agent", "agent SSH")),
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
        // Częściowy sukces: serwer żąda kolejnej metody. Późniejsze metody z listy idą już według
        // jego nowej listy, a pytania keyboard-interactive od razu do użytkownika. Zapisane hasło
        // nie jest tu odpowiedzią: po kluczu serwer pyta zwykle o kod jednorazowy, też w ukrytym polu.
        offered = remaining;
        if ask.is_none()
            || questioned
            || att.dropped
            || att.used >= MAX_AUTH_ATTEMPTS
            || !offered.contains(&MethodKind::KeyboardInteractive)
        {
            continue;
        }
        questioned = true;
        tried.push(lang::pick("server questions", "pytania serwera"));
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
    // Serwer przyjmuje hasło tylko przez keyboard-interactive, a hasła nie ma na liście metod:
    // zamiast pytać o hasło "w ciemno", pokazujemy użytkownikowi pytania serwera (hasło, kod).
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
        tried.push(lang::pick("server questions", "pytania serwera"));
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
    // Żadna próba się nie odbyła, bo jedyne metody to niedostępni agenci: ich błąd jest
    // czytelniejszy niż ogólne "uwierzytelnianie nie powiodło się".
    match skipped {
        Some(e) if att.used == 0 && hop.methods.iter().all(Auth::is_agent) => Err(e),
        _ => {
            tried.dedup();
            // Po pytaniach serwera, na które użytkownik już odpowiadał, pytanie o hasło nic nie
            // wnosi: ponowne połączenie zada te same pytania.
            let password_possible = !questioned
                && (allows(&offered, MethodKind::Password)
                    || allows(&offered, MethodKind::KeyboardInteractive));
            Err(Error::AuthFailed {
                user: hop.username.clone(),
                offered: method_names(&offered),
                tried: tried.join(", "),
                password_possible,
                dropped: att.dropped,
            })
        }
    }
}

/// Zdarzenia z powłoki.
#[derive(Debug)]
pub enum ShellEvent {
    Data(Vec<u8>),
    /// Kod wyjścia powłoki; najwyżej raz na sesję.
    Exit(u32),
    Closed,
}

/// Połączona sesja. Trzyma uchwyty wszystkich przystanków, żeby tunel żył razem z nią.
pub struct Session {
    handles: Vec<Handle<Client>>,
    auth_used: Vec<AuthUsed>,
    /// Limit czasu z `connect_with_timeout`; obowiązuje też przy otwieraniu powłoki.
    limit: Duration,
    /// Adres celu ("host:port") do komunikatów.
    target: String,
    /// Uwagi z łączenia do dziennika (np. pominięta wymiana kluczy), bez sekretów.
    notes: Vec<String>,
}

/// Wynik jednej próby zestawienia połączenia z przystankiem (przed uwierzytelnianiem).
enum Dialed {
    Connected(Handle<Client>),
    /// `russh` przerwał wymianę kluczy ogólnym błędem `KexInit`. Najczęstsza przyczyna przy starych
    /// urządzeniach: w group-exchange serwer podał grupę DH mniejszą niż dopuszczalna.
    KexFailed,
}

/// Zestawia połączenie z jednym przystankiem: bezpośrednio albo kanałem `direct-tcpip` przez
/// poprzedni przystanek. `gex: false` pomija group-exchange w wymianie kluczy.
async fn dial(
    prev: Option<&Handle<Client>>,
    hop: &Hop,
    verifier: &HostKeyVerifier,
    asking: &Arc<AtomicBool>,
    limit: Duration,
    gex: bool,
) -> Result<Dialed> {
    let (rej_tx, rej_rx) = oneshot::channel();
    let handler = Client {
        host: hop.host.clone(),
        port: hop.port,
        verifier: verifier.clone(),
        rejected: Some(rej_tx),
        asking: asking.clone(),
    };
    let target = format!("{}:{}", hop.host, hop.port);
    let cfg = config(hop.legacy, gex, hop.keepalive);
    let connecting = async {
        match prev {
            None => {
                Ok::<_, Error>(client::connect(cfg, (hop.host.as_str(), hop.port), handler).await)
            }
            Some(prev) => {
                let ch = prev
                    .channel_open_direct_tcpip(hop.host.clone(), hop.port as u32, "127.0.0.1", 0)
                    .await
                    .map_err(|_| Error::Connect(target.clone()))?;
                Ok(client::connect_stream(cfg, ch.into_stream(), handler).await)
            }
        }
    };
    let connected = within(connecting, limit, asking)
        .await
        .ok_or_else(|| Error::Timeout(target.clone()))??;
    let e = match connected {
        Ok(handle) => return Ok(Dialed::Connected(handle)),
        Err(e) => e,
    };
    if rej_rx.await.is_ok() {
        return Err(Error::HostKeyRejected(target));
    }
    match e {
        russh::Error::KexInit => Ok(Dialed::KexFailed),
        russh::Error::IO(_) => Err(Error::Connect(target)),
        russh::Error::NoCommonAlgo { kind, theirs, .. } => {
            Err(no_common(target, hop.legacy, &kind, &theirs))
        }
        other => Err(other.into()),
    }
}

/// Błąd wymiany kluczy, której nie uratowało pominięcie group-exchange.
fn kex_failed(target: &str) -> Error {
    Error::Protocol(lang::tr!(
        "key exchange with {target} failed ({})",
        "wymiana kluczy z {target} nie powiodła się ({})",
        russh::Error::KexInit
    ))
}

/// Polecenie dla pisarza powłoki. Dane i zmiana rozmiaru idą jedną kolejką, więc rozmiar nie
/// wyprzedza danych wysłanych przed nim.
enum ShellCmd {
    Write(Vec<u8>),
    Resize(u32, u32),
}

impl ShellCmd {
    /// Koszt polecenia w kolejce: bajty danych i stały narzut wpisu, żeby wiele drobnych zapisów
    /// (np. odpowiedzi terminala na zapytania serwera) liczyło się uczciwie.
    fn cost(&self) -> usize {
        QUEUED_COST
            + match self {
                ShellCmd::Write(d) => d.len(),
                ShellCmd::Resize(..) => 0,
            }
    }
}

/// Najwięcej bajtów (z narzutem `QUEUED_COST` na polecenie) czekających w kolejce pisarza powłoki.
/// Serwer, który nie otwiera okna kanału, zatrzymuje pisarza, a xterm sam odpowiada na zapytania
/// terminala (DSR, DA): bez limitu wrogi serwer zapełniałby kolejkę bez końca.
pub const MAX_WRITE_BACKLOG: usize = 8 * 1024 * 1024;
/// Narzut jednego polecenia w kolejce pisarza.
const QUEUED_COST: usize = 64;

/// Licznik bajtów w kolejce pisarza powłoki.
#[derive(Default)]
struct Backlog {
    bytes: std::sync::atomic::AtomicUsize,
    /// Czy przepełnienie zostało już zgłoszone (`ShellHandle::first_backlog_report`).
    reported: AtomicBool,
}

impl Backlog {
    /// Rezerwuje miejsce na `cost` bajtów. Pojedynczy zapis do pustej kolejki przechodzi zawsze
    /// (duże wklejenie), kolejne tylko w granicy `MAX_WRITE_BACKLOG`. Zmiana rozmiaru (`force`)
    /// przechodzi zawsze, ale się liczy.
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

/// Uchwyt do wysyłania danych i zmiany rozmiaru okna. `write` i `resize` tylko wstawiają polecenie
/// do kolejki (kolejność wywołań = kolejność w kanale); wysyła je jedno zadanie pisarza,
/// które kończy się po upuszczeniu wszystkich uchwytów, po błędzie zapisu albo po zamknięciu kanału.
/// Kolejka ma limit `MAX_WRITE_BACKLOG`; ponad nim `write` zwraca `Error::WriteBacklog`.
#[derive(Clone)]
pub struct ShellHandle {
    writer: Arc<russh::ChannelWriteHalf<client::Msg>>,
    queue: mpsc::UnboundedSender<ShellCmd>,
    backlog: Arc<Backlog>,
    /// Przyczyna przerwania pisarza; po jej ustawieniu kolejne zapisy zwracają błąd.
    failed: Arc<std::sync::OnceLock<String>>,
    /// Sygnał końca dla pisarza (zamknięcie powłoki albo koniec kanału); budzi także pisarza
    /// zablokowanego na zerowym oknie kanału, który sam by nie wrócił.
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

    /// `true` tylko przy pierwszym wywołaniu w tej sesji: przepełnienie kolejki zapisu
    /// (`Error::WriteBacklog`) trafia do dziennika raz, a nie przy każdym klawiszu.
    pub fn first_backlog_report(&self) -> bool {
        !self.backlog.reported.swap(true, Ordering::Relaxed)
    }

    /// Kolejkuje bajty do wysłania; nie czeka na sieć. Błąd oznacza, że kanał jest już martwy.
    pub fn write(&self, data: Vec<u8>) -> Result<()> {
        self.enqueue(ShellCmd::Write(data))
    }

    /// Kolejkuje `line` zakończone "\n" (jak `write`). Niepoprawne polecenie
    /// (`valid_login_command`) daje błąd i niczego nie wysyła.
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
        data.push(b'\n');
        self.write(data)
    }

    pub fn resize(&self, cols: u32, rows: u32) -> Result<()> {
        self.enqueue(ShellCmd::Resize(cols, rows))
    }

    pub async fn close(&self) -> Result<()> {
        let _ = self.failed.set(shell_closed_text());
        // `notify_one` zapamiętuje sygnał, więc pisarz zobaczy go także, gdy jeszcze nie czeka.
        self.stop.notify_one();
        self.writer.close().await.map_err(Into::into)
    }
}

/// Zadanie pisarza: wysyła polecenia z kolejki po kolei, aż do błędu albo końca kolejki.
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
        // Polecenie zwalnia miejsce w kolejce dopiero po wysłaniu (do tej chwili zajmuje pamięć).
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

/// Domyślny limit czasu na połączenie i uwierzytelnienie jednego przystanku, a także na otwarcie
/// powłoki.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Limit czasu rozłączania jednego przystanku (`Session::disconnect`).
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Czeka na `f`, ale najwyżej `limit` czasu, w którym `paused` było fałszywe (czas pytania
/// użytkownika o zaufanie nie jest liczony). `None` oznacza przekroczenie limitu.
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
    /// Łączy przez kolejne przystanki; ostatni element `hops` to cel.
    pub async fn connect(hops: &[Hop], verifier: HostKeyVerifier) -> Result<Self> {
        Self::connect_with_timeout(hops, verifier, CONNECT_TIMEOUT).await
    }

    /// Jak `connect`, ale pytania serwera z keyboard-interactive, na które program nie zna
    /// odpowiedzi (np. kod jednorazowy), trafiają do użytkownika przez `responder`.
    pub async fn connect_interactive(
        hops: &[Hop],
        verifier: HostKeyVerifier,
        responder: KbdResponder,
    ) -> Result<Self> {
        Self::connect_inner(hops, verifier, Some(responder), CONNECT_TIMEOUT).await
    }

    /// Jak `connect`, z własnym limitem czasu na przystanek. Serwer, który przyjmuje połączenie TCP
    /// i milczy, kończy się błędem `Timeout` zamiast wiecznego "Łączenie...".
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
        let mut handles: Vec<Handle<Client>> = Vec::new();
        let mut auth_used = Vec::new();
        let mut notes = Vec::new();
        for (i, hop) in hops.iter().enumerate() {
            let asking = Arc::new(AtomicBool::new(false));
            let target = format!("{}:{}", hop.host, hop.port);
            // Group-exchange zawodzi na starych urządzeniach, które podają w niej grupę DH mniejszą
            // niż dopuszczalna (`russh` zgłasza wtedy samo "Key exchange init failed"), a program
            // woli tę wymianę od stałych grup SHA-1. Po takim błędzie łączymy więc drugi raz bez
            // niej: lista zostaje w tej samej kolejności, tylko bez group-exchange, czyli serwer
            // dostaje najlepszą stałą grupę, którą zna. Błąd powstaje przed sprawdzeniem klucza
            // hosta, więc pytanie o zaufanie nie pojawia się dwa razy.
            let skip_gex = gex_failed(&target);
            let mut handle = match dial(handles.last(), hop, &verifier, &asking, limit, !skip_gex)
                .await?
            {
                Dialed::Connected(handle) => {
                    if skip_gex {
                        notes.push(format!(
                            "{target}: skipped group-exchange key exchange (it failed on the previous connection)"
                        ));
                    }
                    handle
                }
                Dialed::KexFailed if skip_gex => return Err(kex_failed(&target)),
                Dialed::KexFailed => {
                    match dial(handles.last(), hop, &verifier, &asking, limit, false).await {
                        Ok(Dialed::Connected(handle)) => {
                            remember_gex_failed(&target);
                            notes.push(format!(
                                "{target}: group-exchange key exchange failed (the server gave a DH group that is too small or aborted it), connected with a fixed DH group"
                            ));
                            handle
                        }
                        // Bez group-exchange nie ma już wspólnej wymiany kluczy albo zawodzi także
                        // stała grupa: właściwą przyczyną jest pierwszy błąd.
                        Ok(Dialed::KexFailed) | Err(Error::NoCommonAlgorithm { .. }) => {
                            return Err(kex_failed(&target));
                        }
                        Err(e) => return Err(e),
                    }
                }
            };
            let authenticating = authenticate(&mut handle, hop, &asking, responder.as_ref());
            let used = within(authenticating, limit, &asking)
                .await
                .unwrap_or_else(|| Err(Error::Timeout(target.clone())))
                .map_err(|e| {
                    // Dla czytelności błędu przy bastionie.
                    if i + 1 < hops.len() {
                        Error::Protocol(format!("bastion {}: {e}", hop.host))
                    } else {
                        e
                    }
                })?;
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
            handles,
            auth_used,
            limit,
            target,
            notes,
        })
    }

    /// Uwagi z łączenia przeznaczone do dziennika, np. pominięta wymiana kluczy group-exchange.
    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    /// Metoda uwierzytelniania, która zadziałała: po jednym wpisie na przystanek, w kolejności
    /// `hops`.
    pub fn auth_used(&self) -> &[AuthUsed] {
        &self.auth_used
    }

    /// Otwiera powłokę z PTY typu `term` (nazwa niepoprawna według `valid_term` jest zastępowana
    /// przez `DEFAULT_TERM`). Zdarzenia płyną kanałem; kanał zamyka się po zakończeniu sesji.
    /// Serwer, który nie potwierdza kanału w czasie limitu łączenia, daje błąd `Timeout`
    /// (bez limitu karta wisiałaby w "Łączenie..." z połączeniem trzymanym do końca programu).
    pub async fn open_shell(
        &self,
        term: &str,
        cols: u32,
        rows: u32,
    ) -> Result<(ShellHandle, mpsc::Receiver<ShellEvent>)> {
        self.open_pty(term, cols, rows, None).await
    }

    /// Jak `open_shell`, ale w PTY uruchamia `command` (żądanie `exec`) zamiast domyślnej powłoki
    /// konta, np. `powershell.exe` na serwerze OpenSSH dla Windows. Polecenie przechodzi przez
    /// powłokę serwera, więc nie wolno go składać z niezaufanego tekstu.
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
        let target = self.handles.last().expect("co najmniej jeden przystanek");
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
        let (tx, rx) = mpsc::channel(256);
        let failed = Arc::new(std::sync::OnceLock::new());
        let closed = failed.clone();
        let stop = Arc::new(tokio::sync::Notify::new());
        let reader_stop = stop.clone();
        tokio::spawn(async move {
            // Kod wyjścia przekazujemy tylko raz: serwer może powtarzać "exit-status" bez końca,
            // a każde zdarzenie byłoby osobnym komunikatem do interfejsu.
            let mut exited = false;
            while let Some(msg) = reader.wait().await {
                let ev = match msg {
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
            // Kanał zamknięty (przez serwer albo lokalnie): dalsze zapisy mają zwracać błąd.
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

    /// Rozłącza wszystkie przystanki, od celu. Każde rozłączenie ma limit czasu: serwer, który
    /// przestał odbierać, nie może zatrzymać zamykania (połączenie i tak kończy się, gdy znikną
    /// uchwyty).
    pub async fn disconnect(&self) {
        for h in self.handles.iter().rev() {
            let _ = tokio::time::timeout(
                DISCONNECT_TIMEOUT,
                h.disconnect(Disconnect::ByApplication, "", "pl"),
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
            prompt: "pole".into(),
            echo,
        };
        assert_eq!(kbd_round(&[], true), KbdRound::Empty);
        assert_eq!(kbd_round(&[field(false)], true), KbdRound::Password);
        // Hasło już użyte albo go nie ma: kolejne ukryte pole to np. kod jednorazowy.
        assert_eq!(kbd_round(&[field(false)], false), KbdRound::Ask);
        // Pole jawne i runda z kilkoma polami nigdy nie dostają hasła.
        assert_eq!(kbd_round(&[field(true)], true), KbdRound::Ask);
        assert_eq!(
            kbd_round(&[field(false), field(false)], true),
            KbdRound::Ask
        );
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
        // Pierwsza zostaje wymiana kluczy odporna na komputery kwantowe.
        assert_eq!(names[0], "mlkem768x25519-sha256");
        // Opcja starszych algorytmów zachowuje ECDH i dopisuje SHA-1 na końcu.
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
    fn write_backlog_is_bounded() {
        let b = Backlog::default();
        // Pierwszy zapis przechodzi niezależnie od rozmiaru (duże wklejenie).
        assert!(b.reserve(MAX_WRITE_BACKLOG * 2, false));
        assert!(
            !b.reserve(1, false),
            "przy pełnej kolejce kolejne zapisy są odrzucane"
        );
        assert!(
            b.reserve(QUEUED_COST, true),
            "zmiana rozmiaru przechodzi zawsze"
        );
        b.release(MAX_WRITE_BACKLOG * 2);
        b.release(QUEUED_COST);
        // Wiele drobnych zapisów: narzut wpisu liczy się do limitu.
        let small = ShellCmd::Write(vec![0; 8]).cost();
        let fits = MAX_WRITE_BACKLOG / small;
        for _ in 0..fits {
            assert!(b.reserve(small, false));
        }
        assert!(!b.reserve(small, false));
        b.release(small);
        assert!(
            b.reserve(small, false),
            "zwolnione miejsce można zająć ponownie"
        );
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
            // Reszta listy zostaje w tej samej kolejności.
            let kept: Vec<String> = with
                .into_iter()
                .filter(|k| !k.contains("group-exchange"))
                .collect();
            assert_eq!(kept, without);
        }
        // Stałe grupy SHA-1 zostają dla serwerów, które poza group-exchange znają tylko je.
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
    fn no_common_algorithm_suggests_legacy_only_when_it_helps() {
        let list =
            |names: &[&str]| -> Vec<String> { names.iter().map(|n| (*n).to_owned()).collect() };
        // Lista z dziennika: urządzenie zna tylko wymiany SHA-1.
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

        // Starsze algorytmy już włączone albo serwer zna tylko coś, czego program nie ma wcale.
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

        // Szyfry i MAC też mają starsze odpowiedniki, klucze hosta nie.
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
        let other = russh::keys::Error::IO(std::io::Error::other("inny błąd"));
        assert_eq!(agent_error_text(&other), "inny błąd");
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
