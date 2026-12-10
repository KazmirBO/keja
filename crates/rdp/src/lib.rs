//! Klient procesu `rdp-worker`: uruchamia go, tłumaczy polecenia i zdarzenia.
//!
//! IronRDP działa w osobnym procesie, bo jego zależności nie mieszczą się w jednym `Cargo.lock`
//! z `russh`. Hasło trafia do procesu przez stdin, nie przez argumenty.

use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc::Sender;

pub use rdp_proto::{
    CardRedirect, ClipKind, ConnectParams, FromWorker, Image, LinkProfile, Pointer, RemoteFile,
    ToWorker, clipfmt,
};

/// Pojemność kolejki zdarzeń między wątkiem czytającym stdout procesu a odbiorcą. Kolejka jest
/// ograniczona celowo: gdy odbiorca nie nadąża (np. interfejs wolno rysuje obraz), wątek czeka,
/// potok się zapełnia, proces przestaje czytać z sieci i serwer RDP zwalnia, zamiast żeby ramki
/// obrazu (do 16 MiB każda) rosły w pamięci bez limitu.
pub const EVENT_QUEUE: usize = 8;

/// Nazwa pliku wykonywalnego procesu obok aplikacji.
const WORKER_NAME: &str = if cfg!(windows) {
    "keja-rdp-worker.exe"
} else {
    "keja-rdp-worker"
};

#[derive(Debug)]
pub enum Event {
    Worker(FromWorker),
    Image(Image),
    /// Bitmapa wskaźnika myszy z serwera (lokalny kursor); wskaźnik domyślny i ukryty przychodzą
    /// jako `Worker(PointerDefault)` i `Worker(PointerHidden)`.
    Pointer(Pointer),
    /// Dane zdalnego schowka (odpowiedź na `ClipFetch`).
    Clip {
        kind: rdp_proto::ClipKind,
        data: Vec<u8>,
    },
}

/// Szuka procesu: zmienna `MRM_RDP_WORKER`, potem plik obok aplikacji albo (w wersji deweloperskiej)
/// świeżo zbudowany proces z workspace `tools/rdp`; kolejność tych dwóch ustala `pick_worker`.
pub fn find_worker() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("MRM_RDP_WORKER").map(PathBuf::from)
        && p.is_file()
    {
        return Some(p);
    }
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let sibling = Some(dir.join(WORKER_NAME)).filter(|p| p.is_file());
    // Tryb deweloperski: aplikacja w `target/<profil>/`, proces w osobnym workspace `tools/rdp`.
    let dev = (|| {
        let name = if cfg!(windows) {
            "rdp-worker.exe"
        } else {
            "rdp-worker"
        };
        let path = dir
            .parent()?
            .parent()?
            .join("tools/rdp/target")
            .join(dir.file_name()?)
            .join(name);
        path.is_file().then_some(path)
    })();
    pick_worker(sibling, dev, cfg!(debug_assertions))
}

/// Wybór procesu spośród kandydatów. W wersji deweloperskiej pierwszeństwo ma proces zbudowany
/// w `tools/rdp/target`: plik obok aplikacji jest tam kopią sidecara z `crates/app/binaries`, którą
/// budowa aplikacji przenosi bez odświeżania, więc po zmianach procesu zostawała stara wersja
/// i aplikacja po cichu działała bez nowszych funkcji. W wydaniu liczy się tylko plik obok aplikacji.
fn pick_worker(sibling: Option<PathBuf>, dev: Option<PathBuf>, debug: bool) -> Option<PathBuf> {
    if debug { dev.or(sibling) } else { sibling }
}

/// Czy pierwsza wiadomość procesu to powitanie ze zgodną wersją protokołu.
fn greeting_ok(first: &FromWorker) -> bool {
    matches!(first, FromWorker::Hello { protocol } if *protocol == rdp_proto::PROTOCOL)
}

fn mismatch_message(worker: &Path) -> String {
    lang::tr!(
        "The RDP process ({}) is a different version than the application. Build it again: cargo build --manifest-path tools/rdp/Cargo.toml (package: scripts/build-release.sh).",
        "Proces RDP ({}) jest w innej wersji niż aplikacja. Zbuduj go ponownie: cargo build --manifest-path tools/rdp/Cargo.toml (pakiet: scripts/build-release.sh).",
        worker.display()
    )
}

struct Inner {
    stdin: Mutex<Option<ChildStdin>>,
    child: Mutex<Child>,
}

/// Uchwyt do działającego procesu RDP. Zamknięcie ostatniego klona kończy proces.
#[derive(Clone)]
pub struct RdpClient {
    inner: Arc<Inner>,
}

impl RdpClient {
    /// Uruchamia proces i wysyła `Connect`. Zdarzenia trafiają do `events` aż do końca procesu.
    /// Kolejka `events` powinna mieć pojemność `EVENT_QUEUE`; zapełniona wstrzymuje odczyt z procesu.
    pub fn spawn(worker: &Path, params: ConnectParams, events: Sender<Event>) -> io::Result<Self> {
        let mut cmd = Command::new(worker);
        // Komunikaty procesu (błędy, powiadomienia, powód zamknięcia) są w języku z chwili
        // uruchomienia sesji; dziennik procesu jest zawsze po angielsku.
        cmd.arg(format!("--lang={}", lang::current().code()));
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        // Proces jest aplikacją konsolową: bez tej flagi Windows otwierałby okno konsoli przy każdej
        // sesji, a jego zamknięcie kończyłoby sesję.
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = cmd.spawn()?;
        let mut stdout = child.stdout.take().ok_or_else(|| {
            io::Error::other(lang::pick(
                "the process has no stdout",
                "brak stdout procesu",
            ))
        })?;
        let stdin = child.stdin.take().ok_or_else(|| {
            io::Error::other(lang::pick("the process has no stdin", "brak stdin procesu"))
        })?;
        let inner = Arc::new(Inner {
            stdin: Mutex::new(Some(stdin)),
            child: Mutex::new(child),
        });
        let client = Self {
            inner: inner.clone(),
        };
        client.send(&ToWorker::Connect(params))?;

        // Wątek trzyma tylko słabą referencję, żeby zwolnienie ostatniego `RdpClient` kończyło proces.
        let inner = Arc::downgrade(&inner);
        let worker = worker.to_owned();
        std::thread::spawn(move || {
            let mut finished = false;
            // Pierwsza wiadomość musi być powitaniem ze zgodną wersją protokołu; inaczej sesja kończy
            // się czytelnym błędem, zanim niezgodny proces zacznie po cichu pomijać polecenia.
            let mut greeted = false;
            loop {
                match rdp_proto::read_message(&mut stdout) {
                    Ok(Some(rdp_proto::Message::Json(bytes))) => match rdp_proto::parse_json::<
                        FromWorker,
                    >(&bytes)
                    {
                        Ok(ev) if !greeted && greeting_ok(&ev) => greeted = true,
                        Ok(_) | Err(_) if !greeted => {
                            finished = true;
                            let message = mismatch_message(&worker);
                            let _ =
                                events.blocking_send(Event::Worker(FromWorker::Error { message }));
                            break;
                        }
                        // Powtórne powitanie nie niesie nic nowego.
                        Ok(FromWorker::Hello { .. }) => continue,
                        Ok(ev) => {
                            finished |=
                                matches!(ev, FromWorker::Closed { .. } | FromWorker::Error { .. });
                            if events.blocking_send(Event::Worker(ev)).is_err() {
                                break;
                            }
                        }
                        // Nieznany albo uszkodzony komunikat: ślad w dzienniku, bez treści ramki.
                        Err(_) => {
                            let message = "unknown message from the RDP process".to_string();
                            if events
                                .blocking_send(Event::Worker(FromWorker::Log { message }))
                                .is_err()
                            {
                                break;
                            }
                        }
                    },
                    Ok(Some(rdp_proto::Message::Clip { kind, data })) => {
                        if events.blocking_send(Event::Clip { kind, data }).is_err() {
                            break;
                        }
                    }
                    Ok(Some(rdp_proto::Message::Pointer(p))) => {
                        if events.blocking_send(Event::Pointer(p)).is_err() {
                            break;
                        }
                    }
                    Ok(Some(rdp_proto::Message::Image(img))) => {
                        if events.blocking_send(Event::Image(img)).is_err() {
                            break;
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            if !finished {
                let code = inner.upgrade().and_then(|i| reap(&i));
                let message = match code {
                    Some(c) => lang::tr!(
                        "the RDP process ended unexpectedly (code {c})",
                        "proces RDP zakończył się nieoczekiwanie (kod {c})"
                    ),
                    None => lang::pick(
                        "the RDP process ended unexpectedly",
                        "proces RDP zakończył się nieoczekiwanie",
                    )
                    .to_owned(),
                };
                let _ = events.blocking_send(Event::Worker(FromWorker::Error { message }));
            }
        });
        Ok(client)
    }

    pub fn send(&self, cmd: &ToWorker) -> io::Result<()> {
        let mut guard = self
            .inner
            .stdin
            .lock()
            .map_err(|_| io::Error::other(lang::pick("poisoned lock", "zatruta blokada")))?;
        match guard.as_mut() {
            Some(stdin) => match cmd {
                ToWorker::ClipData { kind, data } => rdp_proto::write_clip(stdin, *kind, data),
                other => rdp_proto::write_json(stdin, other),
            },
            None => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                lang::pick("the session is closed", "sesja jest zamknięta"),
            )),
        }
    }

    /// Prosi proces o zamknięcie, a gdyby nie zdążył, kończy go po krótkiej zwłoce.
    pub fn close(&self) {
        // Zabicie uzbrajamy przed wysłaniem `Close`: `send` pisze pod blokadą stdin i przy
        // zapełnionym potoku (proces stoi) blokuje się, a dopiero zabicie procesu przerywa zapis.
        let inner = self.inner.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(3));
            if let Ok(mut c) = inner.child.lock() {
                let _ = c.kill();
                let _ = c.wait();
            }
        });
        let _ = self.send(&ToWorker::Close);
        if let Ok(mut s) = self.inner.stdin.lock() {
            *s = None;
        }
    }
}

/// Czeka chwilę na koniec procesu (bez trzymania blokady, żeby `close` mógł działać), a potem go
/// kończy. Bez tego uszkodzona ramka przy żywym procesie zawieszała wątek w `wait()` na zawsze.
fn reap(inner: &Inner) -> Option<i32> {
    for _ in 0..20 {
        if let Ok(mut c) = inner.child.lock()
            && let Ok(Some(status)) = c.try_wait()
        {
            return status.code();
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let mut c = inner.child.lock().ok()?;
    let _ = c.kill();
    c.wait().ok()?.code()
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Ok(mut c) = self.child.lock() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn development_build_prefers_freshly_built_worker_over_stale_sidecar_copy() {
        let sibling = || Some(PathBuf::from("target/debug/keja-rdp-worker"));
        let dev = || Some(PathBuf::from("tools/rdp/target/debug/rdp-worker"));
        assert_eq!(pick_worker(sibling(), dev(), true), dev());
        assert_eq!(pick_worker(sibling(), None, true), sibling());
        // Wydanie: tylko plik obok aplikacji, nigdy katalog deweloperski.
        assert_eq!(pick_worker(sibling(), dev(), false), sibling());
        assert_eq!(pick_worker(None, dev(), false), None);
    }

    #[test]
    fn worker_must_greet_with_matching_protocol() {
        assert!(greeting_ok(&FromWorker::Hello {
            protocol: rdp_proto::PROTOCOL
        }));
        assert!(!greeting_ok(&FromWorker::Hello {
            protocol: rdp_proto::PROTOCOL + 1
        }));
        // Stary proces zaczynał od certyfikatu, bez powitania.
        assert!(!greeting_ok(&FromWorker::Cert {
            fingerprint: "aa".into(),
            subject: String::new(),
        }));
        assert!(mismatch_message(Path::new("/x/rdp-worker")).contains("/x/rdp-worker"));
    }

    /// Proces, który nie czyta stdin, a potok jest zapełniony: `close` nie może się zawiesić,
    /// a proces ma zostać zabity po zwłoce.
    #[cfg(unix)]
    #[test]
    fn close_kills_worker_even_when_stdin_pipe_is_full() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, Instant};

        let dir = std::env::temp_dir().join(format!("mrm-rdp-close-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("rdp-worker");
        std::fs::write(&script, "#!/bin/sh\nexec sleep 100\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let params = ConnectParams {
            host: "127.0.0.1".into(),
            port: 3389,
            username: "u".into(),
            domain: None,
            password: "p".into(),
            kerberos: false,
            kdc: None,
            width: 800,
            height: 600,
            profile: LinkProfile::Fast,
            webauthn: false,
            smartcard: CardRedirect::Off,
        };
        let (tx, _rx) = tokio::sync::mpsc::channel(EVENT_QUEUE);
        // Świeżo zapisany skrypt bywa chwilowo "zajęty" (ETXTBSY), gdy inny test forkuje proces.
        let mut attempts = 0;
        let client = loop {
            match RdpClient::spawn(&script, params.clone(), tx.clone()) {
                Ok(c) => break c,
                Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy && attempts < 50 => {
                    attempts += 1;
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => panic!("{e}"),
            }
        };
        // Zapełnia potok: zapis blokuje się z trzymaną blokadą stdin.
        let writer = client.clone();
        let filler =
            std::thread::spawn(
                move || {
                    while writer.send(&ToWorker::MouseMove { x: 1, y: 2 }).is_ok() {}
                },
            );
        std::thread::sleep(Duration::from_millis(500));
        let closer = std::thread::spawn({
            let c = client.clone();
            move || c.close()
        });
        let start = Instant::now();
        let mut exited = false;
        while start.elapsed() < Duration::from_secs(10) {
            if let Ok(mut c) = client.inner.child.lock()
                && matches!(c.try_wait(), Ok(Some(_)))
            {
                exited = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(exited, "proces powinien zostać zabity po zwłoce");
        closer.join().unwrap();
        filler.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
