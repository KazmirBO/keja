//! Client of the `rdp-worker` process: starts it and translates commands and events.
//!
//! IronRDP runs in a separate process, because its dependencies do not fit in one `Cargo.lock` with
//! `russh`. The password goes to the process through stdin, not through arguments.

use std::io::{self, Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use tokio::sync::mpsc::Sender;

pub use rdp_proto::{
    CardRedirect, ClipKind, ConnectParams, FromWorker, Image, LinkProfile, Pointer, RemoteFile,
    ToWorker, clipfmt,
};

/// Capacity of the event queue between the thread that reads the stdout of the process and the
/// receiver. The queue is bounded on purpose: when the receiver does not keep up (e.g. the
/// interface draws the image slowly), the thread waits, the pipe fills up, the process stops
/// reading from the network and the RDP server slows down, instead of image frames (up to 16 MiB
/// each) growing in memory without a limit. It is short, because everything in it is an old image
/// that the user still has to wait for.
pub const EVENT_QUEUE: usize = 2;

/// Name of the executable of the process next to the application.
const WORKER_NAME: &str = if cfg!(windows) {
    "keja-rdp-worker.exe"
} else {
    "keja-rdp-worker"
};

#[derive(Debug)]
pub enum Event {
    Worker(FromWorker),
    Image(Image),
    /// Bitmap of the mouse pointer from the server (a local cursor); the default and the hidden
    /// pointer come as `Worker(PointerDefault)` and `Worker(PointerHidden)`.
    Pointer(Pointer),
    /// Data of the remote clipboard (the answer to `ClipFetch`).
    Clip {
        kind: rdp_proto::ClipKind,
        data: Vec<u8>,
    },
}

/// Looks for the process: the `MRM_RDP_WORKER` variable, then the file next to the application or
/// (in a development build) the freshly built process from the `tools/rdp` workspace; `pick_worker`
/// sets the order of these two.
pub fn find_worker() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("MRM_RDP_WORKER").map(PathBuf::from)
        && p.is_file()
    {
        return Some(p);
    }
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let sibling = Some(dir.join(WORKER_NAME)).filter(|p| p.is_file());
    // Development mode: the application in `target/<profile>/`, the process in the separate
    // `tools/rdp` workspace.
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

/// Choice of the process among the candidates. In a development build the process built in
/// `tools/rdp/target` comes first: the file next to the application is there a copy of the sidecar
/// from `crates/app/binaries`, which the application build carries over without refreshing, so
/// after changes to the process the old version stayed and the application silently ran without the
/// newer features. In a release only the file next to the application counts.
fn pick_worker(sibling: Option<PathBuf>, dev: Option<PathBuf>, debug: bool) -> Option<PathBuf> {
    if debug { dev.or(sibling) } else { sibling }
}

/// Whether the first message of the process is a greeting with a matching protocol version.
fn greeting_ok(first: &FromWorker) -> bool {
    matches!(first, FromWorker::Hello { protocol } if *protocol == rdp_proto::PROTOCOL)
}

/// The process and the application come from one package, so in a release they differ only when the
/// package was updated under a running application.
fn mismatch_message(worker: &Path, development: bool) -> String {
    if !development {
        return lang::pick(
            "Keja was updated while it was running, and this window is still the old version. Close Keja and start it again.",
            "Keja została zaktualizowana w trakcie działania, a to okno to nadal stara wersja. Zamknij Keję i uruchom ją ponownie.",
        )
        .to_owned();
    }
    lang::tr!(
        "The RDP process ({}) is a different version than the application. Build it again: cargo build --manifest-path tools/rdp/Cargo.toml (package: scripts/build-release.sh).",
        "Proces RDP ({}) jest w innej wersji niż aplikacja. Zbuduj go ponownie: cargo build --manifest-path tools/rdp/Cargo.toml (pakiet: scripts/build-release.sh).",
        worker.display()
    )
}

/// Exit code of a program that the dynamic loader of Linux could not start.
const LOADER_FAILED: i32 = 127;
/// How long to wait for the end of stderr once the process has ended.
const STDERR_WAIT: Duration = Duration::from_millis(500);
/// The kept end of stderr.
const STDERR_TAIL: usize = 2048;

/// Passes stderr of the process on to that of the application and keeps its end, which comes
/// through the receiver when the process closes it. The end is for recognizing a failed start only:
/// the text of a panic may quote session data, so it must not reach the log or the interface.
fn tail_of(mut stderr: impl Read + Send + 'static) -> Receiver<Vec<u8>> {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let mut tail = Vec::new();
        let mut buf = [0u8; 1024];
        while let Ok(n @ 1..) = stderr.read(&mut buf) {
            let _ = io::stderr().write_all(&buf[..n]);
            tail.extend_from_slice(&buf[..n]);
            let extra = tail.len().saturating_sub(STDERR_TAIL);
            tail.drain(..extra);
        }
        let _ = tx.send(tail);
    });
    rx
}

/// Name of the library from the message of the loader: `<program>: error while loading shared
/// libraries: <library>: cannot open shared object file: ...` (glibc).
fn missing_library(stderr: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stderr);
    let (_, rest) = text.split_once("error while loading shared libraries: ")?;
    let name = rest.split(':').next()?.trim();
    let plausible = !name.is_empty()
        && name.len() <= 128
        && name.chars().all(|c| c.is_ascii_graphic() && c != '/');
    plausible.then(|| name.to_owned())
}

struct Inner {
    stdin: Mutex<Option<ChildStdin>>,
    child: Mutex<Child>,
}

/// The processes started by this program, for `end_all`; the ended ones are dropped at the next start
/// of a process.
static STARTED: Mutex<Vec<Weak<Inner>>> = Mutex::new(Vec::new());

fn started() -> Vec<Arc<Inner>> {
    let mut list = STARTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    list.retain(|p| p.strong_count() > 0);
    list.iter().filter_map(Weak::upgrade).collect()
}

/// Waits at most `limit` for the RDP processes of this program to end and kills the ones that are
/// left; returns their number. The installer on Windows needs it, because it cannot replace the file
/// of a running process. It blocks, so it must not run on a runtime thread.
pub fn end_all(limit: Duration) -> usize {
    end(started(), limit)
}

fn end(mut processes: Vec<Arc<Inner>>, limit: Duration) -> usize {
    for p in &processes {
        // The end of stdin ends the process. A lock that is taken means that something still writes
        // there; such a process ends by itself or below.
        if let Ok(mut stdin) = p.stdin.try_lock() {
            *stdin = None;
        }
    }
    wait_ended(&mut processes, limit);
    let late = processes.len();
    for p in &processes {
        if let Ok(mut c) = p.child.lock() {
            let _ = c.kill();
        }
    }
    wait_ended(&mut processes, KILL_WAIT);
    late
}

/// How long to wait for a killed process to disappear.
const KILL_WAIT: Duration = Duration::from_secs(2);

/// Leaves only the processes that have not ended within `limit`.
fn wait_ended(processes: &mut Vec<Arc<Inner>>, limit: Duration) {
    let until = Instant::now() + limit;
    loop {
        processes.retain(|p| {
            p.child
                .lock()
                .is_ok_and(|mut c| matches!(c.try_wait(), Ok(None)))
        });
        if processes.is_empty() || Instant::now() >= until {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Handle to a running RDP process. Dropping the last clone ends the process.
#[derive(Clone)]
pub struct RdpClient {
    inner: Arc<Inner>,
}

impl RdpClient {
    /// Starts the process and sends `Connect`. The events go to `events` until the end of the
    /// process. The `events` queue should have the capacity `EVENT_QUEUE`; when full it pauses
    /// reading from the process.
    pub fn spawn(worker: &Path, params: ConnectParams, events: Sender<Event>) -> io::Result<Self> {
        let mut cmd = Command::new(worker);
        // The messages of the process (errors, notices, the close reason) are in the language from
        // the moment the session was started; the log of the process is always in English.
        cmd.arg(format!("--lang={}", lang::current().code()));
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // The process is a console application: without this flag Windows would open a console
        // window for every session, and closing it would end the session.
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
        let stderr = child.stderr.take().map(tail_of);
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
        {
            let mut list = STARTED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            list.retain(|p| p.strong_count() > 0);
            list.push(Arc::downgrade(&inner));
        }
        match client.send(&ToWorker::Connect(params)) {
            // The process already ended (e.g. a missing library): the thread below says why.
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {}
            sent => sent?,
        }

        // The thread holds only a weak reference, so that dropping the last `RdpClient` ends the
        // process.
        let inner = Arc::downgrade(&inner);
        let worker = worker.to_owned();
        std::thread::spawn(move || {
            let mut finished = false;
            // The first message must be a greeting with a matching protocol version; otherwise the
            // session ends with a clear error before an incompatible process starts silently
            // skipping commands.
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
                            let message = mismatch_message(&worker, cfg!(debug_assertions));
                            let _ =
                                events.blocking_send(Event::Worker(FromWorker::Error { message }));
                            break;
                        }
                        // A repeated greeting carries nothing new.
                        Ok(FromWorker::Hello { .. }) => continue,
                        Ok(ev) => {
                            finished |=
                                matches!(ev, FromWorker::Closed { .. } | FromWorker::Error { .. });
                            if events.blocking_send(Event::Worker(ev)).is_err() {
                                break;
                            }
                        }
                        // An unknown or damaged message: a trace in the log, without the content of
                        // the frame.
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
                let status = inner.upgrade().and_then(|i| reap(&i));
                let missing = status
                    .filter(|s| cfg!(target_os = "linux") && s.code() == Some(LOADER_FAILED))
                    .and_then(|_| stderr?.recv_timeout(STDERR_WAIT).ok())
                    .and_then(|tail| missing_library(&tail));
                let message = match status {
                    _ if missing.is_some() => {
                        let library = missing.unwrap_or_default();
                        lang::tr!(
                            "the RDP process did not start: the system library {library} is missing. Install the package that provides it (the requirements are in the README)",
                            "proces RDP nie wystartował: brakuje biblioteki systemowej {library}. Zainstaluj pakiet, który ją zawiera (wymagania są w README)"
                        )
                    }
                    // The status names the code or, outside Windows, the signal: out of memory and
                    // a crash look the same without it.
                    Some(s) => lang::tr!(
                        "the RDP process ended unexpectedly ({s})",
                        "proces RDP zakończył się nieoczekiwanie ({s})"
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

    /// Asks the process to close and, should it not make it in time, ends it after a short delay.
    pub fn close(&self) {
        // We arm the kill before sending `Close`: `send` writes under the stdin lock and blocks
        // when the pipe is full (the process is stuck), and only killing the process interrupts the
        // write.
        let inner = self.inner.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(3));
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

/// Waits a moment for the end of the process (without holding the lock, so that `close` can work)
/// and then ends it. Without this a damaged frame with a live process hung the thread in `wait()`
/// forever.
fn reap(inner: &Inner) -> Option<ExitStatus> {
    for _ in 0..20 {
        if let Ok(mut c) = inner.child.lock()
            && let Ok(Some(status)) = c.try_wait()
        {
            return Some(status);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut c = inner.child.lock().ok()?;
    let _ = c.kill();
    c.wait().ok()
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
        // Release: only the file next to the application, never the development directory.
        assert_eq!(pick_worker(sibling(), dev(), false), sibling());
        assert_eq!(pick_worker(None, dev(), false), None);
    }

    #[test]
    fn missing_library_is_read_from_the_message_of_the_loader() {
        let message = b"/usr/bin/keja-rdp-worker: error while loading shared libraries: libgstapp-1.0.so.0: cannot open shared object file: No such file or directory\n";
        assert_eq!(
            missing_library(message).as_deref(),
            Some("libgstapp-1.0.so.0")
        );
        assert_eq!(missing_library(b"thread 'main' panicked"), None);
        // Only the end of a long stderr is kept.
        let text = [vec![b'x'; STDERR_TAIL], b"end".to_vec()].concat();
        let tail = tail_of(io::Cursor::new(text)).recv().unwrap();
        assert_eq!(tail.len(), STDERR_TAIL);
        assert!(tail.ends_with(b"end"));
    }

    #[test]
    fn worker_must_greet_with_matching_protocol() {
        assert!(greeting_ok(&FromWorker::Hello {
            protocol: rdp_proto::PROTOCOL
        }));
        assert!(!greeting_ok(&FromWorker::Hello {
            protocol: rdp_proto::PROTOCOL + 1
        }));
        // The old process started with the certificate, without a greeting.
        assert!(!greeting_ok(&FromWorker::Cert {
            fingerprint: "aa".into(),
            subject: String::new(),
        }));
        let worker = Path::new("/x/rdp-worker");
        assert!(mismatch_message(worker, true).contains("/x/rdp-worker"));
        // A user of the package gets what to do, not a build command.
        let release = mismatch_message(worker, false);
        assert!(release.contains("start it again") && !release.contains("cargo"));
    }

    /// Starts a shell script in place of the process; the caller removes the directory.
    #[cfg(unix)]
    fn spawn_script(
        name: &str,
        body: &str,
    ) -> (RdpClient, tokio::sync::mpsc::Receiver<Event>, PathBuf) {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("mrm-rdp-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("rdp-worker");
        std::fs::write(&script, format!("#!/bin/sh\n{body}\n")).unwrap();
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
            hardware_decoding: true,
            tunnel_port: None,
            audio: false,
            scale: 100,
            window: None,
            modern_tls: false,
        };
        let (tx, rx) = tokio::sync::mpsc::channel(EVENT_QUEUE);
        // A freshly written script is sometimes "busy" for a moment (ETXTBSY) when another test
        // forks a process.
        let mut attempts = 0;
        loop {
            match RdpClient::spawn(&script, params.clone(), tx.clone()) {
                Ok(client) => return (client, rx, dir),
                Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy && attempts < 50 => {
                    attempts += 1;
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => panic!("{e}"),
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_process_without_a_system_library_names_the_library() {
        let (_client, mut rx, dir) = spawn_script(
            "library",
            "echo \"rdp-worker: error while loading shared libraries: libgstapp-1.0.so.0: cannot open shared object file\" >&2\nexit 127",
        );
        let Some(Event::Worker(FromWorker::Error { message })) = rx.blocking_recv() else {
            panic!("no error");
        };
        assert!(message.contains("libgstapp-1.0.so.0"), "{message}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A process that does not read stdin while the pipe is full: `close` must not hang, and the
    /// process is to be killed after the delay.
    #[cfg(unix)]
    #[test]
    fn close_kills_worker_even_when_stdin_pipe_is_full() {
        let (client, _rx, dir) = spawn_script("close", "exec sleep 100");
        // Fills the pipe: the write blocks with the stdin lock held.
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
        assert!(exited, "the process should be killed after the delay");
        closer.join().unwrap();
        filler.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Before the installer replaces the files: a process that ends with its stdin is waited for, and
    /// one that does not is killed.
    #[cfg(unix)]
    #[test]
    fn processes_are_ended_before_an_update() {
        let (polite, _rx1, dir1) = spawn_script("polite", "cat > /dev/null");
        let (stuck, _rx2, dir2) = spawn_script("stuck", "exec sleep 100");
        let ended = |c: &RdpClient| {
            let mut child = c.inner.child.lock().unwrap();
            matches!(child.try_wait(), Ok(Some(_)))
        };
        // The ones of the other tests must not be touched, so not `end_all` here.
        for c in [&polite, &stuck] {
            assert!(started().iter().any(|p| Arc::ptr_eq(p, &c.inner)));
        }
        assert_eq!(end(vec![polite.inner.clone()], Duration::from_secs(60)), 0);
        assert!(ended(&polite));
        assert!(!ended(&stuck));
        assert_eq!(
            end(vec![stuck.inner.clone()], Duration::from_millis(200)),
            1
        );
        assert!(ended(&stuck));
        for dir in [dir1, dir2] {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
