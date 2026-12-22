//! Integration test on a local `freerdp-shadow-cli` server with NLA (NTLM). It requires a built
//! process (`cargo build --manifest-path tools/rdp/Cargo.toml`), `freerdp-shadow-cli`, `openssl`
//! with the legacy provider (MD4) and an X11 display. Without them the test ends without an error.
//! The server shares only a 200x200 px rectangle, and the images stay in the memory of the test.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use rdp::{ConnectParams, Event, FromWorker, LinkProfile, RdpClient, ToWorker};
use tokio::sync::mpsc::{Receiver, channel};

struct Server {
    child: Child,
    port: u16,
    dir: PathBuf,
    password: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let log = std::fs::read_to_string(self.dir.join("server.log")).unwrap_or_default();
            let tail: Vec<&str> = log.lines().rev().take(12).collect();
            eprintln!(
                "--- server log (end) ---\n{}",
                tail.into_iter().rev().collect::<Vec<_>>().join("\n")
            );
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn which(bin: &str) -> Option<PathBuf> {
    std::env::var_os("PATH")?
        .to_string_lossy()
        .split(':')
        .map(|d| Path::new(d).join(bin))
        .find(|p| p.is_file())
}

fn worker() -> Option<PathBuf> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/rdp/target/debug/rdp-worker");
    p.is_file().then_some(p)
}

fn start_server() -> Option<Server> {
    let shadow = which("freerdp-shadow-cli")?;
    which("openssl")?;
    std::env::var_os("DISPLAY")?;
    // The tests run in parallel in one process, so the directory must be unique for every server.
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("mrm-rdp-test-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let shadow_dir = dir.join("cfg/freerdp/shadow");
    std::fs::create_dir_all(&shadow_dir).ok()?;

    let ok = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=127.0.0.1",
            "-keyout",
        ])
        .arg(shadow_dir.join("shadow.key"))
        .arg("-out")
        .arg(shadow_dir.join("shadow.crt"))
        .stderr(Stdio::null())
        .status()
        .ok()?
        .success();
    if !ok {
        return None;
    }
    // One-time password from /dev/urandom; openssl computes the NT hash (MD4 from the legacy
    // provider).
    let mut raw = [0u8; 9];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").ok()?, &mut raw).ok()?;
    let password: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let utf16: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut md4 = Command::new("openssl")
        .args([
            "dgst",
            "-md4",
            "-provider",
            "legacy",
            "-provider",
            "default",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    std::io::Write::write_all(md4.stdin.as_mut()?, &utf16).ok()?;
    drop(md4.stdin.take());
    let out = md4.wait_with_output().ok()?;
    let hash = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .last()?
        .to_owned();
    if hash.len() != 32 {
        return None;
    }
    let sam = dir.join("SAM");
    std::fs::write(
        &sam,
        format!("tester:WORKGROUP:{}:{hash}:::\n", "0".repeat(32)),
    )
    .ok()?;

    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .ok()?
        .local_addr()
        .ok()?
        .port();
    let child = Command::new(shadow)
        .env("XDG_CONFIG_HOME", dir.join("cfg"))
        .arg(format!("/port:{port}"))
        .arg("/bind-address:127.0.0.1")
        .arg(format!("/sam-file:{}", sam.display()))
        .arg("/rect:0,0,200,200")
        .arg("/log-level:INFO")
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(dir.join("server.log")).ok()?)
        .spawn()
        .ok()?;
    let server = Server {
        child,
        port,
        dir,
        password,
    };
    for _ in 0..60 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return Some(server);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

/// Proxy in front of the test server that knows only old cipher suites in TLS
/// (`legacy_tls_proxy.py`). It requires `python3`.
struct LegacyProxy {
    child: Child,
    port: u16,
}

impl Drop for LegacyProxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_legacy_proxy(server: &Server) -> Option<LegacyProxy> {
    let python = which("python3")?;
    let shadow_dir = server.dir.join("cfg/freerdp/shadow");
    let mut child = Command::new(python)
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/legacy_tls_proxy.py"))
        .arg(server.port.to_string())
        .arg(shadow_dir.join("shadow.crt"))
        .arg(shadow_dir.join("shadow.key"))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut line = String::new();
    let read = std::io::BufRead::read_line(
        &mut std::io::BufReader::new(child.stdout.take()?),
        &mut line,
    );
    let port = read.ok().and_then(|_| line.trim().parse().ok());
    let mut proxy = LegacyProxy { child, port: 0 };
    proxy.port = port?;
    Some(proxy)
}

fn params(s: &Server, password: &str) -> ConnectParams {
    params_with(s, password, LinkProfile::Fast)
}

fn params_with(s: &Server, password: &str, profile: LinkProfile) -> ConnectParams {
    ConnectParams {
        host: "127.0.0.1".into(),
        port: s.port,
        username: "tester".into(),
        domain: Some("WORKGROUP".into()),
        password: password.into(),
        kerberos: false,
        kdc: None,
        width: 200,
        height: 200,
        profile,
        webauthn: false,
        smartcard: rdp::CardRedirect::Off,
        hardware_decoding: true,
        tunnel_port: None,
        audio: false,
        scale: 100,
    }
}

async fn next(rx: &mut Receiver<Event>) -> Event {
    tokio::time::timeout(Duration::from_secs(30), rx.recv())
        .await
        .expect("timeout")
        .expect("channel closed")
}

#[tokio::test]
async fn nla_login_delivers_frames_and_accepts_input() {
    let (Some(worker), Some(server)) = (worker(), start_server()) else {
        return eprintln!("skipped: no rdp-worker process, freerdp-shadow-cli, openssl or DISPLAY");
    };
    let (tx, mut rx) = channel(rdp::EVENT_QUEUE);
    let client = RdpClient::spawn(&worker, params(&server, &server.password), tx).unwrap();

    let Event::Worker(FromWorker::Cert { fingerprint, .. }) = next(&mut rx).await else {
        panic!("expected Cert")
    };
    assert_eq!(
        fingerprint.split(':').count(),
        32,
        "SHA-256 in hex with colons: {fingerprint}"
    );
    client.send(&ToWorker::Trust { accept: true }).unwrap();

    let mut connected = false;
    let mut pixels = 0usize;
    // The graphics pipeline (EGFX) must be negotiated: the image then comes through it, not as
    // bitmaps.
    let mut graphics_pipeline = false;
    while !(connected && pixels > 0 && graphics_pipeline) {
        match next(&mut rx).await {
            Event::Worker(FromWorker::Connected { width, height }) => {
                assert!(width > 0 && height > 0);
                connected = true;
            }
            Event::Worker(FromWorker::Error { message }) => panic!("process error: {message}"),
            Event::Worker(FromWorker::Log { message }) => {
                eprintln!("log: {message}");
                graphics_pipeline |= message.starts_with("graphics pipeline: the server confirmed");
            }
            Event::Image(img) => pixels += img.rgba.len(),
            Event::Worker(_) | Event::Clip { .. } | Event::Pointer(_) => {}
        }
    }
    client.send(&ToWorker::MouseMove { x: 10, y: 10 }).unwrap();
    client
        .send(&ToWorker::Key {
            scancode: 0x2a,
            extended: false,
            down: true,
        })
        .unwrap();
    client
        .send(&ToWorker::Key {
            scancode: 0x2a,
            extended: false,
            down: false,
        })
        .unwrap();
    // A resize request must not break the session, even when the server does not support Display
    // Control.
    client
        .send(&ToWorker::Resize {
            width: 320,
            height: 240,
            scale: 100,
        })
        .unwrap();
    client.send(&ToWorker::Close).unwrap();
    loop {
        match next(&mut rx).await {
            Event::Worker(FromWorker::Closed { .. }) => break,
            Event::Worker(FromWorker::Error { message }) => {
                panic!("error while closing: {message}")
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn wrong_password_is_reported_as_error() {
    let (Some(worker), Some(server)) = (worker(), start_server()) else {
        return eprintln!("skipped: no rdp-worker process, freerdp-shadow-cli, openssl or DISPLAY");
    };
    let (tx, mut rx) = channel(rdp::EVENT_QUEUE);
    let client = RdpClient::spawn(&worker, params(&server, "wrong-pass"), tx).unwrap();
    assert!(matches!(
        next(&mut rx).await,
        Event::Worker(FromWorker::Cert { .. })
    ));
    client.send(&ToWorker::Trust { accept: true }).unwrap();
    loop {
        match next(&mut rx).await {
            Event::Worker(FromWorker::Error { message }) => {
                assert!(
                    message.contains("NLA") || message.contains("authenticat"),
                    "{message}"
                );
                assert!(
                    !message.contains("wrong-pass"),
                    "the message must not contain the password"
                );
                break;
            }
            Event::Worker(FromWorker::Connected { .. }) => {
                panic!("logged in with a wrong password")
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn rejected_certificate_stops_before_credentials() {
    let (Some(worker), Some(server)) = (worker(), start_server()) else {
        return eprintln!("skipped: no rdp-worker process, freerdp-shadow-cli, openssl or DISPLAY");
    };
    let (tx, mut rx) = channel(rdp::EVENT_QUEUE);
    let client = RdpClient::spawn(&worker, params(&server, &server.password), tx).unwrap();
    assert!(matches!(
        next(&mut rx).await,
        Event::Worker(FromWorker::Cert { .. })
    ));
    client.send(&ToWorker::Trust { accept: false }).unwrap();
    let Event::Worker(FromWorker::Error { message }) = next(&mut rx).await else {
        panic!("expected Error")
    };
    assert!(message.contains("rejected"), "{message}");
}

#[tokio::test]
async fn resize_request_is_answered_and_never_silent() {
    let (Some(worker), Some(server)) = (worker(), start_server()) else {
        return eprintln!("skipped: no rdp-worker process, freerdp-shadow-cli, openssl or DISPLAY");
    };
    let (tx, mut rx) = channel(rdp::EVENT_QUEUE);
    let client = RdpClient::spawn(&worker, params(&server, &server.password), tx).unwrap();
    assert!(matches!(
        next(&mut rx).await,
        Event::Worker(FromWorker::Cert { .. })
    ));
    client.send(&ToWorker::Trust { accept: true }).unwrap();
    loop {
        match next(&mut rx).await {
            Event::Worker(FromWorker::Connected { .. }) => break,
            Event::Worker(FromWorker::Error { message }) => panic!("process error: {message}"),
            _ => {}
        }
    }
    client
        .send(&ToWorker::Resize {
            width: 320,
            height: 240,
            scale: 100,
        })
        .unwrap();
    // The server either changes the resolution (`Resized`) or the process reports that the server
    // does not support it (`Notice`). Silence would leave the user without an explanation.
    let answer = loop {
        match next(&mut rx).await {
            Event::Worker(FromWorker::Resized { width, height }) => {
                break format!("the server changed the resolution to {width}x{height}");
            }
            Event::Worker(FromWorker::Notice { message }) => {
                assert!(message.contains("resolution"), "{message}");
                break message;
            }
            // The diagnostic entries of the process (e.g. the stages of the clipboard
            // initialization) are only printed.
            Event::Worker(FromWorker::Log { message }) => eprintln!("log: {message}"),
            Event::Worker(FromWorker::Error { message }) => panic!("process error: {message}"),
            _ => {}
        }
    };
    eprintln!("answer to the resolution change request: {answer}");
    client.close();
}

/// Slow link profile: the session connects and delivers the image, and the pointer messages (if the
/// server sends them) have correct dimensions.
#[tokio::test]
async fn slow_profile_connects_and_delivers_frames() {
    let (Some(worker), Some(server)) = (worker(), start_server()) else {
        return eprintln!("skipped: no rdp-worker process, freerdp-shadow-cli, openssl or DISPLAY");
    };
    let (tx, mut rx) = channel(rdp::EVENT_QUEUE);
    let client = RdpClient::spawn(
        &worker,
        params_with(&server, &server.password, LinkProfile::Slow),
        tx,
    )
    .unwrap();
    assert!(matches!(
        next(&mut rx).await,
        Event::Worker(FromWorker::Cert { .. })
    ));
    client.send(&ToWorker::Trust { accept: true }).unwrap();
    let (mut connected, mut pixels) = (false, 0usize);
    // Pointer: shapes, the default and the hidden one (the test server may send none).
    let (mut shapes, mut defaults, mut hidden) = (0, 0, 0);
    while !(connected && pixels > 0) {
        match next(&mut rx).await {
            Event::Worker(FromWorker::Connected { width, height }) => {
                assert!(width > 0 && height > 0);
                connected = true;
            }
            Event::Worker(FromWorker::Error { message }) => panic!("process error: {message}"),
            Event::Worker(FromWorker::PointerDefault) => defaults += 1,
            Event::Worker(FromWorker::PointerHidden) => hidden += 1,
            Event::Pointer(p) => {
                assert!(p.is_valid(), "{p:?}");
                shapes += 1;
            }
            Event::Image(img) => pixels += img.rgba.len(),
            Event::Worker(_) | Event::Clip { .. } => {}
        }
    }
    // A mouse movement is sometimes needed for the server to start sending shapes; we watch for 1.5
    // s.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
    for step in 0..10u16 {
        client
            .send(&ToWorker::MouseMove {
                x: 20 + step * 10,
                y: 30 + step * 5,
            })
            .unwrap();
        let until = (tokio::time::Instant::now() + Duration::from_millis(150)).min(deadline);
        while let Ok(Some(ev)) = tokio::time::timeout_at(until, rx.recv()).await {
            match ev {
                Event::Worker(FromWorker::PointerDefault) => defaults += 1,
                Event::Worker(FromWorker::PointerHidden) => hidden += 1,
                Event::Pointer(p) => {
                    assert!(p.is_valid(), "{p:?}");
                    shapes += 1;
                }
                Event::Worker(FromWorker::Error { message }) => panic!("process error: {message}"),
                _ => {}
            }
        }
    }
    eprintln!("pointer from the test server: shapes {shapes}, default {defaults}, hidden {hidden}");
    client.send(&ToWorker::Close).unwrap();
    loop {
        match next(&mut rx).await {
            Event::Worker(FromWorker::Closed { .. }) => break,
            Event::Worker(FromWorker::Error { message }) => {
                panic!("error while closing: {message}")
            }
            _ => {}
        }
    }
}

/// A server without cipher suites known to rustls (like Windows Server 2012 R2): the first TLS
/// handshake fails, the process connects a second time and negotiates TLS with the system library,
/// and the NLA login and the image work on unchanged.
#[tokio::test]
async fn server_with_legacy_tls_ciphers_connects_through_system_tls() {
    let (Some(worker), Some(server)) = (worker(), start_server()) else {
        return eprintln!("skipped: no rdp-worker process, freerdp-shadow-cli, openssl or DISPLAY");
    };
    let Some(proxy) = start_legacy_proxy(&server) else {
        return eprintln!("skipped: no python3 for the proxy with old ciphers");
    };
    let mut p = params(&server, &server.password);
    p.port = proxy.port;
    let (tx, mut rx) = channel(rdp::EVENT_QUEUE);
    let client = RdpClient::spawn(&worker, p, tx).unwrap();

    let mut logs = Vec::new();
    loop {
        match next(&mut rx).await {
            Event::Worker(FromWorker::Log { message }) => logs.push(message),
            Event::Worker(FromWorker::Cert { .. }) => break,
            Event::Worker(FromWorker::Error { message }) => {
                panic!("process error: {message}; log: {logs:?}")
            }
            _ => {}
        }
    }
    assert!(
        logs.iter().any(|l| l.contains("second attempt through")),
        "no entry about the second attempt: {logs:?}"
    );
    assert!(
        logs.iter()
            .any(|l| l.contains("connected with the system library")),
        "no entry about the system library: {logs:?}"
    );
    client.send(&ToWorker::Trust { accept: true }).unwrap();

    let mut connected = false;
    let mut pixels = 0usize;
    while !(connected && pixels > 0) {
        match next(&mut rx).await {
            Event::Worker(FromWorker::Connected { .. }) => connected = true,
            Event::Worker(FromWorker::Error { message }) => panic!("process error: {message}"),
            Event::Image(img) => pixels += img.rgba.len(),
            Event::Worker(_) | Event::Clip { .. } | Event::Pointer(_) => {}
        }
    }
    client.send(&ToWorker::MouseMove { x: 10, y: 10 }).unwrap();
    client.send(&ToWorker::Close).unwrap();
    loop {
        match next(&mut rx).await {
            Event::Worker(FromWorker::Closed { .. }) => break,
            Event::Worker(FromWorker::Error { message }) => {
                panic!("error while closing: {message}")
            }
            _ => {}
        }
    }
}
