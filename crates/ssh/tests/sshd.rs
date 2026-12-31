//! Integration tests on a real `sshd` and `ssh-agent` started in a temporary directory. Shell
//! commands are compatible with bash and fish (the user's login shell varies). When `sshd`,
//! `ssh-keygen`, `ssh-agent` or `ssh-add` are not available, the tests end without an error.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ssh::{
    Auth, AuthUsed, Error, FetchSource, Hop, HostKeyInfo, HostKeyVerifier, KeyInfo, KeyOrigin,
    SecretKey, Session, ShellEvent,
};

/// Passphrase of the encrypted test keys.
const KEY_PASS: &str = "key-phrase";

fn find(bin: &str) -> Option<PathBuf> {
    std::env::var_os("PATH")?
        .to_string_lossy()
        .split(':')
        .chain(["/usr/sbin", "/sbin"])
        .map(|d| Path::new(d).join(bin))
        .find(|p| p.is_file())
}

struct Guard(Vec<Child>);
impl Drop for Guard {
    fn drop(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

struct Env {
    _guard: Guard,
    dir: PathBuf,
    port: u16,
    user: String,
    /// Agent with a key added to `authorized_keys`.
    good_agent: PathBuf,
    /// Agent with a key the server does not know.
    bad_agent: PathBuf,
    /// Agent with six keys the server does not know (`bad1..bad6`).
    many_bad_agent: PathBuf,
}

/// The directory with private keys disappears also when the test panics.
impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Env {
    /// Path of a key generated in `setup`.
    fn key_path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// A key from a file, as with a path given by the user.
    fn file_key(&self, name: &str, pass: Option<&str>) -> Auth {
        let path = self.key_path(name);
        let text = ssh::read_key_file(&path).unwrap();
        Auth::Key {
            key: ssh::parse_key(&text, pass).unwrap_or_else(|e| panic!("{name}: {e}")),
            origin: KeyOrigin::File(path.display().to_string()),
        }
    }

    /// A key imported into the hosts file (decrypted OpenSSH text).
    fn stored_key(&self, name: &str) -> (Auth, KeyInfo) {
        let text = ssh::read_key_file(&self.key_path(name)).unwrap();
        let (openssh, info) = ssh::import_key(&text, None).unwrap();
        let key: SecretKey = ssh::parse_key(&openssh, None).unwrap();
        (
            Auth::Key {
                key,
                origin: KeyOrigin::Stored,
            },
            info,
        )
    }

    /// Key fingerprint according to `ssh-keygen -lf`.
    fn fingerprint(&self, name: &str) -> String {
        let out = Command::new(find("ssh-keygen").unwrap())
            .arg("-lf")
            .arg(self.dir.join(format!("{name}.pub")))
            .output()
            .unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .to_owned()
    }
}

fn run(cmd: &mut Command) {
    let out = cmd.output().expect("running the command");
    assert!(
        out.status.success(),
        "{cmd:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn start_agent(
    dir: &Path,
    name: &str,
    keys: &[PathBuf],
    g: &mut Guard,
    add: &Path,
    agent: &Path,
) -> PathBuf {
    let sock = dir.join(format!("{name}.sock"));
    g.0.push(
        Command::new(agent)
            .args(["-D", "-a"])
            .arg(&sock)
            // Nobody confirms the use of a key added with `ssh-add -c`.
            .env("SSH_ASKPASS", "/bin/false")
            .env_remove("DISPLAY")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // The socket appears before the agent starts listening, so we retry ssh-add.
    let mut added = false;
    for _ in 0..50 {
        let st = Command::new(add)
            .args(keys)
            .env("SSH_AUTH_SOCK", &sock)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if st.is_ok_and(|s| s.success()) {
            added = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(added, "ssh-add failed");
    sock
}

fn setup() -> Option<Env> {
    setup_with(&[])
}

/// Like `setup`, with extra `-o` options for sshd (e.g. `MaxAuthTries=6`).
fn setup_with(sshd_options: &[&str]) -> Option<Env> {
    let (sshd, keygen, agent, add) = (
        find("sshd")?,
        find("ssh-keygen")?,
        find("ssh-agent")?,
        find("ssh-add")?,
    );
    let dir = std::env::temp_dir().join(format!(
        "mrm-ssh-test-{}-{}",
        std::process::id(),
        rand_suffix()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let key_with = |n: &str, args: &[&str]| {
        let p = dir.join(n);
        run(Command::new(&keygen).arg("-q").args(args).arg("-f").arg(&p));
        p
    };
    let key = |n: &str| key_with(n, &["-t", "ed25519", "-N", ""]);
    let (host, good, bad) = (key("host"), key("good"), key("bad"));
    key_with("rsa", &["-t", "rsa", "-b", "2048", "-N", ""]);
    key_with(
        "rsa_pem",
        &["-t", "rsa", "-b", "2048", "-m", "PEM", "-N", ""],
    );
    key_with(
        "rsa_pem_enc",
        &["-t", "rsa", "-b", "2048", "-m", "PEM", "-N", KEY_PASS],
    );
    key_with(
        "ecdsa_p8",
        &["-t", "ecdsa", "-b", "256", "-m", "PKCS8", "-N", ""],
    );
    key_with(
        "ecdsa_p8_enc",
        &["-t", "ecdsa", "-b", "256", "-m", "PKCS8", "-N", KEY_PASS],
    );
    key_with("enc", &["-t", "ed25519", "-N", KEY_PASS]);
    let bads: Vec<PathBuf> = (1..=6).map(|i| key(&format!("bad{i}"))).collect();
    let authorized = dir.join("authorized_keys");
    let mut lines = String::new();
    for n in [
        "good",
        "rsa",
        "rsa_pem",
        "rsa_pem_enc",
        "ecdsa_p8",
        "ecdsa_p8_enc",
        "enc",
    ] {
        lines.push_str(
            std::fs::read_to_string(dir.join(format!("{n}.pub")))
                .ok()?
                .trim(),
        );
        lines.push('\n');
    }
    std::fs::write(&authorized, lines).unwrap();

    // The port chosen by a momentary socket may in the meantime go to another test (tests run in
    // parallel, each with its own sshd). Our sshd then exits right away, and the readiness check
    // would connect to the neighboring test's server, which later disappears. That is why sshd must
    // also stay alive for a moment after a successful connection; otherwise we try a new port.
    let errors = dir.join("sshd.err");
    let start = |port: u16| {
        Command::new(&sshd)
            .arg("-D")
            .args(["-f", "/dev/null", "-p"])
            .arg(port.to_string())
            .arg("-h")
            .arg(&host)
            .args([
                "-o",
                "ListenAddress=127.0.0.1",
                "-o",
                "PasswordAuthentication=no",
                "-o",
                "UsePAM=no",
            ])
            .args([
                "-o",
                "StrictModes=no",
                "-o",
                "PidFile=none",
                "-o",
                "AllowTcpForwarding=yes",
            ])
            .arg("-o")
            .arg(format!("AuthorizedKeysFile={}", authorized.display()))
            .args(sshd_options.iter().flat_map(|o| ["-o", o]))
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&errors).unwrap())
            .spawn()
            .ok()
    };
    let mut guard = Guard(Vec::new());
    let mut port = 0;
    let mut ready = false;
    for _ in 0..5 {
        port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut child = start(port)?;
        let mut alive = true;
        for _ in 0..50 {
            if child.try_wait().ok().flatten().is_some() {
                alive = false;
                break;
            }
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                std::thread::sleep(Duration::from_millis(200));
                alive = child.try_wait().ok().flatten().is_none();
                ready = alive;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if ready {
            guard.0.push(child);
            break;
        }
        if alive {
            let _ = child.kill();
        }
        let _ = child.wait();
    }
    // E.g. as root without /run/sshd: "Missing privilege separation directory".
    assert!(
        ready,
        "sshd did not start (last port {port}): {}",
        std::fs::read_to_string(&errors).unwrap_or_default()
    );
    let good_agent = start_agent(&dir, "good", &[good], &mut guard, &add, &agent);
    let bad_agent = start_agent(&dir, "bad", &[bad], &mut guard, &add, &agent);
    let many_bad_agent = start_agent(&dir, "many_bad", &bads, &mut guard, &add, &agent);
    let user = String::from_utf8(Command::new("id").arg("-un").output().ok()?.stdout)
        .ok()?
        .trim()
        .to_owned();
    Some(Env {
        _guard: guard,
        dir,
        port,
        user,
        good_agent,
        bad_agent,
        many_bad_agent,
    })
}

/// Unique directory suffix: tests run in parallel in one process, and the clock can be too coarse.
fn rand_suffix() -> usize {
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn accept_all() -> (HostKeyVerifier, Arc<Mutex<Vec<HostKeyInfo>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    let v: HostKeyVerifier = Arc::new(move |info| {
        s2.lock().unwrap().push(info);
        Box::pin(async { true })
    });
    (v, seen)
}

fn hop(env: &Env, methods: Vec<Auth>) -> Hop {
    Hop {
        host: "127.0.0.1".into(),
        port: env.port,
        username: env.user.clone(),
        methods,
        legacy: false,
        keepalive: Some(ssh::DEFAULT_KEEPALIVE),
    }
}

async fn read_until(rx: &mut tokio::sync::mpsc::Receiver<ShellEvent>, needle: &str) -> String {
    let mut buf = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while !buf.contains(needle) {
        let ev = tokio::time::timeout_at(deadline, rx.recv())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "no \"{needle}\" in ...{:?}",
                    &buf[buf.len().saturating_sub(300)..]
                )
            });
        match ev {
            Some(ShellEvent::Data(d)) => buf.push_str(&String::from_utf8_lossy(&d)),
            Some(_) => {}
            None => panic!("channel closed, so far: {buf:?}"),
        }
    }
    buf
}

#[tokio::test]
async fn agent_auth_shell_roundtrip_and_fingerprint() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let (verifier, seen) = accept_all();
    let session = Session::connect(
        &[hop(&env, vec![Auth::AgentSocket(env.good_agent.clone())])],
        verifier,
    )
    .await
    .unwrap();
    let (shell, mut rx) = session
        .open_shell(ssh::DEFAULT_TERM, 100, 30)
        .await
        .unwrap();
    shell.write(b"echo hello-$USER\n".to_vec()).unwrap();
    read_until(&mut rx, &format!("hello-{}", env.user)).await;
    shell.resize(120, 40).unwrap();
    shell.write(b"stty size\n".to_vec()).unwrap();
    read_until(&mut rx, "40 120").await;
    shell.write(b"exit\n".to_vec()).unwrap();
    let mut closed = false;
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await {
        if matches!(ev, ShellEvent::Closed) {
            closed = true;
            break;
        }
    }
    assert!(closed, "expected the Closed event after exit");

    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].host, "127.0.0.1");
    assert_eq!(seen[0].algorithm, "ssh-ed25519");
    assert!(
        seen[0].fingerprint.starts_with("SHA256:"),
        "{}",
        seen[0].fingerprint
    );
    session.disconnect().await;
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[tokio::test]
async fn rejected_host_key_is_reported() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let verifier: HostKeyVerifier = Arc::new(|_| Box::pin(async { false }));
    let err = Session::connect(
        &[hop(&env, vec![Auth::AgentSocket(env.good_agent.clone())])],
        verifier,
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(err, Error::HostKeyRejected(_)), "{err:?}");
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[tokio::test]
async fn unknown_key_fails_authentication() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let (verifier, _) = accept_all();
    let err = Session::connect(
        &[hop(&env, vec![Auth::AgentSocket(env.bad_agent.clone())])],
        verifier,
    )
    .await
    .err()
    .unwrap();
    let key = env.fingerprint("bad");
    assert!(
        matches!(&err, Error::AuthFailed { tried_keys, .. } if *tried_keys == [key]),
        "{err:?}"
    );
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[tokio::test]
async fn missing_agent_is_reported() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let (verifier, _) = accept_all();
    let err = Session::connect(
        &[hop(
            &env,
            vec![Auth::AgentSocket(env.dir.join("missing.sock"))],
        )],
        verifier,
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(err, Error::AgentUnavailable(_)), "{err:?}");
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[tokio::test]
async fn proxy_jump_through_bastion() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let (verifier, seen) = accept_all();
    let a = Auth::AgentSocket(env.good_agent.clone());
    // The bastion and the target are the same sshd: the second hop goes through a direct-tcpip
    // channel over the first.
    let session = Session::connect(&[hop(&env, vec![a.clone()]), hop(&env, vec![a])], verifier)
        .await
        .unwrap();
    let (shell, mut rx) = session.open_shell(ssh::DEFAULT_TERM, 80, 24).await.unwrap();
    shell.write(b"echo via-$USER\n".to_vec()).unwrap();
    read_until(&mut rx, &format!("via-{}", env.user)).await;
    assert_eq!(
        seen.lock().unwrap().len(),
        2,
        "the key of every hop is verified"
    );
    session.disconnect().await;
    let _ = std::fs::remove_dir_all(&env.dir);
}

/// A server that accepts TCP and sends nothing must not hang connecting forever.
#[tokio::test]
async fn silent_server_times_out() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let keep = tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((sock, _)) = listener.accept().await {
            open.push(sock);
        }
    });
    let (verifier, _) = accept_all();
    let hop = Hop {
        host: "127.0.0.1".into(),
        port,
        username: "someone".into(),
        methods: vec![Auth::Agent],
        legacy: false,
        keepalive: Some(ssh::DEFAULT_KEEPALIVE),
    };
    let started = std::time::Instant::now();
    let err = Session::connect_with_timeout(&[hop], verifier, Duration::from_secs(2))
        .await
        .err()
        .unwrap();
    assert!(matches!(err, Error::Timeout(_)), "{err:?}");
    assert!(started.elapsed() < Duration::from_secs(10));
    keep.abort();
}

/// The time of the trust question does not count toward the connect limit.
#[tokio::test]
async fn slow_trust_decision_does_not_time_out() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let verifier: HostKeyVerifier = Arc::new(|_| {
        Box::pin(async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            true
        })
    });
    let session = Session::connect_with_timeout(
        &[hop(&env, vec![Auth::AgentSocket(env.good_agent.clone())])],
        verifier,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    session.disconnect().await;
    let _ = std::fs::remove_dir_all(&env.dir);
}

async fn read_agent_msg(s: &mut tokio::net::UnixStream) -> Option<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut len = [0u8; 4];
    s.read_exact(&mut len).await.ok()?;
    let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
    s.read_exact(&mut body).await.ok()?;
    Some(body)
}

async fn write_agent_msg(s: &mut tokio::net::UnixStream, body: &[u8]) -> Option<()> {
    use tokio::io::AsyncWriteExt;
    s.write_all(&(body.len() as u32).to_be_bytes()).await.ok()?;
    s.write_all(body).await.ok()
}

/// A proxy in front of the real agent that delays the signature, like an agent waiting for the
/// user's confirmation or a touch of a hardware key.
fn slow_agent(real: &Path, dir: &Path, delay: Duration) -> PathBuf {
    /// SSH_AGENTC_SIGN_REQUEST from the agent protocol.
    const SIGN_REQUEST: u8 = 13;
    let sock = dir.join("free.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let real = real.to_owned();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let real = real.clone();
            tokio::spawn(async move {
                let Ok(mut agent) = tokio::net::UnixStream::connect(&real).await else {
                    return;
                };
                while let Some(req) = read_agent_msg(&mut client).await {
                    if req.first() == Some(&SIGN_REQUEST) {
                        tokio::time::sleep(delay).await;
                    }
                    if write_agent_msg(&mut agent, &req).await.is_none() {
                        break;
                    }
                    let Some(resp) = read_agent_msg(&mut agent).await else {
                        break;
                    };
                    if write_agent_msg(&mut client, &resp).await.is_none() {
                        break;
                    }
                }
            });
        }
    });
    sock
}

#[tokio::test]
async fn slow_agent_approval_does_not_time_out() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    // The signature takes longer than the connect limit: the time of waiting for the agent must not
    // count toward it.
    let sock = slow_agent(&env.good_agent, &env.dir, Duration::from_secs(3));
    let (verifier, _) = accept_all();
    let session = Session::connect_with_timeout(
        &[hop(&env, vec![Auth::AgentSocket(sock)])],
        verifier,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    session.disconnect().await;
    let _ = std::fs::remove_dir_all(&env.dir);
}

/// Many `write` (and `resize`) calls made one after another from one task, without waiting for the
/// network, with a big block in the middle, must reach the remote shell in call order and without
/// the block interleaving with the short writes. This is a test of the queue contract in the `ssh`
/// layer. The order of the calls themselves on the application side is ensured by the synchronous
/// Tauri command (`ssh_write`), which this test does not cover.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_keep_call_order_without_interleaving() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let (verifier, _) = accept_all();
    let session = Session::connect(
        &[hop(&env, vec![Auth::AgentSocket(env.good_agent.clone())])],
        verifier,
    )
    .await
    .unwrap();
    let (shell, mut rx) = session
        .open_shell(ssh::DEFAULT_TERM, 100, 30)
        .await
        .unwrap();
    let out = env.dir.join("order.out");
    shell
        .write(
            format!(
                "stty raw -echo; echo ready-$USER; cat > {}\n",
                out.display()
            )
            .into_bytes(),
        )
        .unwrap();
    read_until(&mut rx, &format!("ready-{}", env.user)).await;
    // The receiver must be drained, otherwise events will clog the read loop.
    tokio::spawn(async move { while rx.recv().await.is_some() {} });

    let mut expected = Vec::new();
    let mut push = |chunk: Vec<u8>| {
        expected.extend_from_slice(&chunk);
        shell.write(chunk).unwrap();
    };
    // Only printable characters without 0x04 and 0x03, so that raw mode interprets nothing.
    for i in 0..2000 {
        push(format!("<{i:05}>").into_bytes());
    }
    push((0..600 * 1024).map(|i| b'a' + (i % 26) as u8).collect());
    for i in 0..50 {
        push(format!("[{i:05}]").into_bytes());
    }
    shell.resize(120, 40).unwrap();
    push(b"finish".to_vec());

    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let len = std::fs::metadata(&out)
            .map(|m| m.len() as usize)
            .unwrap_or(0);
        if len >= expected.len() || tokio::time::Instant::now() > deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let got = std::fs::read(&out).unwrap();
    assert_eq!(got.len(), expected.len(), "output length");
    assert!(got == expected, "bytes in a different order or interleaved");
    session.disconnect().await;
    let _ = std::fs::remove_dir_all(&env.dir);
}

/// After the channel is closed writes return an error instead of vanishing silently.
#[tokio::test]
async fn write_after_shell_closed_reports_error() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let (verifier, _) = accept_all();
    let session = Session::connect(
        &[hop(&env, vec![Auth::AgentSocket(env.good_agent.clone())])],
        verifier,
    )
    .await
    .unwrap();
    let (shell, mut rx) = session
        .open_shell(ssh::DEFAULT_TERM, 100, 30)
        .await
        .unwrap();
    shell.write(b"exit\n".to_vec()).unwrap();
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await {
        if matches!(ev, ShellEvent::Closed) {
            break;
        }
    }
    // The writer may notice the close only on a write attempt, hence several attempts.
    let mut failed = false;
    for _ in 0..50 {
        if shell.write(b"x".to_vec()).is_err() {
            failed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        failed,
        "a write after the shell is closed should return an error"
    );
    assert!(shell.resize(80, 24).is_err());
    session.disconnect().await;
    let _ = std::fs::remove_dir_all(&env.dir);
}

/// Connects with one hop and returns the method that worked.
async fn connect_one(env: &Env, methods: Vec<Auth>) -> Result<AuthUsed, Error> {
    let (verifier, _) = accept_all();
    let session = Session::connect(&[hop(env, methods)], verifier).await?;
    let used = session.auth_used().to_vec();
    session.disconnect().await;
    assert_eq!(used.len(), 1);
    Ok(used.into_iter().next().unwrap())
}

#[tokio::test]
async fn stored_key_auth_shell_roundtrip() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let (auth, info) = env.stored_key("good");
    assert_eq!(info.fingerprint, env.fingerprint("good"));
    let (verifier, _) = accept_all();
    let session = Session::connect(&[hop(&env, vec![auth])], verifier)
        .await
        .unwrap();
    assert_eq!(session.auth_used(), &[AuthUsed::StoredKey(info)]);
    let (shell, mut rx) = session.open_shell(ssh::DEFAULT_TERM, 80, 24).await.unwrap();
    shell.write(b"echo key-$USER\n".to_vec()).unwrap();
    read_until(&mut rx, &format!("key-{}", env.user)).await;
    session.disconnect().await;
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[tokio::test]
async fn key_formats_authenticate() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    for (name, pass, algorithm) in [
        ("good", None, "ssh-ed25519"),
        ("rsa", None, "ssh-rsa"),
        ("rsa_pem", None, "ssh-rsa"),
        ("ecdsa_p8", None, "ecdsa-sha2-nistp256"),
        ("enc", Some(KEY_PASS), "ssh-ed25519"),
        ("rsa_pem_enc", Some(KEY_PASS), "ssh-rsa"),
        ("ecdsa_p8_enc", Some(KEY_PASS), "ecdsa-sha2-nistp256"),
    ] {
        let used = connect_one(&env, vec![env.file_key(name, pass)])
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            used,
            AuthUsed::KeyFile {
                path: env.key_path(name).display().to_string(),
                info: KeyInfo {
                    algorithm: algorithm.into(),
                    fingerprint: env.fingerprint(name),
                },
            },
            "{name}"
        );
    }
    let _ = std::fs::remove_dir_all(&env.dir);
}

/// Post-quantum hybrid keys made by `ssh-keygen`, from a file, from the hosts file and from the
/// agent. Needs OpenSSH 10.7; the test in `post_quantum.rs` covers the login without it. Versions
/// before 10.6 (macOS) make an experimental `ssh-mldsa44-ed25519@openssh.com` key instead, which
/// OpenSSH has dropped since.
#[tokio::test]
async fn post_quantum_keys_authenticate() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let keygen = find("ssh-keygen").unwrap();
    let authorized = env.dir.join("authorized_keys");
    for (kind, algorithm) in [
        ("mldsa44-ed25519", "ssh-mldsa44-ed25519"),
        ("mldsa87-p384", "ssh-mldsa87-p384"),
    ] {
        let locked = format!("{kind}_enc");
        for (name, pass) in [(kind, ""), (locked.as_str(), KEY_PASS)] {
            let made = Command::new(&keygen)
                .args(["-q", "-t", kind, "-N", pass, "-f"])
                .arg(env.key_path(name))
                .output()
                .unwrap();
            let public = env.key_path(&format!("{name}.pub"));
            let public = std::fs::read_to_string(public).unwrap_or_default();
            if !made.status.success() || public.split(' ').next() != Some(algorithm) {
                return eprintln!("skipped: ssh-keygen without {algorithm}");
            }
            let mut lines = std::fs::read_to_string(&authorized).unwrap();
            lines += &public;
            std::fs::write(&authorized, lines).unwrap();
        }
        let info = |name: &str| KeyInfo {
            algorithm: algorithm.into(),
            fingerprint: env.fingerprint(name),
        };
        for (name, pass) in [(kind, None), (locked.as_str(), Some(KEY_PASS))] {
            let used = connect_one(&env, vec![env.file_key(name, pass)])
                .await
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                used,
                AuthUsed::KeyFile {
                    path: env.key_path(name).display().to_string(),
                    info: info(name),
                }
            );
        }
        let (stored, _) = env.stored_key(kind);
        assert_eq!(
            connect_one(&env, vec![stored]).await.unwrap(),
            AuthUsed::StoredKey(info(kind))
        );
        let mut guard = Guard(Vec::new());
        let (add, agent) = (find("ssh-add").unwrap(), find("ssh-agent").unwrap());
        let keys = [env.key_path(kind)];
        let sock = start_agent(&env.dir, kind, &keys, &mut guard, &add, &agent);
        assert_eq!(
            connect_one(&env, vec![Auth::AgentSocket(sock)])
                .await
                .unwrap(),
            AuthUsed::Agent(info(kind))
        );
    }
}

/// A server without `ssh-rsa` (SHA-1) accepts an RSA key signed with rsa-sha2-*.
#[tokio::test]
async fn rsa_key_uses_sha2() {
    let Some(env) = setup_with(&["PubkeyAcceptedAlgorithms=rsa-sha2-256,rsa-sha2-512,ssh-ed25519"])
    else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let used = connect_one(&env, vec![env.file_key("rsa", None)])
        .await
        .unwrap();
    assert!(matches!(used, AuthUsed::KeyFile { .. }), "{used:?}");
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[tokio::test]
async fn unknown_key_fails_authentication_with_key() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let err = connect_one(&env, vec![env.file_key("bad1", None)])
        .await
        .unwrap_err();
    assert!(matches!(err, Error::AuthFailed { .. }), "{err:?}");
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[tokio::test]
async fn unavailable_agent_is_skipped_when_key_follows() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let (key, info) = env.stored_key("good");
    let used = connect_one(
        &env,
        vec![Auth::AgentSocket(env.dir.join("missing.sock")), key],
    )
    .await
    .unwrap();
    assert_eq!(used, AuthUsed::StoredKey(info));
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[tokio::test]
async fn agent_after_rejected_key() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let used = connect_one(
        &env,
        vec![
            env.file_key("bad1", None),
            Auth::AgentSocket(env.good_agent.clone()),
        ],
    )
    .await
    .unwrap();
    assert_eq!(
        used,
        AuthUsed::Agent(KeyInfo {
            algorithm: "ssh-ed25519".into(),
            fingerprint: env.fingerprint("good"),
        })
    );
    let _ = std::fs::remove_dir_all(&env.dir);
}

/// Adds keys to a running agent with the given options of `ssh-add`.
fn add_to_agent(sock: &Path, args: &[&std::ffi::OsStr]) {
    run(Command::new(find("ssh-add").unwrap())
        .args(args)
        .env("SSH_AUTH_SOCK", sock));
}

/// The agent refuses to sign with its first key (like a confirmation the user rejects or a security
/// key that is not plugged in): the next key and the next method still get their turn.
#[tokio::test]
async fn refused_signature_does_not_end_the_login() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let mut guard = Guard(Vec::new());
    let agent = find("ssh-agent").unwrap();
    let add = find("ssh-add").unwrap();
    let bad = [env.key_path("bad")];
    let sock = start_agent(&env.dir, "refusing", &bad, &mut guard, &add, &agent);
    add_to_agent(&sock, &["-c".as_ref(), env.key_path("rsa").as_os_str()]);
    let methods = || vec![Auth::AgentSocket(sock.clone())];

    let err = connect_one(&env, methods()).await.unwrap_err();
    assert!(
        matches!(&err, Error::AuthFailed { tried, .. } if tried.contains("refused to sign, keys: 1")),
        "{err:?}"
    );
    let (stored, info) = env.stored_key("ecdsa_p8");
    let next = [methods(), vec![stored]].concat();
    assert_eq!(
        connect_one(&env, next).await.unwrap(),
        AuthUsed::StoredKey(info)
    );
    add_to_agent(&sock, &[env.key_path("good").as_os_str()]);
    let (verifier, _) = accept_all();
    let session = Session::connect(&[hop(&env, methods())], verifier)
        .await
        .unwrap();
    assert!(matches!(session.auth_used(), [AuthUsed::Agent(_)]));
    // The log says why the first key was passed over.
    assert!(
        session.notes().iter().any(|n| n.contains("did not sign")),
        "{:?}",
        session.notes()
    );
    session.disconnect().await;
}

/// A key limited to one server (`ssh-add -h`): the agent shows it only to a connection bound to that
/// server.
#[tokio::test]
async fn key_limited_to_a_destination_works_only_there() {
    let (Some(env), Some(other)) = (setup(), setup()) else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let known = env.dir.join("known");
    let host = std::fs::read_to_string(env.dir.join("host.pub")).unwrap();
    std::fs::write(&known, format!("here {host}")).unwrap();
    let mut guard = Guard(Vec::new());
    let agent = find("ssh-agent").unwrap();
    let add = find("ssh-add").unwrap();
    let bad = [env.key_path("bad")];
    let sock = start_agent(&env.dir, "limited", &bad, &mut guard, &add, &agent);
    let limited = env.key_path("good");
    let added = Command::new(&add)
        .args(["-h", "here", "-H"])
        .args([&known, &limited])
        .env("SSH_AUTH_SOCK", &sock)
        .output()
        .unwrap();
    if !added.status.success() {
        return eprintln!("skipped: ssh-add without -h");
    }
    let used = connect_one(&env, vec![Auth::AgentSocket(sock.clone())]).await;
    assert!(matches!(used, Ok(AuthUsed::Agent(_))), "{used:?}");
    // Another server that would take the same key.
    std::fs::copy(
        env.dir.join("authorized_keys"),
        other.dir.join("authorized_keys"),
    )
    .unwrap();
    let used = connect_one(&other, vec![Auth::AgentSocket(sock)]).await;
    assert!(matches!(used, Err(Error::AuthFailed { .. })), "{used:?}");
}

/// A key of a type the program does not know (`ssh-ed448` of gpg-agent) in front of a good one.
#[tokio::test]
async fn unknown_key_type_in_the_agent_is_passed_over() {
    /// SSH_AGENT_IDENTITIES_ANSWER.
    const IDENTITIES: u8 = 12;
    fn put(out: &mut Vec<u8>, text: &[u8]) {
        out.extend((text.len() as u32).to_be_bytes());
        out.extend(text);
    }
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let real = env.good_agent.clone();
    let sock = env.dir.join("odd.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let Ok(mut agent) = tokio::net::UnixStream::connect(&real).await else {
                return;
            };
            tokio::spawn(async move {
                while let Some(request) = read_agent_msg(&mut client).await {
                    write_agent_msg(&mut agent, &request).await;
                    let Some(mut answer) = read_agent_msg(&mut agent).await else {
                        return;
                    };
                    if answer[0] == IDENTITIES {
                        let count = u32::from_be_bytes(answer[1..5].try_into().unwrap()) + 1;
                        let mut key = Vec::new();
                        put(&mut key, b"ssh-ed448");
                        put(&mut key, &[1; 57]);
                        let mut longer = vec![IDENTITIES];
                        longer.extend(count.to_be_bytes());
                        put(&mut longer, &key);
                        put(&mut longer, b"odd");
                        longer.extend(&answer[5..]);
                        answer = longer;
                    }
                    write_agent_msg(&mut client, &answer).await;
                }
            });
        }
    });
    let used = connect_one(&env, vec![Auth::AgentSocket(sock)]).await;
    assert!(matches!(used, Ok(AuthUsed::Agent(_))), "{used:?}");
}

/// An agent with six bad keys must not use up all attempts before the key from a file: without the
/// reserve sshd (MaxAuthTries 6) would disconnect before trying it.
#[tokio::test]
async fn attempt_budget_leaves_room_for_later_methods() {
    let Some(env) = setup_with(&["MaxAuthTries=6"]) else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let (key, info) = env.stored_key("good");
    let used = connect_one(
        &env,
        vec![Auth::AgentSocket(env.many_bad_agent.clone()), key],
    )
    .await
    .unwrap();
    assert_eq!(used, AuthUsed::StoredKey(info));
    let _ = std::fs::remove_dir_all(&env.dir);
}

/// A key from a file that the agent has too is not tried twice: with the second attempt the server
/// would hang up before the good key.
#[tokio::test]
async fn a_rejected_file_key_is_not_tried_again_from_the_agent() {
    let Some(env) = setup_with(&["MaxAuthTries=2"]) else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let mut guard = Guard(Vec::new());
    let (agent, add) = (find("ssh-agent").unwrap(), find("ssh-add").unwrap());
    let keys = [env.key_path("bad1"), env.key_path("good")];
    let sock = start_agent(&env.dir, "mixed", &keys, &mut guard, &add, &agent);
    let (rejected, _) = env.stored_key("bad1");
    let used = connect_one(&env, vec![rejected, Auth::AgentSocket(sock)]).await;
    assert!(matches!(used, Ok(AuthUsed::Agent(_))), "{used:?}");
}

/// The attempt limit ends with a readable `AuthFailed` before the server disconnects after the
/// sixth failed attempt. Seven bad keys in two agents: without the limit sshd would drop the
/// connection.
#[tokio::test]
async fn attempts_never_exceed_limit() {
    let Some(env) = setup_with(&["MaxAuthTries=6"]) else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let err = connect_one(
        &env,
        vec![
            Auth::AgentSocket(env.many_bad_agent.clone()),
            Auth::AgentSocket(env.bad_agent.clone()),
        ],
    )
    .await
    .unwrap_err();
    assert!(matches!(err, Error::AuthFailed { .. }), "{err:?}");
    let _ = std::fs::remove_dir_all(&env.dir);
}

/// A server with a low `MaxAuthTries` drops the connection after rejected agent keys: the result is
/// a failed authentication (the program will ask for a password), not a raw protocol error.
#[tokio::test]
async fn server_dropping_after_agent_keys_gives_auth_failure() {
    let Some(env) = setup_with(&["MaxAuthTries=2"]) else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let err = connect_one(&env, vec![Auth::AgentSocket(env.many_bad_agent.clone())])
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::AuthFailed { dropped: true, .. }),
        "{err:?}"
    );
    let _ = std::fs::remove_dir_all(&env.dir);
}

/// A user certificate from the agent (a key signed by a CA the server trusts). The key itself is
/// not in `authorized_keys`, so login works only with the certificate, tried after ordinary keys.
#[tokio::test]
async fn agent_certificate_authenticates() {
    let (Some(keygen), Some(agent), Some(add)) =
        (find("ssh-keygen"), find("ssh-agent"), find("ssh-add"))
    else {
        return eprintln!("skipped: no ssh-keygen/ssh-agent");
    };
    let ca_dir = std::env::temp_dir().join(format!(
        "mrm-ssh-ca-{}-{}",
        std::process::id(),
        rand_suffix()
    ));
    std::fs::create_dir_all(&ca_dir).unwrap();
    let ca = ca_dir.join("ca");
    run(Command::new(&keygen)
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&ca));
    let option = format!("TrustedUserCAKeys={}.pub", ca.display());
    let Some(env) = setup_with(&[&option]) else {
        let _ = std::fs::remove_dir_all(&ca_dir);
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let user_key = env.dir.join("cert_user");
    run(Command::new(&keygen)
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&user_key));
    run(Command::new(&keygen)
        .args(["-q", "-s"])
        .arg(&ca)
        .args(["-I", "test", "-n", &env.user])
        .arg(user_key.with_extension("pub")));
    let mut guard = Guard(Vec::new());
    // `ssh-add` adds the key itself and the certificate `cert_user-cert.pub` lying next to it.
    let sock = start_agent(&env.dir, "cert", &[user_key], &mut guard, &add, &agent);
    let used = connect_one(&env, vec![Auth::AgentSocket(sock)]).await;
    let _ = std::fs::remove_dir_all(&ca_dir);
    match used {
        Ok(AuthUsed::Agent(info)) => {
            assert!(info.algorithm.contains("certificate"), "{info:?}");
        }
        other => panic!("{other:?}"),
    }
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[tokio::test]
async fn empty_methods_are_rejected() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let err = connect_one(&env, vec![]).await.unwrap_err();
    assert!(matches!(err, Error::Protocol(_)), "{err:?}");
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[tokio::test]
async fn proxy_jump_with_key_on_bastion() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let (verifier, _) = accept_all();
    let (key, info) = env.stored_key("good");
    let session = Session::connect(
        &[
            hop(&env, vec![key]),
            hop(&env, vec![Auth::AgentSocket(env.good_agent.clone())]),
        ],
        verifier,
    )
    .await
    .unwrap();
    let used = session.auth_used();
    assert_eq!(used.len(), 2);
    assert_eq!(used[0], AuthUsed::StoredKey(info.clone()));
    assert_eq!(used[1], AuthUsed::Agent(info));
    let (shell, mut rx) = session.open_shell(ssh::DEFAULT_TERM, 80, 24).await.unwrap();
    shell.write(b"echo over-$USER\n".to_vec()).unwrap();
    read_until(&mut rx, &format!("over-{}", env.user)).await;
    session.disconnect().await;
    let _ = std::fs::remove_dir_all(&env.dir);
}

/// The terminal type chosen for the host reaches the server as `TERM`; an invalid name is replaced
/// with the default one.
#[tokio::test]
async fn terminal_type_reaches_the_server() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    for (asked, expected) in [("vt100", "vt100"), ("bad type;", ssh::DEFAULT_TERM)] {
        let (verifier, _) = accept_all();
        let session = Session::connect(
            &[hop(&env, vec![Auth::AgentSocket(env.good_agent.clone())])],
            verifier,
        )
        .await
        .unwrap();
        let (shell, mut rx) = session.open_shell(asked, 80, 24).await.unwrap();
        shell.write(b"echo term=[$TERM]\n".to_vec()).unwrap();
        read_until(&mut rx, &format!("term=[{expected}]")).await;
        shell.close().await.unwrap();
        session.disconnect().await;
    }
}

/// A server that knows only old algorithms (key exchange with SHA-1, a CBC cipher, `hmac-sha1`)
/// rejects the connection in the default mode and accepts it after legacy algorithms are enabled.
/// The legacy algorithm mode does not get in the way of connecting to a modern server.
#[tokio::test]
async fn legacy_server_needs_legacy_algorithms() {
    let Some(old) = setup_with(&[
        "KexAlgorithms=diffie-hellman-group14-sha1",
        "Ciphers=aes128-cbc",
        "MACs=hmac-sha1",
    ]) else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let methods = || vec![Auth::AgentSocket(old.good_agent.clone())];

    let (verifier, _) = accept_all();
    let modern_only = Session::connect(&[hop(&old, methods())], verifier).await;
    let Err(err) = modern_only else {
        panic!("the old server accepted new algorithms");
    };
    // The message gives the server's list and says which option to enable.
    let text = err.to_string();
    assert!(
        text.contains("diffie-hellman-group14-sha1") && text.contains("Legacy SSH algorithms"),
        "{text}"
    );

    let (verifier, _) = accept_all();
    let legacy_hop = Hop {
        legacy: true,
        ..hop(&old, methods())
    };
    let session = Session::connect(&[legacy_hop], verifier).await.unwrap();
    let (shell, mut rx) = session.open_shell("vt100", 80, 24).await.unwrap();
    shell.write(b"echo old-$USER\n".to_vec()).unwrap();
    read_until(&mut rx, &format!("old-{}", old.user)).await;
    shell.close().await.unwrap();
    session.disconnect().await;

    let Some(new) = setup() else {
        return;
    };
    let (verifier, _) = accept_all();
    let hop_new = Hop {
        legacy: true,
        ..hop(&new, vec![Auth::AgentSocket(new.good_agent.clone())])
    };
    let session = Session::connect(&[hop_new], verifier).await.unwrap();
    session.disconnect().await;
}

#[tokio::test]
async fn login_command_is_sent_after_shell_opens() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let (verifier, _) = accept_all();
    let session = Session::connect(
        &[hop(&env, vec![Auth::AgentSocket(env.good_agent.clone())])],
        verifier,
    )
    .await
    .unwrap();
    let (shell, mut rx) = session
        .open_shell(ssh::DEFAULT_TERM, 100, 30)
        .await
        .unwrap();
    shell.send_line("echo MRM-$((40+2))").unwrap();
    read_until(&mut rx, "MRM-42").await;
    assert!(shell.send_line("ls\nrm").is_err());
    shell.close().await.unwrap();
    // The line ends like the Enter key, which the PTY above turned into a new line.
    let bytes = "stty raw -echo; echo ready; head -c 4 | od -An -c";
    let (shell, mut rx) = session
        .open_command(ssh::DEFAULT_TERM, 100, 30, bytes)
        .await
        .unwrap();
    read_until(&mut rx, "ready").await;
    shell.send_line("abc").unwrap();
    read_until(&mut rx, "a   b   c  \\r").await;
    shell.close().await.unwrap();
    session.disconnect().await;
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[tokio::test]
async fn keepalive_can_be_disabled_or_shortened() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    for keepalive in [None, Some(Duration::from_secs(1))] {
        let (verifier, _) = accept_all();
        let h = Hop {
            keepalive,
            ..hop(&env, vec![Auth::AgentSocket(env.good_agent.clone())])
        };
        let session = Session::connect(&[h], verifier).await.unwrap();
        let (shell, mut rx) = session
            .open_shell(ssh::DEFAULT_TERM, 100, 30)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        shell.write(b"echo KA-$((1+1))\n".to_vec()).unwrap();
        read_until(&mut rx, "KA-2").await;
        shell.close().await.unwrap();
        session.disconnect().await;
    }
    let _ = std::fs::remove_dir_all(&env.dir);
}

/// A connection with the agent to a server with the `sftp` subsystem (the default `sshd` of the
/// tests does not have it).
async fn sftp_env() -> Option<(Env, Session)> {
    let env = setup_with(&["Subsystem sftp internal-sftp"])?;
    let (verifier, _) = accept_all();
    let session = Session::connect(
        &[hop(&env, vec![Auth::AgentSocket(env.good_agent.clone())])],
        verifier,
    )
    .await
    .unwrap();
    Some((env, session))
}

/// Temporary upload files left in the directory.
fn leftovers(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.starts_with(".keja-"))
        .collect()
}

async fn upload(sftp: &ssh::Sftp, dir: &str, name: &str, overwrite: bool, data: &[u8]) {
    let mut up = sftp.begin_upload(dir, name, overwrite).await.unwrap();
    for part in data.chunks(100_000) {
        up.write(part).await.unwrap();
    }
    assert_eq!(up.written(), data.len() as u64);
    up.finish().await.unwrap();
}

#[tokio::test]
async fn sftp_uploads_overwrites_and_aborts() {
    use std::os::unix::fs::PermissionsExt;
    let Some((env, session)) = sftp_env().await else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let sftp = session.open_sftp().await.unwrap();
    assert!(sftp.home().await.unwrap().starts_with('/'));
    let out = env.dir.join("upload");
    std::fs::create_dir(&out).unwrap();
    let dir = out.display().to_string();
    let target = out.join("file.bin");

    // Several chunks, together more than the library's window of pipelined writes.
    let data: Vec<u8> = (0..1_500_000u32).map(|i| (i % 251) as u8).collect();
    upload(&sftp, &dir, "file.bin", false, &data).await;
    assert_eq!(std::fs::read(&target).unwrap(), data);

    // Without consent to overwrite: an error and the file unchanged, also when the directory is
    // given with a slash.
    let err = sftp
        .begin_upload(&format!("{dir}/"), "file.bin", false)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(err, Error::FileExists(ref n) if n == "file.bin"),
        "{err:?}"
    );

    // Overwriting keeps the permissions of the existing file.
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o750)).unwrap();
    upload(&sftp, &dir, "file.bin", true, b"new content").await;
    assert_eq!(std::fs::read(&target).unwrap(), b"new content");
    let mode = std::fs::metadata(&target).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o750);

    // The temporary file for overwriting a 0600 file is not readable by others during the upload.
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut up = sftp.begin_upload(&dir, "file.bin", true).await.unwrap();
    up.write(b"private").await.unwrap();
    let temp = leftovers(&out);
    assert_eq!(temp.len(), 1, "{temp:?}");
    let mode = std::fs::metadata(out.join(&temp[0]))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0, "{mode:o}");
    up.finish().await.unwrap();
    let mode = std::fs::metadata(&target).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    upload(&sftp, &dir, "file.bin", true, b"new content").await;

    // A cancelled upload leaves no temporary file and does not touch the target file.
    let mut up = sftp.begin_upload(&dir, "file.bin", true).await.unwrap();
    up.write(b"part").await.unwrap();
    up.abort().await;
    assert_eq!(std::fs::read(&target).unwrap(), b"new content");

    // An empty file and a name with Polish characters.
    upload(&sftp, &dir, "empty żółw.txt", false, b"").await;
    assert_eq!(std::fs::read(out.join("empty żółw.txt")).unwrap(), b"");

    // A file that appeared during an upload without overwriting stays untouched.
    let mut up = sftp.begin_upload(&dir, "race.txt", false).await.unwrap();
    up.write(b"from the program").await.unwrap();
    std::fs::write(out.join("race.txt"), b"from outside").unwrap();
    let err = up.finish().await.err().unwrap();
    assert!(matches!(err, Error::FileExists(_)), "{err:?}");
    assert_eq!(
        std::fs::read(out.join("race.txt")).unwrap(),
        b"from outside"
    );

    // Refusals before anything is created.
    std::fs::create_dir(out.join("dir")).unwrap();
    let err = sftp.begin_upload(&dir, "dir", true).await.err().unwrap();
    assert!(matches!(err, Error::Sftp(_)), "{err:?}");
    let err = sftp.begin_upload(&dir, "a/b", false).await.err().unwrap();
    assert!(matches!(err, Error::InvalidFileName), "{err:?}");
    let missing = format!("{dir}/missing");
    let err = sftp.begin_upload(&missing, "x", false).await.err().unwrap();
    assert!(matches!(err, Error::NotADirectory(_)), "{err:?}");
    let err = sftp
        .begin_upload(&target.display().to_string(), "x", false)
        .await
        .err()
        .unwrap();
    assert!(matches!(err, Error::NotADirectory(_)), "{err:?}");

    assert_eq!(leftovers(&out), Vec::<String>::new());
    session.disconnect().await;
}

#[tokio::test]
async fn sftp_and_shell_share_one_connection() {
    let Some((env, session)) = sftp_env().await else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let (shell, mut rx) = session
        .open_shell(ssh::DEFAULT_TERM, 100, 30)
        .await
        .unwrap();
    let sftp = session.open_sftp().await.unwrap();
    let dir = env.dir.display().to_string();
    upload(&sftp, &dir, "from-session.txt", false, b"SFTP-OK").await;
    shell
        .write(format!("cat {dir}/from-session.txt; echo\n").into_bytes())
        .unwrap();
    read_until(&mut rx, "SFTP-OK").await;
    shell.close().await.unwrap();
    session.disconnect().await;
}

#[tokio::test]
async fn server_without_sftp_is_reported() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let (verifier, _) = accept_all();
    let session = Session::connect(
        &[hop(&env, vec![Auth::AgentSocket(env.good_agent.clone())])],
        verifier,
    )
    .await
    .unwrap();
    let err = session.open_sftp().await.err().unwrap();
    assert!(matches!(err, Error::SftpUnavailable), "{err:?}");
    session.disconnect().await;
}

#[tokio::test]
async fn shell_cwd_follows_cd_and_foreground_process() {
    let Some((env, session)) = sftp_env().await else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let spaced = env.dir.join("a b");
    std::fs::create_dir(&spaced).unwrap();
    let spaced = std::fs::canonicalize(&spaced).unwrap();
    let (shell, mut rx) = session
        .open_shell(ssh::DEFAULT_TERM, 100, 30)
        .await
        .unwrap();
    // The result of the command differs from its echo (arithmetic computed by the shell).
    shell
        .write(format!("cd \"{}\"; echo R$((2+3))\n", spaced.display()).into_bytes())
        .unwrap();
    read_until(&mut rx, "R5").await;
    // The test server is the local machine. Without `/proc` (macOS) the directory is not known and
    // the panel falls back to the home directory.
    if !cfg!(target_os = "linux") {
        assert_eq!(session.shell_cwd().await.unwrap(), None);
        shell.close().await.unwrap();
        session.disconnect().await;
        return;
    }
    assert_eq!(
        session.shell_cwd().await.unwrap().as_deref(),
        Some(spaced.to_str().unwrap())
    );

    // The foreground program has its own directory: its directory counts, not the shell's.
    shell
        .write(b"sh -c 'cd /; echo S$((1+1))UB; sleep 30'\n".to_vec())
        .unwrap();
    read_until(&mut rx, "S2UB").await;
    assert_eq!(session.shell_cwd().await.unwrap().as_deref(), Some("/"));
    shell.write(vec![3]).unwrap();
    shell.write(b"echo P$((3+4))\n".to_vec()).unwrap();
    read_until(&mut rx, "P7").await;
    assert_eq!(
        session.shell_cwd().await.unwrap().as_deref(),
        Some(spaced.to_str().unwrap())
    );
    shell.close().await.unwrap();
    session.disconnect().await;
}

#[tokio::test]
async fn sftp_lists_directories_with_links() {
    use ssh::EntryKind;
    let Some((env, session)) = sftp_env().await else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let root = env.dir.join("listing");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("file.txt"), b"12345").unwrap();
    std::fs::write(root.join(".hidden"), b"").unwrap();
    std::fs::create_dir(root.join("dir")).unwrap();
    std::os::unix::fs::symlink(root.join("dir"), root.join("to-dir")).unwrap();
    std::os::unix::fs::symlink(root.join("file.txt"), root.join("to-file")).unwrap();
    std::os::unix::fs::symlink(root.join("missing"), root.join("dangling")).unwrap();
    let sftp = session.open_sftp().await.unwrap();

    let list = sftp.list(&root.display().to_string()).await.unwrap();
    assert_eq!(
        list.path,
        std::fs::canonicalize(&root).unwrap().to_str().unwrap()
    );
    assert_eq!(list.more, 0);
    let mut got: Vec<_> = list
        .entries
        .iter()
        .map(|e| (e.name.as_str(), e.kind, e.size))
        .collect();
    got.sort_by(|a, b| a.0.cmp(b.0));
    assert_eq!(
        got,
        vec![
            (".hidden", EntryKind::File, Some(0)),
            ("dangling", EntryKind::Link, None),
            ("dir", EntryKind::Dir, None),
            ("file.txt", EntryKind::File, Some(5)),
            ("to-dir", EntryKind::LinkDir, None),
            ("to-file", EntryKind::Link, None),
        ]
    );
    // Home directory and the root.
    assert!(sftp.list("~").await.unwrap().path.starts_with('/'));
    assert!(!sftp.list("/").await.unwrap().entries.is_empty());
    let err = sftp
        .list(&format!("{}/missing", root.display()))
        .await
        .err()
        .unwrap();
    assert!(matches!(err, Error::NotADirectory(_)), "{err:?}");
    session.disconnect().await;
}

#[tokio::test]
async fn sftp_scans_trees_and_reads_files() {
    use ssh::TreeKind;
    let Some((env, session)) = sftp_env().await else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let root = env.dir.join("fetch");
    std::fs::create_dir_all(root.join("sub/deeper")).unwrap();
    std::fs::write(root.join("a.txt"), b"abc").unwrap();
    let big: Vec<u8> = (0..700_000u32).map(|i| (i % 253) as u8).collect();
    std::fs::write(root.join("sub/b.bin"), &big).unwrap();
    std::os::unix::fs::symlink(root.join("a.txt"), root.join("to-file")).unwrap();
    std::os::unix::fs::symlink(&env.dir, root.join("sub/to-dir")).unwrap();
    run(Command::new("mkfifo").arg(root.join("pipe")));
    std::os::unix::fs::symlink(&root, env.dir.join("shortcut")).unwrap();
    let sftp = session.open_sftp().await.unwrap();

    let tree = sftp.scan(&root.display().to_string()).await.unwrap();
    assert_eq!(tree.kind, TreeKind::Dir);
    assert_eq!(tree.name, "fetch");
    assert_eq!((tree.files, tree.dirs), (2, 2));
    assert_eq!(
        (tree.skipped_links, tree.skipped_other, tree.unreadable),
        (2, 1, 0)
    );
    assert_eq!(tree.size, 3 + big.len() as u64);
    // A parent directory always before its contents.
    let pos = |rel: &[&str]| tree.items.iter().position(|i| i.rel == rel).unwrap();
    assert!(pos(&["sub"]) < pos(&["sub", "b.bin"]));
    assert!(pos(&["sub"]) < pos(&["sub", "deeper"]));

    // Reading a file in chunks.
    let item = &tree.items[pos(&["sub", "b.bin"])];
    let mut f = sftp
        .open_file(&tree.remote_path(item), item.size)
        .await
        .unwrap();
    let mut got = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, big);

    // A single file and a link pointed at directly (resolved, name as in the path).
    let file = sftp
        .scan(&root.join("a.txt").display().to_string())
        .await
        .unwrap();
    assert_eq!(
        (file.kind, file.size, file.items.len()),
        (TreeKind::File, 3, 0)
    );
    let link = sftp
        .scan(&env.dir.join("shortcut").display().to_string())
        .await
        .unwrap();
    assert_eq!(
        (link.name.as_str(), link.kind, link.files),
        ("shortcut", TreeKind::Dir, 2)
    );
    assert!(
        sftp.scan(&root.join("missing").display().to_string())
            .await
            .is_err()
    );
    assert!(sftp.scan("relative").await.is_err());
    session.disconnect().await;
}

#[tokio::test]
async fn sftp_makes_renames_and_removes() {
    use ssh::RemovalKind;
    let Some((env, session)) = sftp_env().await else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let root = env.dir.join("manage");
    std::fs::create_dir_all(root.join("tree/sub/deeper")).unwrap();
    std::fs::write(root.join("tree/a.txt"), b"abc").unwrap();
    std::fs::write(root.join("tree/sub/b.txt"), b"b").unwrap();
    std::fs::write(root.join("keep.txt"), b"keep").unwrap();
    // A link inside the tree points outside it: removing the tree must leave the target alone.
    std::os::unix::fs::symlink(root.join("keep.txt"), root.join("tree/sub/to-keep")).unwrap();
    std::os::unix::fs::symlink(root.join("keep.txt"), root.join("link")).unwrap();
    let base = root.display().to_string();
    let sftp = session.open_sftp().await.unwrap();

    // New folder; a taken name and a bad name create nothing.
    let made = sftp.make_dir(&base, "new dir").await.unwrap();
    assert_eq!(made, format!("{base}/new dir"));
    assert!(root.join("new dir").is_dir());
    let err = sftp.make_dir(&base, "keep.txt").await.err().unwrap();
    assert!(
        matches!(err, Error::NameTaken(ref n) if n == "keep.txt"),
        "{err:?}"
    );
    let err = sftp.make_dir(&base, "../x").await.err().unwrap();
    assert!(matches!(err, Error::InvalidFileName), "{err:?}");

    // Rename within the directory; a taken name is refused and nothing is replaced.
    let renamed = sftp
        .rename_entry(&format!("{base}/new dir"), "renamed")
        .await
        .unwrap();
    assert_eq!(renamed, format!("{base}/renamed"));
    assert!(root.join("renamed").is_dir() && !root.join("new dir").exists());
    let err = sftp
        .rename_entry(&format!("{base}/renamed"), "keep.txt")
        .await
        .err()
        .unwrap();
    assert!(matches!(err, Error::NameTaken(_)), "{err:?}");
    assert_eq!(std::fs::read(root.join("keep.txt")).unwrap(), b"keep");

    // Removal plan of a tree: files and links count as files, the root counts as a directory.
    let tree = format!("{base}/tree");
    let plan = sftp.plan_removal(&tree).await.unwrap();
    assert_eq!(
        (plan.kind, plan.name.as_str(), plan.files, plan.dirs),
        (RemovalKind::Dir, "tree", 3, 3)
    );
    // Numbers that do not match (the contents changed) remove nothing.
    assert!(sftp.remove(&tree, 2, 3).await.is_err());
    assert!(root.join("tree/a.txt").exists());
    sftp.remove(&tree, plan.files, plan.dirs).await.unwrap();
    assert!(!root.join("tree").exists());
    assert_eq!(std::fs::read(root.join("keep.txt")).unwrap(), b"keep");

    // A link is removed itself, not its target.
    let link = format!("{base}/link");
    let plan = sftp.plan_removal(&link).await.unwrap();
    assert_eq!(
        (plan.kind, plan.files, plan.dirs),
        (RemovalKind::Link, 1, 0)
    );
    sftp.remove(&link, 1, 0).await.unwrap();
    assert!(std::fs::symlink_metadata(root.join("link")).is_err());
    assert!(root.join("keep.txt").exists());

    // The root directory and paths with `..` are refused.
    assert!(sftp.plan_removal("/").await.is_err());
    assert!(
        sftp.plan_removal(&format!("{base}/renamed/.."))
            .await
            .is_err()
    );
    session.disconnect().await;
}

/// Temporary download files left anywhere in the tree.
fn temp_leftovers(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(temp_leftovers(&p));
        } else if p
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(".keja-")
        {
            out.push(p);
        }
    }
    out
}

#[tokio::test]
async fn sftp_fetches_trees_to_local_disk() {
    use std::sync::atomic::AtomicBool;
    let Some((env, session)) = sftp_env().await else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let src = env.dir.join("source");
    std::fs::create_dir_all(src.join("sub/empty")).unwrap();
    let big: Vec<u8> = (0..900_000u32).map(|i| (i % 241) as u8).collect();
    std::fs::write(src.join("sub/big.bin"), &big).unwrap();
    std::fs::write(src.join("a:b.txt"), b"colon").unwrap();
    std::fs::write(src.join("a_b.txt"), b"underscore").unwrap();
    std::os::unix::fs::symlink(src.join("a_b.txt"), src.join("link")).unwrap();
    let out = env.dir.join("local");
    std::fs::create_dir(&out).unwrap();
    let sftp = session.open_sftp().await.unwrap();
    let never = AtomicBool::new(false);
    let reports = Arc::new(Mutex::new(Vec::new()));
    let r2 = reports.clone();
    let progress = move |bytes: u64, files: usize| r2.lock().unwrap().push((bytes, files));

    // A directory with Windows naming rules: a colon becomes an underscore, and a collision gets "
    // (1)".
    let tree = sftp.scan(&src.display().to_string()).await.unwrap();
    let target = out.join("source");
    let done = ssh::fetch_to(&sftp, &tree, &target, &never, &progress, true)
        .await
        .unwrap();
    assert_eq!((done.files, done.unreadable, done.cancelled), (3, 0, false));
    assert_eq!(done.bytes, big.len() as u64 + 5 + 10);
    // One or two changes: depending on the order from the server one file or the other gets the
    // collision.
    assert!((1..=2).contains(&done.renamed), "{done:?}");
    assert_eq!(std::fs::read(target.join("sub/big.bin")).unwrap(), big);
    assert!(target.join("sub/empty").is_dir());
    assert!(!target.join("link").exists());
    let mut names: Vec<String> = ["a_b.txt", "a_b (1).txt"]
        .iter()
        .map(|n| String::from_utf8(std::fs::read(target.join(n)).unwrap()).unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["colon", "underscore"]);
    assert_eq!(
        reports.lock().unwrap().last().copied(),
        Some((done.bytes, 3))
    );

    // A single file; a taken target gives an error and touches nothing.
    let file = sftp
        .scan(&src.join("sub/big.bin").display().to_string())
        .await
        .unwrap();
    let one = out.join("one.bin");
    ssh::fetch_to(&sftp, &file, &one, &never, &progress, false)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&one).unwrap(), big);
    let err = ssh::fetch_to(&sftp, &file, &one, &never, &progress, false)
        .await
        .unwrap_err();
    assert!(err.message.contains("already exists"), "{}", err.message);
    assert_eq!(std::fs::read(&one).unwrap(), big);

    // Cancellation before the start creates nothing: neither the file nor the directory (files
    // copied before a later cancellation would stay in the directory).
    let stop = AtomicBool::new(true);
    let part = out.join("cancelled.bin");
    let done = ssh::fetch_to(&sftp, &file, &part, &stop, &progress, false)
        .await
        .unwrap();
    assert!(done.cancelled && done.files == 0, "{done:?}");
    assert!(!part.exists());
    let part_dir = out.join("cancelled");
    let done = ssh::fetch_to(&sftp, &tree, &part_dir, &stop, &progress, false)
        .await
        .unwrap();
    assert!(done.cancelled && done.files == 0, "{done:?}");
    assert!(!part_dir.exists());
    assert_eq!(temp_leftovers(&out), Vec::<PathBuf>::new());
    session.disconnect().await;
}

/// Empty files, files of `/proc` (which say that they are empty), two transfers at once and an upload
/// cut by a lost connection.
#[tokio::test]
async fn sftp_transfers_unusual_files_and_two_at_once() {
    use std::sync::atomic::AtomicBool;
    let Some((env, session)) = sftp_env().await else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let sftp = session.open_sftp().await.unwrap();
    let out = env.dir.join("unusual");
    std::fs::create_dir(&out).unwrap();
    let dir = out.display().to_string();
    let never = AtomicBool::new(false);
    let fetch = async |from: &str, to: &str| {
        let tree = sftp.scan(from).await.unwrap();
        let to = out.join(to);
        let done = ssh::fetch_to(&sftp, &tree, &to, &never, &|_, _| {}, false).await;
        assert_eq!(done.unwrap().files, 1);
        std::fs::read(to).unwrap()
    };
    upload(&sftp, &dir, "empty", false, b"").await;
    upload(&sftp, &dir, "full", false, b"content").await;
    upload(&sftp, &dir, "full", true, b"").await;
    assert_eq!(std::fs::read(out.join("full")).unwrap(), b"");
    let empty = format!("{dir}/empty");
    assert_eq!(fetch(&empty, "copy").await, b"");
    if let Ok(version) = std::fs::read("/proc/version") {
        assert_eq!(fetch("/proc/version", "version").await, version);
    }

    // Two uploads of the same new name and a download between them: the later name is refused and
    // nothing is mixed up.
    let (a, b) = (vec![1u8; 3_000_000], vec![2u8; 3_000_000]);
    let mut first = sftp.begin_upload(&dir, "same", false).await.unwrap();
    let mut second = sftp.begin_upload(&dir, "same", false).await.unwrap();
    let (x, y, got) = tokio::join!(first.write(&a), second.write(&b), fetch(&empty, "copy2"));
    assert!(x.is_ok() && y.is_ok() && got.is_empty());
    first.finish().await.unwrap();
    let e = second.finish().await.unwrap_err();
    assert!(matches!(e, ssh::Error::FileExists(_)), "{e}");
    assert_eq!(std::fs::read(out.join("same")).unwrap(), a);
    assert!(leftovers(&out).is_empty());

    // A replacement whose connection is lost halfway leaves the old file as it was.
    let mut cut = sftp.begin_upload(&dir, "same", true).await.unwrap();
    cut.write(&b).await.unwrap();
    session.disconnect().await;
    assert!(cut.finish().await.is_err());
    assert_eq!(std::fs::read(out.join("same")).unwrap(), a);
}

/// A server that knows only ECDH on NIST curves (e.g. a network device or a system in FIPS mode):
/// until now the connection ended with "No common Kex algorithm".
#[tokio::test]
async fn connects_to_server_with_nist_ecdh_only() {
    for kex in [
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
    ] {
        let option = format!("KexAlgorithms={kex}");
        let Some(env) = setup_with(&[option.as_str()]) else {
            return eprintln!("skipped: no sshd/ssh-agent");
        };
        for legacy in [false, true] {
            let (verifier, _) = accept_all();
            let h = Hop {
                legacy,
                ..hop(&env, vec![Auth::AgentSocket(env.good_agent.clone())])
            };
            let session = Session::connect(&[h], verifier)
                .await
                .unwrap_or_else(|e| panic!("{kex}, legacy algorithms {legacy}: {e}"));
            session.disconnect().await;
        }
    }
}

#[tokio::test]
async fn command_runs_in_pty_instead_of_login_shell() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let (verifier, _) = accept_all();
    let session = Session::connect(
        &[hop(&env, vec![Auth::AgentSocket(env.good_agent.clone())])],
        verifier,
    )
    .await
    .unwrap();
    // The command gets a PTY (like powershell.exe on Windows): `tty` reports a device, and a resize
    // reaches the program; the ordinary login shell is not started.
    let (shell, mut rx) = session
        .open_command(
            ssh::DEFAULT_TERM,
            100,
            30,
            "sh -c 'echo cmd-$((40+2)); PS1=ready- exec sh'",
        )
        .await
        .unwrap();
    // The second shell sets up its terminal first and may drop what was typed before its prompt.
    let start = read_until(&mut rx, "ready-").await;
    assert!(start.contains("cmd-42"), "{start:?}");
    shell.write(b"tty; stty size\n".to_vec()).unwrap();
    read_until(&mut rx, "30 100").await;
    shell.resize(120, 40).unwrap();
    shell.write(b"stty size\n".to_vec()).unwrap();
    read_until(&mut rx, "40 120").await;
    shell.write(b"exit 3\n".to_vec()).unwrap();
    let mut exit = None;
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await {
        match ev {
            ShellEvent::Exit(code) => exit = Some(code),
            ShellEvent::Closed => break,
            _ => {}
        }
    }
    assert_eq!(exit, Some(3));
    session.disconnect().await;
}

/// Echo server on a free local port: the target of the tunnel tests. The counter holds the
/// connections it got.
async fn counting_echo_server() -> (u16, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    (port, count)
}

async fn echo_server() -> u16 {
    counting_echo_server().await.0
}

async fn echo_through(port: u16, text: &[u8]) -> std::io::Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    s.write_all(text).await?;
    let mut buf = vec![0; text.len()];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut buf))
        .await
        .map_err(|_| std::io::Error::other("no echo"))??;
    Ok(buf)
}

#[tokio::test]
async fn tunnel_forwards_connections_and_closes_after_the_limit() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let (target, count) = counting_echo_server().await;
    let (verifier, _) = accept_all();
    let session = Session::connect(
        &[hop(&env, vec![Auth::AgentSocket(env.good_agent.clone())])],
        verifier,
    )
    .await
    .unwrap();
    let entries = Arc::new(Mutex::new(Vec::<String>::new()));
    let e2 = entries.clone();
    let tunnel = session
        .tunnel(
            "127.0.0.1".into(),
            target,
            Arc::new(move |e| e2.lock().unwrap().push(e)),
        )
        .await
        .unwrap();
    let port = tunnel.port();
    assert_ne!(port, target);
    for i in 0..ssh::MAX_TUNNEL_CONNECTIONS {
        let text = format!("ping-{i}");
        assert_eq!(
            echo_through(port, text.as_bytes()).await.unwrap(),
            text.as_bytes()
        );
    }
    // The connections that came out at the target are counted, because another test may get the same
    // local port right after it is closed.
    let _ = echo_through(port, b"one too many").await;
    assert_eq!(
        count.load(Ordering::SeqCst),
        ssh::MAX_TUNNEL_CONNECTIONS,
        "after the limit the local port is closed"
    );
    assert!(
        entries
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.contains("limit of")),
        "{:?}",
        entries.lock().unwrap()
    );
    tunnel.close().await;
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[tokio::test]
async fn tunnel_reports_refused_forwarding_before_listening() {
    // `PermitOpen none` refuses every direct-tcpip channel.
    let Some(env) = setup_with(&["PermitOpen=none"]) else {
        return eprintln!("skipped: no sshd/ssh-agent");
    };
    let target = echo_server().await;
    let (verifier, _) = accept_all();
    let session = Session::connect(
        &[hop(&env, vec![Auth::AgentSocket(env.good_agent.clone())])],
        verifier,
    )
    .await
    .unwrap();
    let result = session
        .tunnel("127.0.0.1".into(), target, Arc::new(|_| {}))
        .await;
    assert!(
        matches!(result, Err(Error::Forward { .. })),
        "{:?}",
        result.err()
    );
    let _ = std::fs::remove_dir_all(&env.dir);
}
