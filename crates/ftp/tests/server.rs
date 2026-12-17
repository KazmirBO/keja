//! The FTP client against an FTP server in the test process (libunftp on a temporary directory):
//! plain FTP always, FTPS when `openssl` can make a certificate.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ftp::{Client, EntryKind, Error, Params, RemovalKind, TreeKind};
use zeroize::Zeroizing;

/// A unique temporary directory, removed at the end.
struct TempDir(PathBuf);

impl TempDir {
    fn new(what: &str) -> TempDir {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("keja-ftp-{what}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Certificate and key for FTPS made by `openssl`; `None` without it.
fn certificate(dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let (cert, key) = (dir.join("server.crt"), dir.join("server.key"));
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
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?
        .success();
    ok.then_some((cert, key))
}

/// Starts the server on a free local port and returns the port.
async fn start(root: &Path, tls: Option<&(PathBuf, PathBuf)>) -> u16 {
    let root = root.to_path_buf();
    let mut builder = libunftp::ServerBuilder::new(Box::new(move || {
        unftp_sbe_fs::Filesystem::new(root.clone()).unwrap()
    }))
    .greeting("test server");
    if let Some((cert, key)) = tls {
        builder = builder.ftps(cert.clone(), key.clone());
    }
    let server = builder.build().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = server.listen_with_listener(listener).await;
    });
    port
}

fn params(port: u16, tls: bool) -> Params {
    Params {
        host: "127.0.0.1".into(),
        port,
        username: "tester".into(),
        // Built at run time: the server accepts any password.
        password: Zeroizing::new(format!("pw-{}", std::process::id())),
        tls,
    }
}

async fn upload(
    client: &Client,
    dir: &str,
    name: &str,
    data: &[u8],
    overwrite: bool,
) -> ftp::Result<()> {
    let mut up = client.begin_upload(dir, name, overwrite).await?;
    for chunk in data.chunks(7000) {
        up.write(chunk).await?;
    }
    assert_eq!(up.written(), data.len() as u64);
    up.finish().await
}

fn names(root: &Path, dir: &str) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(root.join(dir.trim_start_matches('/')))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// The whole round: folders, uploads, names, listings, downloads and removal.
async fn exercise(client: &Client, root: &Path) {
    assert_eq!(client.home(), "/");
    let empty = client.list("/").await.unwrap();
    assert_eq!(empty.path, "/");
    assert!(empty.entries.is_empty());

    let dir = client.make_dir("/", "a b").await.unwrap();
    assert_eq!(dir, "/a b");
    assert!(matches!(
        client.make_dir("/", "a b").await,
        Err(Error::NameTaken(_))
    ));
    assert!(matches!(
        client.make_dir("/", "x/y").await,
        Err(Error::InvalidFileName)
    ));
    client.make_dir("/a b", "inner").await.unwrap();

    let data: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
    upload(client, "/a b", "data.bin", &data, false)
        .await
        .unwrap();
    assert_eq!(std::fs::read(root.join("a b/data.bin")).unwrap(), data);
    // No temporary files left.
    assert_eq!(names(root, "a b"), ["data.bin", "inner"]);
    assert!(matches!(
        upload(client, "/a b", "data.bin", b"new", false).await,
        Err(Error::FileExists(_))
    ));
    upload(client, "/a b", "data.bin", b"new", true)
        .await
        .unwrap();
    assert_eq!(std::fs::read(root.join("a b/data.bin")).unwrap(), b"new");
    upload(client, "~/a b/inner", "deep.txt", b"deep", false)
        .await
        .unwrap();

    // An aborted upload leaves nothing.
    let mut up = client
        .begin_upload("/a b", "gone.txt", false)
        .await
        .unwrap();
    up.write(b"partial").await.unwrap();
    up.abort().await;
    assert_eq!(names(root, "a b"), ["data.bin", "inner"]);

    let listing = client.list("/a b/").await.unwrap();
    assert_eq!(listing.path, "/a b");
    let mut entries: Vec<_> = listing
        .entries
        .iter()
        .map(|e| (e.name.as_str(), e.kind, e.size))
        .collect();
    entries.sort_by_key(|e| e.0);
    assert_eq!(
        entries,
        [
            ("data.bin", EntryKind::File, Some(3)),
            ("inner", EntryKind::Dir, None)
        ]
    );
    assert!(matches!(
        client.list("/missing").await,
        Err(Error::NotADirectory(_))
    ));

    assert_eq!(
        client
            .rename_entry("/a b/data.bin", "renamed.bin")
            .await
            .unwrap(),
        "/a b/renamed.bin"
    );
    assert!(matches!(
        client.rename_entry("/a b/renamed.bin", "inner").await,
        Err(Error::NameTaken(_))
    ));

    let tree = client.scan("/a b").await.unwrap();
    assert_eq!(tree.kind, TreeKind::Dir);
    assert_eq!((tree.files, tree.dirs, tree.size), (2, 1, 7));
    let local = TempDir::new("download");
    let target = local.0.join("copy");
    let cancel = AtomicBool::new(false);
    let done = ssh::fetch_to(client, &tree, &target, &cancel, &|_, _| {}, false)
        .await
        .unwrap();
    assert_eq!((done.files, done.bytes), (2, 7));
    assert_eq!(std::fs::read(target.join("renamed.bin")).unwrap(), b"new");
    assert_eq!(
        std::fs::read(target.join("inner/deep.txt")).unwrap(),
        b"deep"
    );
    let file = client.scan("/a b/renamed.bin").await.unwrap();
    assert_eq!((file.kind, file.size), (TreeKind::File, 3));
    let one = local.0.join("one.bin");
    ssh::fetch_to(client, &file, &one, &cancel, &|_, _| {}, false)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&one).unwrap(), b"new");

    let plan = client.plan_removal("/a b").await.unwrap();
    assert_eq!((plan.kind, plan.files, plan.dirs), (RemovalKind::Dir, 2, 2));
    assert!(client.remove("/a b", 1, 2).await.is_err());
    assert!(root.join("a b/inner/deep.txt").exists());
    assert!(client.plan_removal("/").await.is_err());
    let removed = client.remove("/a b", 2, 2).await.unwrap();
    assert_eq!((removed.files, removed.dirs), (2, 2));
    assert!(!root.join("a b").exists());

    client.keepalive().await.unwrap();
    client.close().await;
    assert!(client.is_closed());
    assert!(matches!(client.list("/").await, Err(Error::Closed)));
}

#[tokio::test]
async fn plain_ftp() {
    let root = TempDir::new("plain");
    let port = start(&root.0, None).await;
    let client = Client::connect(params(port, false), |_| async {
        panic!("no certificate in plain FTP")
    })
    .await
    .unwrap();
    assert!(client.fingerprint().is_none());
    exercise(&client, &root.0).await;
}

#[tokio::test]
async fn ftps_refused_by_a_plain_server() {
    let root = TempDir::new("notls");
    let port = start(&root.0, None).await;
    let res = Client::connect(params(port, true), |_| async { true }).await;
    assert!(matches!(res, Err(Error::NoTls(_))), "{:?}", res.err());
}

#[tokio::test]
async fn explicit_ftps() {
    let keys = TempDir::new("keys");
    let Some(cert) = certificate(&keys.0) else {
        eprintln!("skipped: no openssl");
        return;
    };
    let root = TempDir::new("tls");
    let port = start(&root.0, Some(&cert)).await;

    let rejected = Client::connect(params(port, true), |_| async { false }).await;
    assert!(matches!(rejected, Err(Error::CertRejected(_))));

    let seen = Arc::new(Mutex::new(None));
    let s = seen.clone();
    let client = Client::connect(params(port, true), move |fp| async move {
        *s.lock().unwrap() = Some(fp);
        true
    })
    .await
    .unwrap();
    let fp = seen.lock().unwrap().clone().unwrap();
    assert_eq!(client.fingerprint(), Some(fp.as_str()));
    assert_eq!(fp.len(), 32 * 3 - 1);
    exercise(&client, &root.0).await;
}
