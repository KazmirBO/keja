//! The client against a scripted FTP server that behaves like vsftpd: no `MLSD`, `LIST` without
//! the names that start with a dot (`LIST -a` shows them together with `.` and `..`), and a rename
//! that replaces an existing file without a word. The server can also refuse or drop chosen
//! commands, which a real one does only by accident.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ftp::{Client, Error, Params};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use zeroize::Zeroizing;

/// A walk that nobody cancels.
static NEVER: AtomicBool = AtomicBool::new(false);

#[derive(Default, Clone)]
struct Behavior {
    /// Has `MLST` and `MLSD`.
    mlsd: bool,
    /// Refuses `LIST -a`.
    no_list_all: bool,
    /// Takes the `-a` of `LIST -a` for a name and shows nothing.
    list_all_is_a_name: bool,
    /// The connection is cut at this `RNTO` (counted from 1).
    drop_at_rnto: usize,
    /// Refuses every `RNFR` and `DELE`, like an anonymous account that may only add files.
    add_only: bool,
    /// Refuses names that start with a dot.
    no_dot_names: bool,
    /// Answers `FEAT` in one line, without extensions.
    no_features: bool,
    /// These `RNTO` are refused.
    refuse_rnto: Vec<usize>,
    /// More connections than this get 421 in the greeting (0: no limit).
    max_conns: usize,
    dele_delay: Duration,
    /// A directory that is really a link: its path and what `PWD` says inside.
    link_dir: Option<(&'static str, &'static str)>,
    /// `link_dir` is an ordinary directory until the first `DELE`.
    linked_at_dele: bool,
    /// A line added to every listing.
    odd_line: Option<&'static str>,
    /// Ends every upload with 552 after this many bytes (0: no limit).
    quota: usize,
    /// `CWD` into this directory is refused.
    no_cwd: Option<&'static str>,
    /// `PWD` is refused.
    no_pwd: bool,
    /// Nobody listens on the passive port, as behind a firewall.
    dead_pasv: bool,
    /// Every listing takes this long.
    list_delay: Duration,
    /// Two spaces before every name in `LIST`.
    wide_gap: bool,
    /// The connection is cut at this `DELE` (counted from 1).
    drop_at_dele: usize,
    /// This file disappears by itself at the first `DELE`.
    vanishes: Option<&'static str>,
    /// Answers 530 to `USER` or to `PASS`.
    refuse_login_at: Option<&'static str>,
    /// `MLSD` without the sizes.
    no_sizes: bool,
    /// This many first `STOR` are refused with 425.
    busy_stor: usize,
    /// Only this much of the data gets through, as when a proxy on the way closes the data
    /// connection, and both sides take it for the end of the file (0: everything).
    cut_data: usize,
    /// Takes this many bytes of an upload every 100 ms (0: no limit).
    slow_stor: usize,
    /// Like IIS: `LIST` in the DOS format without an answer to `-a`, names without letter case, and
    /// no rename to a taken name.
    iis: bool,
}

struct Server {
    root: PathBuf,
    behavior: Behavior,
    commands: Mutex<Vec<String>>,
    renames: AtomicUsize,
    conns: AtomicUsize,
    refused: AtomicUsize,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Server {
    fn real(&self, cwd: &str, arg: &str) -> PathBuf {
        let path = if arg.starts_with('/') {
            arg.to_string()
        } else {
            format!("{cwd}/{arg}")
        };
        let path = path.trim_start_matches('/');
        if !self.behavior.iis {
            return self.root.join(path);
        }
        path.split('/').fold(self.root.clone(), |dir, part| {
            let same = |n: &String| n.to_lowercase() == part.to_lowercase();
            dir.join(names(&dir).into_iter().find(same).unwrap_or(part.into()))
        })
    }

    fn count(&self, command: &str) -> usize {
        let log = self.commands.lock().unwrap();
        log.iter().filter(|l| l.starts_with(command)).count()
    }

    fn put(&self, path: &str, data: &str) {
        let path = self.root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, data).unwrap();
    }

    fn read(&self, path: &str) -> String {
        std::fs::read_to_string(self.root.join(path)).unwrap_or_default()
    }

    fn names(&self, dir: &str) -> Vec<String> {
        names(&self.root.join(dir))
    }

    fn listing(&self, cwd: &str, all: bool) -> String {
        let mut out = String::new();
        let gap = if self.behavior.wide_gap { "  " } else { " " };
        if all {
            for dots in [".", ".."] {
                out += &format!(
                    "drwxr-xr-x    2 0        0            4096 Dec 22 10:00{gap}{dots}\r\n"
                );
            }
        }
        for name in names(&self.real(cwd, "")) {
            let meta = std::fs::metadata(self.real(cwd, &name)).unwrap();
            if self.behavior.iis {
                let kind = if meta.is_dir() {
                    format!("{:<15}", "<DIR>")
                } else {
                    format!("{:>14} ", meta.len())
                };
                out += &format!("12-22-26  10:00AM       {kind}{name}\r\n");
            } else if self.behavior.mlsd {
                let kind = if meta.is_dir() { "dir" } else { "file" };
                let size = if self.behavior.no_sizes {
                    String::new()
                } else {
                    format!("size={};", meta.len())
                };
                out += &format!("type={kind};{size} {name}\r\n");
            } else if all || !name.starts_with('.') {
                let perms = if meta.is_dir() {
                    "drwxr-xr-x"
                } else {
                    "-rw-r-----"
                };
                let len = meta.len();
                out +=
                    &format!("{perms}    1 0        0        {len:8} Dec 22 10:00{gap}{name}\r\n");
            }
        }
        if let Some(line) = self.behavior.odd_line {
            out += &format!("{line}\r\n");
        }
        out
    }
}

fn names(dir: &Path) -> Vec<String> {
    let Ok(read) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<_> = read
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// The reply of a command that only succeeds or fails.
fn done(ok: bool) -> String {
    if ok {
        "250 Done.".into()
    } else {
        "550 Permission denied.".into()
    }
}

async fn serve(s: &Server, sock: TcpStream, conns: usize) -> std::io::Result<()> {
    let b = &s.behavior;
    let (r, mut w) = sock.into_split();
    let mut r = BufReader::new(r);
    if b.max_conns > 0 && conns > b.max_conns {
        s.refused.fetch_add(1, Ordering::SeqCst);
        return w
            .write_all(b"421 There are too many connections from your internet address.\r\n")
            .await;
    }
    w.write_all(b"220 (vsFTPd 3.0.5)\r\n").await?;
    let mut cwd = String::new();
    let mut from: Option<PathBuf> = None;
    let mut data: Option<TcpListener> = None;
    let mut line = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        let text = line.trim_end().to_string();
        s.commands.lock().unwrap().push(text.clone());
        let (cmd, arg) = text.split_once(' ').unwrap_or((&text, ""));
        let path = s.real(&cwd, arg);
        let reply = match cmd {
            _ if b.refuse_login_at == Some(cmd) => "530 Login incorrect.".into(),
            "USER" => "331 Please specify the password.".into(),
            "PASS" => "230 Login successful.".into(),
            "TYPE" | "OPTS" | "NOOP" | "SITE" => "200 Ok.".into(),
            "QUIT" => return w.write_all(b"221 Goodbye.\r\n").await,
            "FEAT" if b.no_features => "211 No features".into(),
            "FEAT" => format!(
                "211-Features:\r\n SIZE\r\n{} UTF8\r\n211 End",
                if b.mlsd { " MLST type*;size*;\r\n" } else { "" }
            ),
            "PWD" if b.no_pwd => done(false),
            "PWD" => {
                let shown = match b.link_dir {
                    Some((link, target))
                        if cwd.starts_with(link) && (!b.linked_at_dele || s.count("DELE") > 0) =>
                    {
                        cwd.replacen(link, target, 1)
                    }
                    _ if cwd.is_empty() => "/".into(),
                    _ => cwd.clone(),
                };
                format!("257 \"{shown}\" is the current directory")
            }
            "CWD" if b.no_cwd == Some(arg) => done(false),
            "CWD" if path.is_dir() => {
                cwd = arg.trim_end_matches('/').to_string();
                done(true)
            }
            "SIZE" if path.is_file() => format!("213 {}", path.metadata()?.len()),
            "MLST" if b.mlsd && path.exists() => {
                let kind = if path.is_dir() { "dir" } else { "file" };
                format!("250-Listing\r\n type={kind};size=1; {arg}\r\n250 End")
            }
            "RNFR" | "DELE" if b.add_only => done(false),
            "PASV" => {
                let socket = TcpSocket::new_v4()?;
                if b.slow_stor > 0 {
                    // What the system has taken for the server stays readable after a reset. Without
                    // a limit macOS takes so much that the slow reading of it alone lasts longer
                    // than the test waits.
                    socket.set_recv_buffer_size(16 * 1024)?;
                }
                socket.bind(([127, 0, 0, 1], 0).into())?;
                let l = socket.listen(16)?;
                let port = l.local_addr()?.port();
                data = (!b.dead_pasv).then_some(l);
                format!("227 Passive (127,0,0,1,{},{}).", port >> 8, port & 255)
            }
            "LIST" if arg == "-a" && b.no_list_all => {
                data = None;
                "501 Bad option.".into()
            }
            "LIST" | "MLSD" | "RETR" | "STOR" => {
                let (mut d, _) = data.take().expect("PASV first").accept().await?;
                if cmd == "RETR" && !path.is_file() {
                    w.write_all(b"550 Failed to open file.\r\n").await?;
                    continue;
                }
                if cmd == "STOR" && b.no_dot_names && arg.contains("/.") {
                    w.write_all(b"553 Prohibited file name.\r\n").await?;
                    continue;
                }
                if cmd == "STOR" && s.count("STOR") <= b.busy_stor {
                    w.write_all(b"425 Cannot open data connection.\r\n").await?;
                    continue;
                }
                w.write_all(b"150 Ok to send data.\r\n").await?;
                match cmd {
                    "STOR" if b.quota > 0 => {
                        let mut buf = vec![0; b.quota];
                        let n = d.read(&mut buf).await?;
                        std::fs::write(&path, &buf[..n])?;
                        drop(d);
                        w.write_all(b"552 Disk quota exceeded.\r\n").await?;
                        continue;
                    }
                    "STOR" => {
                        let mut buf = Vec::new();
                        if b.slow_stor > 0 {
                            let mut part = vec![0; b.slow_stor];
                            let t0 = std::time::Instant::now();
                            let mut sum = 0;
                            let mut last = 0;
                            loop {
                                let r = d.read(&mut part).await;
                                let el = t0.elapsed().as_secs();
                                if el > last || !matches!(r, Ok(n) if n > 0) {
                                    last = el;
                                    eprintln!("PROBE server {:?} sum {sum} {r:?}", t0.elapsed());
                                }
                                match r {
                                    Ok(n) if n > 0 => sum += n,
                                    _ => break,
                                }
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                        }
                        let _ = d.read_to_end(&mut buf).await;
                        if b.cut_data > 0 {
                            buf.truncate(b.cut_data);
                        }
                        std::fs::write(&path, buf)?;
                    }
                    "RETR" => {
                        let mut buf = std::fs::read(&path)?;
                        if b.cut_data > 0 {
                            buf.truncate(b.cut_data);
                        }
                        d.write_all(&buf).await?;
                    }
                    _ if arg == "-a" && b.list_all_is_a_name => {}
                    _ => {
                        tokio::time::sleep(b.list_delay).await;
                        d.write_all(s.listing(&cwd, arg == "-a").as_bytes()).await?;
                    }
                }
                d.shutdown().await?;
                "226 Transfer complete.".into()
            }
            "MKD" => done(std::fs::create_dir(&path).is_ok()).replace("250", "257"),
            "DELE" => {
                tokio::time::sleep(b.dele_delay).await;
                if s.count("DELE") == b.drop_at_dele {
                    return Ok(());
                }
                if let Some(name) = b.vanishes {
                    let _ = std::fs::remove_file(s.real("", name));
                }
                let removed = std::fs::remove_file(&path).is_ok();
                if let (true, Some((link, target)), 1) =
                    (b.linked_at_dele, b.link_dir, s.count("DELE"))
                {
                    std::fs::remove_dir_all(s.real("", link))?;
                    std::fs::rename(s.real("", target), s.real("", link))?;
                }
                done(removed)
            }
            "RMD" => done(std::fs::remove_dir(&path).is_ok()),
            "RNFR" if path.exists() => {
                from = Some(path);
                "350 Ready for RNTO.".into()
            }
            "RNTO" => {
                let n = s.renames.fetch_add(1, Ordering::SeqCst) + 1;
                if n == b.drop_at_rnto {
                    return Ok(());
                }
                let from = from.take().expect("RNFR first");
                if b.iis {
                    let new = s.root.join(arg.trim_start_matches('/'));
                    let ok = (!path.exists() || path == from) && std::fs::rename(from, new).is_ok();
                    w.write_all(format!("{}\r\n", done(ok)).as_bytes()).await?;
                    continue;
                }
                done(!b.refuse_rnto.contains(&n) && std::fs::rename(from, &path).is_ok())
            }
            _ => "550 Failed.".into(),
        };
        w.write_all(format!("{reply}\r\n").as_bytes()).await?;
    }
}

async fn start(behavior: Behavior) -> (Arc<Server>, Client) {
    let (server, client) = try_start(behavior).await;
    (server, client.unwrap())
}

async fn try_start(behavior: Behavior) -> (Arc<Server>, ftp::Result<Client>) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let root = std::env::temp_dir().join(format!("keja-vsftpd-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let server = Arc::new(Server {
        root,
        behavior,
        commands: Mutex::default(),
        renames: AtomicUsize::new(0),
        conns: AtomicUsize::new(0),
        refused: AtomicUsize::new(0),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let s = server.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let s = s.clone();
            tokio::spawn(async move {
                let conns = s.conns.fetch_add(1, Ordering::SeqCst) + 1;
                let _ = serve(&s, sock, conns).await;
                s.conns.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    let params = Params {
        host: "127.0.0.1".into(),
        port,
        username: "tester".into(),
        // Built at run time: the server accepts any password.
        password: Zeroizing::new(format!("pw-{}", std::process::id())),
        tls: false,
    };
    let client = Client::connect(params, |_| async { true }).await;
    (server, client)
}

async fn upload(c: &Client, dir: &str, name: &str, overwrite: bool) -> ftp::Result<()> {
    let mut up = c.begin_upload(dir, name, overwrite).await?;
    up.write(b"NEW").await?;
    up.finish().await
}

/// Servers that hide the names with a dot in every way the client may meet.
fn hiding() -> Vec<Behavior> {
    vec![
        Behavior::default(),
        Behavior {
            no_list_all: true,
            ..Default::default()
        },
        Behavior {
            list_all_is_a_name: true,
            ..Default::default()
        },
        Behavior {
            mlsd: true,
            ..Default::default()
        },
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn hidden_files_are_not_replaced_without_asking() {
    for behavior in hiding() {
        let (s, c) = start(behavior).await;
        for f in [".htaccess", ".env", "index.php"] {
            s.put(f, "OLD");
        }
        s.put(".git/config", "OLD");
        for f in [".htaccess", "index.php"] {
            let e = upload(&c, "/", f, false).await.unwrap_err();
            assert!(matches!(e, Error::FileExists(_)), "{f}: {e}");
        }
        let e = c.rename_entry("/index.php", ".env").await.unwrap_err();
        assert!(matches!(e, Error::NameTaken(_)), "{e}");
        let e = c.make_dir("/", ".git").await.unwrap_err();
        assert!(matches!(e, Error::NameTaken(_)), "{e}");
        assert!(upload(&c, "/", ".git", true).await.is_err());
        assert_eq!(
            (s.read(".htaccess"), s.read(".env")),
            ("OLD".into(), "OLD".into())
        );
        // A free name still works, also when it differs only by the letter case.
        upload(&c, "/", ".new", false).await.unwrap();
        c.rename_entry("/.new", ".New").await.unwrap();
        // And replacing with consent.
        upload(&c, "/", ".htaccess", true).await.unwrap();
        assert_eq!(s.read(".htaccess"), "NEW");
        assert_eq!(s.names("").len(), 5, "{:?}", s.names(""));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn hidden_files_are_listed_downloaded_and_removed() {
    let (s, c) = start(Behavior::default()).await;
    for f in ["www/a", "www/.htaccess", "www/.well-known/x"] {
        s.put(f, "x");
    }
    let shown: Vec<_> = c.list("/www").await.unwrap().entries;
    assert_eq!(shown.len(), 3);
    let tree = c.scan("/www", &NEVER).await.unwrap();
    let dst = s.root.with_extension("download");
    let _ = std::fs::remove_dir_all(&dst);
    let cancel = AtomicBool::new(false);
    let out = ssh::fetch_to(&c, &tree, &dst, &cancel, &|_, _| {}, false).await;
    assert_eq!(out.unwrap().files, 3);
    assert_eq!(names(&dst), [".htaccess", ".well-known", "a"]);
    std::fs::remove_dir_all(&dst).unwrap();
    let plan = c.plan_removal("/www", &NEVER).await.unwrap();
    assert_eq!((plan.files, plan.dirs), (3, 2));
    c.remove("/www", 3, 2).await.unwrap();
    assert!(s.names("").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn replaced_file_keeps_its_permissions() {
    let (s, c) = start(Behavior::default()).await;
    s.put("settings.php", "OLD");
    upload(&c, "/", "settings.php", true).await.unwrap();
    assert_eq!(s.count("SITE CHMOD 640 /.keja-"), 1);
    upload(&c, "/", "new.php", false).await.unwrap();
    assert_eq!(s.count("SITE"), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn lost_connection_while_replacing_leaves_the_old_file() {
    // The rename goes straight to the taken name, so there is no moment without the file.
    let (s, c) = start(Behavior {
        drop_at_rnto: 1,
        ..Default::default()
    })
    .await;
    s.put("index.php", "OLD");
    let e = upload(&c, "/", "index.php", true).await.unwrap_err();
    assert!(matches!(e, Error::Lost(..)), "{e}");
    assert_eq!(s.read("index.php"), "OLD");

    // A server that does not replace files: the message says where both versions are.
    let (s, c) = start(Behavior {
        refuse_rnto: vec![1],
        drop_at_rnto: 3,
        ..Default::default()
    })
    .await;
    s.put("index.php", "OLD");
    let e = upload(&c, "/", "index.php", true).await.unwrap_err();
    let left = s.names("");
    assert_eq!(left.len(), 2);
    for name in left {
        assert!(e.to_string().contains(&name), "{name}: {e}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_renames_lose_nothing() {
    // Refused directly, then the way around works.
    let (s, c) = start(Behavior {
        refuse_rnto: vec![1],
        ..Default::default()
    })
    .await;
    s.put("f", "OLD");
    upload(&c, "/", "f", true).await.unwrap();
    assert_eq!((s.read("f"), s.names("").len()), ("NEW".into(), 1));
    // The new file cannot get its name: the old one comes back.
    let (s, c) = start(Behavior {
        refuse_rnto: vec![1, 3],
        ..Default::default()
    })
    .await;
    s.put("f", "OLD");
    upload(&c, "/", "f", true).await.unwrap_err();
    assert_eq!((s.read("f"), s.names("").len()), ("OLD".into(), 1));
    // It does not come back either: both stay and are named.
    let (s, c) = start(Behavior {
        refuse_rnto: vec![1, 3, 4],
        ..Default::default()
    })
    .await;
    s.put("f", "OLD");
    let e = upload(&c, "/", "f", true).await.unwrap_err().to_string();
    let left = s.names("");
    assert!(
        left.len() == 2 && left.iter().all(|n| e.contains(n)),
        "{left:?}: {e}"
    );
    // A file that appeared during the upload is not replaced without consent.
    let (s, c) = start(Behavior::default()).await;
    let up = c.begin_upload("/", ".late", false).await.unwrap();
    s.put(".late", "OTHER");
    let e = up.finish().await.unwrap_err();
    assert!(matches!(e, Error::FileExists(_)), "{e}");
    assert_eq!((s.read(".late"), s.names("").len()), ("OTHER".into(), 1));
}

#[tokio::test(flavor = "multi_thread")]
async fn removal_does_not_enter_a_link_shown_as_a_directory() {
    let (s, c) = start(Behavior {
        link_dir: Some(("/a/link", "/srv/www")),
        ..Default::default()
    })
    .await;
    s.put("a/link/precious", "x");
    s.put("a/f", "x");
    assert!(c.plan_removal("/a", &NEVER).await.is_err());
    assert!(c.remove("/a", 2, 2).await.is_err());
    assert_eq!(s.count("DELE") + s.count("RMD"), 0);
    let tree = c.scan("/a", &NEVER).await.unwrap();
    assert_eq!((tree.files, tree.skipped_links), (1, 1));
}

#[tokio::test(flavor = "multi_thread")]
async fn removal_stops_when_the_session_closes() {
    let (s, c) = start(Behavior {
        dele_delay: Duration::from_millis(20),
        ..Default::default()
    })
    .await;
    for i in 0..200 {
        s.put(&format!("d/{i}"), "x");
    }
    let c2 = c.clone();
    let removal = tokio::spawn(async move { c2.remove("/d", 200, 1).await });
    while s.count("DELE") < 5 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::timeout(Duration::from_secs(5), c.close())
        .await
        .expect("closing does not wait for the whole removal");
    assert!(matches!(removal.await.unwrap(), Err(Error::Closed)));
    assert!(s.count("DELE") < 100);
}

#[tokio::test(flavor = "multi_thread")]
async fn download_stops_when_no_second_connection_is_allowed() {
    let (s, c) = start(Behavior {
        max_conns: 1,
        ..Default::default()
    })
    .await;
    for i in 0..50 {
        s.put(&format!("d/{i}"), "x");
    }
    let tree = c.scan("/d", &NEVER).await.unwrap();
    let dst = s.root.with_extension("limited");
    let _ = std::fs::remove_dir_all(&dst);
    let cancel = AtomicBool::new(false);
    let out = ssh::fetch_to(&c, &tree, &dst, &cancel, &|_, _| {}, false).await;
    let _ = std::fs::remove_dir_all(&dst);
    let e = out.unwrap_err();
    assert!(e.message.contains("too many connections"), "{}", e.message);
    assert_eq!(s.refused.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn special_files_do_not_block_the_directory() {
    let (s, c) = start(Behavior {
        odd_line: Some("srwxr-xr-x    1 0        0               0 Dec 22 10:00 app.sock"),
        ..Default::default()
    })
    .await;
    upload(&c, "/", "a", false).await.unwrap();
    let e = upload(&c, "/", "app.sock", false).await.unwrap_err();
    assert!(matches!(e, Error::FileExists(_)), "{e}");
    let shown = c.list("/").await.unwrap();
    assert_eq!((shown.entries.len(), shown.more), (1, 1));
    // Removing the directory is refused rather than left halfway.
    s.put("d/a", "x");
    assert!(c.plan_removal("/d", &NEVER).await.is_err());
    assert_eq!(s.count("DELE"), 0);
}

/// A drop box: the account may add files, but not rename or remove them.
#[tokio::test]
async fn account_that_only_adds_files_can_upload() {
    for mlsd in [false, true] {
        let (s, c) = start(Behavior {
            add_only: true,
            mlsd,
            ..Default::default()
        })
        .await;
        s.put("taken.txt", "OLD");
        let e = upload(&c, "/", "a.txt", false).await.unwrap_err();
        let Error::NoRename(_, temp, left) = &e else {
            panic!("{e:?}");
        };
        assert!(*left && e.to_string().contains(temp.as_str()), "{e}");
        assert_eq!(s.read(temp.trim_start_matches('/')), "NEW");
        // From now on straight under the name, but never over a file.
        upload(&c, "/", "a.txt", false).await.unwrap();
        assert_eq!(s.read("a.txt"), "NEW");
        for overwrite in [false, true] {
            assert!(upload(&c, "/", "taken.txt", overwrite).await.is_err());
            assert_eq!(s.read("taken.txt"), "OLD");
        }
    }
}

#[tokio::test]
async fn server_that_refuses_names_with_a_dot_gets_the_file() {
    let (s, c) = start(Behavior {
        no_dot_names: true,
        ..Default::default()
    })
    .await;
    s.put("taken.txt", "OLD");
    upload(&c, "/", "a.txt", false).await.unwrap();
    assert_eq!(s.read("a.txt"), "NEW");
    assert!(upload(&c, "/", "taken.txt", true).await.is_err());
    assert_eq!(s.read("taken.txt"), "OLD");
}

/// The library waits for a second line of such a reply until the time limit.
#[tokio::test]
async fn server_without_extensions_connects_at_once() {
    let started = std::time::Instant::now();
    let (_s, c) = start(Behavior {
        no_features: true,
        ..Default::default()
    })
    .await;
    assert_eq!(c.home(), "/");
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// Later files of a batch ask about one name instead of listing the directory twice each.
#[tokio::test]
async fn a_batch_does_not_list_the_directory_for_every_file() {
    let (s, c) = start(Behavior {
        mlsd: true,
        ..Default::default()
    })
    .await;
    s.put(".hidden", "OLD");
    for i in 0..5 {
        upload(&c, "/", &format!("{i}.txt"), false).await.unwrap();
    }
    assert_eq!(s.count("MLSD"), 1);
    assert!(matches!(
        upload(&c, "/", ".hidden", false).await,
        Err(Error::FileExists(_))
    ));
    assert_eq!(s.read(".hidden"), "OLD");
}

#[test]
fn log_text_has_no_words_of_the_server() {
    let said = "530 wrong secret-word";
    for e in [
        Error::AuthFailed("h:21".into(), said.into(), Some(530)),
        Error::Greeting("h:21".into(), said.into(), Some(421)),
        Error::Server(said.into()),
        Error::Lost("h:21".into(), said.into()),
        Error::PasswordRejected("h:21".into(), said.into()),
        Error::DataConnection("h:21".into(), said.into()),
    ] {
        assert!(!e.log().contains("secret-word"), "{}", e.log());
    }
    let refused = Error::AuthFailed("h:21".into(), said.into(), Some(530));
    assert_eq!(refused.log(), "login failed (the server answered 530)");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_shown_as_a_directory_is_not_removed_with_its_contents() {
    let (s, c) = start(Behavior {
        link_dir: Some(("/link", "/srv/www")),
        ..Default::default()
    })
    .await;
    s.put("link/precious", "x");
    let e = c.plan_removal("/link", &NEVER).await.unwrap_err();
    assert!(e.to_string().contains("another directory"), "{e}");
    assert!(c.remove("/link", 1, 1).await.is_err());
    // Also a link whose target differs only in the letter case.
    let (s2, c) = start(Behavior {
        link_dir: Some(("/Logs", "/logs")),
        ..Default::default()
    })
    .await;
    s2.put("Logs/precious", "x");
    assert!(c.remove("/Logs", 1, 1).await.is_err());
    for s in [s, s2] {
        assert_eq!(s.count("DELE") + s.count("RMD"), 0);
    }
}

/// The same when the directory becomes a link after its contents were counted.
#[tokio::test(flavor = "multi_thread")]
async fn removal_stops_at_a_directory_swapped_for_a_link() {
    let (s, c) = start(Behavior {
        link_dir: Some(("/tree/sub", "/other")),
        linked_at_dele: true,
        ..Default::default()
    })
    .await;
    for f in ["tree/first", "tree/sub/deep/a", "other/deep/a"] {
        s.put(f, "x");
    }
    let plan = c.plan_removal("/tree", &NEVER).await.unwrap();
    let e = c.remove("/tree", plan.files, plan.dirs).await.unwrap_err();
    // The test server stands the other directory in place of the link.
    assert_eq!(s.names("tree/sub/deep"), ["a"], "{e}");
    assert!(e.to_string().contains("after 1 of"), "{e}");
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_removed_when_the_server_does_not_confirm_the_directory() {
    let (s, c) = start(Behavior {
        no_pwd: true,
        ..Default::default()
    })
    .await;
    s.put("d/a", "x");
    let e = c.plan_removal("/d", &NEVER).await.unwrap_err();
    assert!(e.to_string().contains("PWD"), "{e}");
    assert!(c.remove("/d", 1, 1).await.is_err());
    assert_eq!(s.count("DELE") + s.count("RMD"), 0);
    // A single file needs no such check.
    c.remove("/d/a", 1, 0).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directory_below_a_link_is_removed() {
    let (s, c) = start(Behavior {
        link_dir: Some(("/www", "/srv/www")),
        ..Default::default()
    })
    .await;
    s.put("www/old/sub/x", "x");
    s.put("www/new", "x");
    let plan = c.plan_removal("/www/old", &NEVER).await.unwrap();
    assert_eq!((plan.files, plan.dirs), (1, 2));
    c.remove("/www/old", 1, 2).await.unwrap();
    assert_eq!(s.names("www"), ["new"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn names_outside_utf8_and_repeated_names_stop_a_removal_before_it_starts() {
    for line in [
        "-rw-r--r--    1 0        0               5 Dec 22 10:00 ra\u{FFFD}port.txt",
        "-rw-r--r--    1 0        0               5 Dec 22 10:00 a",
    ] {
        let (s, c) = start(Behavior {
            odd_line: Some(line),
            ..Default::default()
        })
        .await;
        s.put("d/a", "x");
        let e = c.plan_removal("/d", &NEVER).await.unwrap_err();
        assert!(e.to_string().contains("one by one"), "{e}");
        assert!(c.remove("/d", 2, 1).await.is_err());
        assert_eq!(s.count("DELE"), 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn spaces_at_the_start_of_a_name_are_kept() {
    for wide_gap in [false, true] {
        let (s, c) = start(Behavior {
            wide_gap,
            ..Default::default()
        })
        .await;
        s.put("d/ a.txt", "x");
        s.put("d/a.txt", "x");
        let mut shown: Vec<_> = c.list("/d").await.unwrap().entries;
        shown.sort_by(|a, b| a.name.cmp(&b.name));
        let shown: Vec<_> = shown.into_iter().map(|e| e.name).collect();
        assert_eq!(shown, [" a.txt", "a.txt"]);
        c.remove("/d/ a.txt", 1, 0).await.unwrap();
        assert_eq!(s.names("d"), ["a.txt"]);
        c.remove("/d", 1, 1).await.unwrap();
        assert!(s.names("").is_empty());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_item_gone_in_the_meantime_does_not_stop_a_removal() {
    for mlsd in [false, true] {
        let (s, c) = start(Behavior {
            mlsd,
            vanishes: Some("d/b"),
            ..Default::default()
        })
        .await;
        for f in ["d/a", "d/b", "d/c"] {
            s.put(f, "x");
        }
        c.remove("/d", 3, 1).await.unwrap();
        assert!(s.names("").is_empty());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_broken_removal_says_how_much_is_gone() {
    let (s, c) = start(Behavior {
        drop_at_dele: 3,
        ..Default::default()
    })
    .await;
    for i in 0..5 {
        s.put(&format!("d/{i}"), "x");
    }
    let e = c.remove("/d", 5, 1).await.unwrap_err();
    assert!(matches!(e, Error::Lost(..)), "{e:?}");
    assert!(e.to_string().contains("at least 2 of 6"), "{e}");
    assert_eq!(s.names("d").len(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_walk_frees_the_connection() {
    let (s, c) = start(Behavior {
        list_delay: Duration::from_millis(50),
        ..Default::default()
    })
    .await;
    for i in 0..200 {
        s.put(&format!("big/{i}/x"), "x");
    }
    for removal in [false, true] {
        let before = s.count("LIST");
        let cancel = Arc::new(AtomicBool::new(false));
        let (c2, stop) = (c.clone(), cancel.clone());
        let walk = tokio::spawn(async move {
            if removal {
                c2.plan_removal("/big", &stop).await.map(|_| ())
            } else {
                c2.scan("/big", &stop).await.map(|_| ())
            }
        });
        while s.count("LIST") < before + 3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        cancel.store(true, Ordering::SeqCst);
        assert!(matches!(walk.await.unwrap(), Err(Error::Cancelled)));
        assert!(s.count("LIST") < before + 100);
        // The same connection goes on.
        assert_eq!(c.list("/big").await.unwrap().entries.len(), 200);
        assert_eq!(s.count("USER"), 1);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_disk_is_the_reason_of_a_failed_upload() {
    let (s, c) = start(Behavior {
        quota: 1000,
        ..Default::default()
    })
    .await;
    // Large: the error comes while writing. Small: only at the end.
    for (size, chunks) in [(1 << 20, 100), (2000, 1)] {
        let mut up = c.begin_upload("/", "big", false).await.unwrap();
        let data = vec![1u8; size];
        let mut failed = None;
        for _ in 0..chunks {
            if let Err(e) = up.write(&data).await {
                failed = Some(e);
                break;
            }
        }
        let e = match failed {
            Some(e) => {
                up.abort().await;
                e
            }
            None => up.finish().await.unwrap_err(),
        };
        assert!(e.to_string().contains("Disk quota exceeded"), "{e}");
        assert!(s.names("").is_empty(), "{:?}", s.names(""));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_old_file_goes_even_when_the_connection_ends_on_it() {
    let (s, c) = start(Behavior {
        iis: true,
        drop_at_dele: 1,
        ..Default::default()
    })
    .await;
    s.put("web.config", "OLD");
    upload(&c, "/", "web.config", true).await.unwrap();
    assert_eq!(s.read("web.config"), "NEW");
    assert_eq!(s.names(""), ["web.config"]);
    // The dead connection is not kept for the next file.
    upload(&c, "/", "next.txt", false).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_cut_on_the_way_is_not_a_success() {
    for no_dot_names in [false, true] {
        let (s, c) = start(Behavior {
            cut_data: 2,
            no_dot_names,
            ..Default::default()
        })
        .await;
        let e = upload(&c, "/", "new.txt", false).await.unwrap_err();
        assert!(e.to_string().contains("cut before the end"), "{e}");
        assert!(s.names("").is_empty(), "{:?}", s.names(""));
        if !no_dot_names {
            s.put("site.conf", "OLD");
            upload(&c, "/", "site.conf", true).await.unwrap_err();
            assert_eq!(s.read("site.conf"), "OLD");
        }

        s.put("backup.tar", "12345");
        let to = s.root.with_extension(format!("to-{no_dot_names}"));
        let _ = std::fs::remove_file(&to);
        let fetch = |tree| {
            let (c, to) = (c.clone(), to.clone());
            async move { ssh::fetch_to(&c, &tree, &to, &NEVER, &|_, _| {}, false).await }
        };
        let tree = c.scan("/backup.tar", &NEVER).await.unwrap();
        let e = fetch(tree.clone()).await.unwrap_err();
        assert!(e.message.contains("cut before the end"), "{}", e.message);
        assert!(!to.exists());
        // A file that got shorter after the scan came whole.
        s.put("backup.tar", "12");
        assert_eq!(fetch(tree).await.unwrap().bytes, 2);
        std::fs::remove_file(&to).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_abort_does_not_wait_for_a_slow_link() {
    let (s, c) = start(Behavior {
        slow_stor: 1000,
        ..Default::default()
    })
    .await;
    let mut up = c.begin_upload("/", "big", false).await.unwrap();
    // As much as the system buffers take: at 10 kB/s they would drain for minutes.
    let data = vec![1u8; 100_000];
    while let Ok(res) = tokio::time::timeout(Duration::from_secs(1), up.write(&data)).await {
        res.unwrap();
    }
    eprintln!("PROBE abort starts");
    let aborted = tokio::time::timeout(Duration::from_secs(20), up.abort()).await;
    assert!(aborted.is_ok());
    assert!(s.names("").is_empty(), "{:?}", s.names(""));
}

#[tokio::test]
async fn a_closed_data_port_is_not_a_lost_connection() {
    let (_s, c) = start(Behavior {
        dead_pasv: true,
        ..Default::default()
    })
    .await;
    let e = c.list("/").await.unwrap_err();
    assert!(matches!(e, Error::DataConnection(..)), "{e:?}");
    assert!(e.to_string().contains("firewall"), "{e}");
    let e = upload(&c, "/", "a", false).await.unwrap_err();
    assert!(matches!(e, Error::DataConnection(..)), "{e:?}");
}

#[tokio::test]
async fn a_directory_that_cannot_be_entered_is_not_downloaded_as_a_file() {
    let (s, c) = start(Behavior {
        no_cwd: Some("/private"),
        ..Default::default()
    })
    .await;
    s.put("private/x", "x");
    let e = c.scan("/private", &NEVER).await.unwrap_err();
    assert!(e.to_string().contains("does not let"), "{e}");
}

#[tokio::test]
async fn unknown_sizes_are_counted_and_not_taken_for_zero() {
    let (s, c) = start(Behavior {
        mlsd: true,
        no_sizes: true,
        ..Default::default()
    })
    .await;
    s.put("d/a", "abc");
    let tree = c.scan("/d", &NEVER).await.unwrap();
    assert_eq!((tree.files, tree.size, tree.unsized_files), (1, 0, 1));
    assert_eq!(tree.items[0].size, None);
    assert_eq!(c.list("/d").await.unwrap().entries[0].size, None);
}

/// An account that may only add files: a replacement is refused before the file is sent, and the
/// first attempt names the file it left behind.
#[tokio::test]
async fn a_replacement_without_the_right_to_rename_leaves_one_named_file() {
    let (s, c) = start(Behavior {
        add_only: true,
        ..Default::default()
    })
    .await;
    s.put("taken.txt", "OLD");
    let e = upload(&c, "/", "taken.txt", true).await.unwrap_err();
    let left = s.names("");
    assert_eq!(left.len(), 2, "{left:?}");
    assert!(e.to_string().contains(&left[0]), "{left:?}: {e}");
    let e = upload(&c, "/", "taken.txt", true).await.unwrap_err();
    assert!(e.to_string().contains("rename"), "{e}");
    assert_eq!((s.names("").len(), s.count("STOR")), (2, 1));
    assert_eq!(s.read("taken.txt"), "OLD");
}

/// A target that only refuses to be replaced says nothing about renames in general.
#[tokio::test]
async fn one_refused_replacement_does_not_give_up_temporary_files() {
    let (s, c) = start(Behavior {
        refuse_rnto: vec![1, 2],
        ..Default::default()
    })
    .await;
    s.put("busy.txt", "OLD");
    upload(&c, "/", "busy.txt", true).await.unwrap_err();
    assert_eq!((s.read("busy.txt"), s.names("").len()), ("OLD".into(), 1));
    upload(&c, "/", "busy.txt", true).await.unwrap();
    assert_eq!((s.read("busy.txt"), s.names("").len()), ("NEW".into(), 1));
}

#[tokio::test]
async fn a_refused_password_differs_from_a_refused_user() {
    let refused = |at| async move {
        let behavior = Behavior {
            refuse_login_at: Some(at),
            ..Default::default()
        };
        try_start(behavior).await.1.err().unwrap()
    };
    let e = refused("PASS").await;
    assert!(matches!(e, Error::PasswordRejected(..)), "{e:?}");
    assert_eq!(e.log(), "login failed (the server answered 530)");
    let e = refused("USER").await;
    assert!(matches!(e, Error::AuthFailed(_, _, Some(530))), "{e:?}");
}

/// A rename refused once (an antivirus holding the new file) or a busy moment of the server must not
/// take the right to replace files away until the end of the session.
#[tokio::test]
async fn a_passing_refusal_does_not_stop_later_replacements() {
    let (s, c) = start(Behavior {
        refuse_rnto: vec![1],
        ..Default::default()
    })
    .await;
    s.put("taken.txt", "OLD");
    let e = upload(&c, "/", "a.txt", false).await.unwrap_err();
    assert!(matches!(e, Error::NoRename(_, _, false)), "{e:?}");
    upload(&c, "/", "a.txt", false).await.unwrap();
    upload(&c, "/", "taken.txt", true).await.unwrap();
    assert_eq!(
        (s.read("a.txt"), s.read("taken.txt")),
        ("NEW".into(), "NEW".into())
    );

    let (s, c) = start(Behavior {
        busy_stor: 1,
        ..Default::default()
    })
    .await;
    s.put("taken.txt", "OLD");
    upload(&c, "/", "a.txt", false).await.unwrap();
    upload(&c, "/", "b.txt", false).await.unwrap();
    assert_eq!(s.count("STOR /.keja-"), 2, "temporary names stay in use");
    upload(&c, "/", "taken.txt", true).await.unwrap();
    assert_eq!(s.names(""), ["a.txt", "b.txt", "taken.txt"]);
    assert_eq!(s.read("taken.txt"), "NEW");
}

#[tokio::test(flavor = "multi_thread")]
async fn everyday_work_on_a_server_like_iis() {
    let (s, c) = start(Behavior {
        iis: true,
        ..Default::default()
    })
    .await;
    s.put("Strona WWW/Zdjęcia z łąki/ż ó ł w.jpg", "x");
    s.put("Strona WWW/index.html", "OLD");
    s.put("other/keep", "x");
    let shown = c.list("/Strona WWW").await.unwrap();
    assert_eq!((shown.entries.len(), shown.more), (2, 0));
    // The same file in another letter case is asked about and replaced, never doubled.
    let e = upload(&c, "/Strona WWW", "INDEX.HTML", false)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::FileExists(_)), "{e}");
    upload(&c, "/Strona WWW", "index.html", true).await.unwrap();
    assert_eq!(s.read("Strona WWW/index.html"), "NEW");
    assert_eq!(s.names("Strona WWW").len(), 2);
    c.rename_entry("/Strona WWW/index.html", "Index.html")
        .await
        .unwrap();
    // The directory was entered by hand in another letter case.
    for dir in ["/strona www/Zdjęcia z łąki", "/Strona WWW"] {
        let plan = c.plan_removal(dir, &NEVER).await.unwrap();
        c.remove(dir, plan.files, plan.dirs).await.unwrap();
    }
    assert_eq!(
        (s.names(""), s.names("other")),
        (vec!["other".into()], vec!["keep".into()])
    );
}
