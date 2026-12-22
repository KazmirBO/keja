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
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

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
    /// A line added to every listing.
    odd_line: Option<&'static str>,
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
        self.root.join(path.trim_start_matches('/'))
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
        if all {
            for dots in [".", ".."] {
                out +=
                    &format!("drwxr-xr-x    2 0        0            4096 Dec 22 10:00 {dots}\r\n");
            }
        }
        for name in names(&self.real(cwd, "")) {
            let meta = std::fs::metadata(self.real(cwd, &name)).unwrap();
            if self.behavior.mlsd {
                let kind = if meta.is_dir() { "dir" } else { "file" };
                out += &format!("type={kind};size={}; {name}\r\n", meta.len());
            } else if all || !name.starts_with('.') {
                let perms = if meta.is_dir() {
                    "drwxr-xr-x"
                } else {
                    "-rw-r-----"
                };
                let len = meta.len();
                out += &format!("{perms}    1 0        0        {len:8} Dec 22 10:00 {name}\r\n");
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
            "USER" => "331 Please specify the password.".into(),
            "PASS" => "230 Login successful.".into(),
            "TYPE" | "OPTS" | "NOOP" | "SITE" => "200 Ok.".into(),
            "QUIT" => return w.write_all(b"221 Goodbye.\r\n").await,
            "FEAT" if b.no_features => "211 No features".into(),
            "FEAT" => format!(
                "211-Features:\r\n SIZE\r\n{} UTF8\r\n211 End",
                if b.mlsd { " MLST type*;size*;\r\n" } else { "" }
            ),
            "PWD" => {
                let shown = match b.link_dir {
                    Some((link, target)) if cwd.starts_with(link) => cwd.replacen(link, target, 1),
                    _ if cwd.is_empty() => "/".into(),
                    _ => cwd.clone(),
                };
                format!("257 \"{shown}\" is the current directory")
            }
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
                let l = TcpListener::bind("127.0.0.1:0").await?;
                let port = l.local_addr()?.port();
                data = Some(l);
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
                w.write_all(b"150 Ok to send data.\r\n").await?;
                match cmd {
                    "STOR" => {
                        let mut buf = Vec::new();
                        let _ = d.read_to_end(&mut buf).await;
                        std::fs::write(&path, buf)?;
                    }
                    "RETR" => d.write_all(&std::fs::read(&path)?).await?,
                    _ if arg == "-a" && b.list_all_is_a_name => {}
                    _ => d.write_all(s.listing(&cwd, arg == "-a").as_bytes()).await?,
                }
                d.shutdown().await?;
                "226 Transfer complete.".into()
            }
            "MKD" => done(std::fs::create_dir(&path).is_ok()).replace("250", "257"),
            "DELE" => {
                tokio::time::sleep(b.dele_delay).await;
                done(std::fs::remove_file(&path).is_ok())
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
                done(!b.refuse_rnto.contains(&n) && std::fs::rename(from, &path).is_ok())
            }
            _ => "550 Failed.".into(),
        };
        w.write_all(format!("{reply}\r\n").as_bytes()).await?;
    }
}

async fn start(behavior: Behavior) -> (Arc<Server>, Client) {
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
    let client = Client::connect(params, |_| async { true }).await.unwrap();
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
    let tree = c.scan("/www").await.unwrap();
    let dst = s.root.with_extension("download");
    let _ = std::fs::remove_dir_all(&dst);
    let cancel = AtomicBool::new(false);
    let out = ssh::fetch_to(&c, &tree, &dst, &cancel, &|_, _| {}, false).await;
    assert_eq!(out.unwrap().files, 3);
    assert_eq!(names(&dst), [".htaccess", ".well-known", "a"]);
    std::fs::remove_dir_all(&dst).unwrap();
    let plan = c.plan_removal("/www").await.unwrap();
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
    assert!(c.plan_removal("/a").await.is_err());
    assert!(c.remove("/a", 2, 2).await.is_err());
    assert_eq!(s.count("DELE") + s.count("RMD"), 0);
    let tree = c.scan("/a").await.unwrap();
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
    let tree = c.scan("/d").await.unwrap();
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
    assert!(c.plan_removal("/d").await.is_err());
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
    ] {
        assert!(!e.log().contains("secret-word"), "{}", e.log());
    }
    let refused = Error::AuthFailed("h:21".into(), said.into(), Some(530));
    assert_eq!(refused.log(), "login failed (the server answered 530)");
}
