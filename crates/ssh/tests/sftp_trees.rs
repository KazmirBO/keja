//! Random directory trees over SFTP on a real `sshd`: whatever is downloaded, sent back, interrupted
//! or removed must be complete, and nothing outside the named tree may change. The trees come from a
//! seed, so a failure repeats (`KEJA_TREE_SEEDS=17` or `1-500`). Skipped without `sshd` and
//! `ssh-keygen`. Linux only: other systems do not keep all of these names apart.
#![cfg(target_os = "linux")]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, PermissionsExt, lchown, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use ssh::{Auth, FetchOutcome, Hop, HostKeyVerifier, KeyOrigin, Session, Sftp, TreeKind, Upload};

/// SplitMix64: enough for tests, and the same numbers on every computer.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
    fn pick<'a, T: ?Sized>(&mut self, of: &[&'a T]) -> &'a T {
        of[self.below(of.len())]
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut v: Vec<u8> = (0..len.div_ceil(8))
            .flat_map(|_| self.next().to_le_bytes())
            .collect();
        v.truncate(len);
        v
    }
}

fn find(bin: &str) -> Option<PathBuf> {
    std::env::var_os("PATH")?
        .to_string_lossy()
        .split(':')
        .chain(["/usr/sbin", "/sbin"])
        .map(|d| Path::new(d).join(bin))
        .find(|p| p.is_file())
}

struct Env {
    sshd: Child,
    dir: PathBuf,
    port: u16,
    user: String,
    /// Owner of the files on the server, when the tests run as root: the permissions mean nothing to
    /// root, so the session belongs to `nobody`.
    owner: Option<(u32, u32)>,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = self.sshd.kill();
        let _ = self.sshd.wait();
        open_up(&self.dir);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn output(cmd: &mut Command) -> Option<String> {
    let out = cmd.output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn setup() -> Option<Env> {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let (sshd, keygen) = (find("sshd")?, find("ssh-keygen")?);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("keja-trees-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    for name in ["host", "user"] {
        let key = dir.join(name);
        output(
            Command::new(&keygen)
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(key),
        )?;
    }
    let id = |args: &[&str]| output(Command::new("id").args(args));
    let mut user = id(&["-un"])?;
    let mut owner = None;
    if id(&["-u"])? == "0" {
        user = "nobody".into();
        let number = |flag| id(&[flag, "nobody"])?.parse::<u32>().ok();
        owner = Some((number("-u")?, number("-g")?));
    }
    // Another test may take the port in the meantime; then `sshd` ends at once.
    for _ in 0..5 {
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let mut child = Command::new(&sshd)
            .args(["-D", "-f", "/dev/null", "-p", &port.to_string(), "-h"])
            .arg(dir.join("host"))
            .args(["-o", "ListenAddress=127.0.0.1", "-o", "UsePAM=no"])
            .args(["-o", "StrictModes=no", "-o", "PidFile=none"])
            .args(["-o", "Subsystem=sftp internal-sftp"])
            .args(["-o", "ForceCommand=internal-sftp"])
            .arg("-o")
            .arg(format!("AuthorizedKeysFile={}/user.pub", dir.display()))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        for _ in 0..50 {
            std::thread::sleep(Duration::from_millis(100));
            if child.try_wait().ok().flatten().is_some() {
                break;
            }
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Some(Env {
                    sshd: child,
                    dir,
                    port,
                    user,
                    owner,
                });
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    panic!("sshd did not start");
}

impl Env {
    async fn connect(&self) -> (Session, Sftp) {
        let text = ssh::read_key_file(&self.dir.join("user")).unwrap();
        let hop = Hop {
            host: "127.0.0.1".into(),
            port: self.port,
            username: self.user.clone(),
            methods: vec![Auth::Key {
                key: ssh::parse_key(&text, None).unwrap(),
                origin: KeyOrigin::Stored,
            }],
            legacy: false,
            keepalive: None,
        };
        let trust: HostKeyVerifier = Arc::new(|_| Box::pin(async { true }));
        let session = Session::connect(&[hop], trust).await.unwrap();
        let sftp = session.open_sftp().await.unwrap();
        (session, sftp)
    }

    /// A new empty directory on the server.
    fn place(&self, name: &str) -> PathBuf {
        let path = self.dir.join(name);
        std::fs::create_dir(&path).unwrap();
        self.give(&path);
        path
    }

    fn give(&self, path: &Path) {
        if let Some((uid, gid)) = self.owner {
            lchown(path, Some(uid), Some(gid)).unwrap();
        }
    }

    /// Kills the processes that serve the connections; the server itself goes on.
    fn cut(&self) {
        let mut parents = vec![self.sshd.id().to_string()];
        while let Some(parent) = parents.pop() {
            let children = format!("/proc/{parent}/task/{parent}/children");
            let children = std::fs::read_to_string(children).unwrap_or_default();
            for child in children.split_whitespace() {
                parents.push(child.to_string());
                let _ = Command::new("kill").args(["-9", child]).status();
            }
        }
    }
}

/// Gives the permissions back, so that the test can read and remove everything.
fn open_up(path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.is_symlink() {
        return;
    }
    let mode = if meta.is_dir() { 0o755 } else { 0o644 };
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    if meta.is_dir() {
        for e in std::fs::read_dir(path).into_iter().flatten().flatten() {
            open_up(&e.path());
        }
    }
}

/// Names that go wrong easily: blanks at the ends, letter case, Unicode in both forms, control and
/// direction characters, everything special to a shell, a pattern or a listing, bytes outside
/// UTF-8, the longest ones.
fn name(rng: &mut Rng) -> OsString {
    const FIXED: &[&str] = &[
        " a",
        "a ",
        " ",
        "   ",
        "a",
        "A",
        ".",
        "..x",
        "...",
        ". ",
        " .",
        "a.",
        ".a",
        ".A",
        "za\u{17c}\u{f3}\u{142}\u{107}",
        "zaz\u{307}o\u{301}\u{142}c\u{301}",
        "\u{e9}",
        "e\u{301}",
        "\u{c9}",
        "new\nline",
        "new_line",
        "\n",
        "\r",
        "tab\t",
        "a;b",
        "-rf",
        "-a",
        "a -> b",
        "\"q\"",
        "'q'",
        "%s%n",
        "*",
        "?",
        "[ab]",
        "\\",
        "a\\b",
        "~",
        "~a",
        "$(id)",
        "`id`",
        "total 12",
        "CON",
        "nul.txt",
        "a (1)",
        "a (2)",
        "a\u{202e}b",
        "a_b",
        "\u{fffd}",
        "\u{1f4be}",
        "a:b",
        "a|b",
        "#",
        "&",
        "x.tar.gz",
        ".keja-0123456789abcdef.part",
        "\u{7f}",
        "\u{85}",
    ];
    match rng.below(12) {
        0 => {
            let len = 250 + rng.below(6);
            "x".repeat(len).into()
        }
        1 => {
            let len = 120 + rng.below(8);
            "\u{17c}".repeat(len).into()
        }
        2 => OsString::from_vec(vec![b'a', 0xff, b'0' + rng.below(5) as u8]),
        3..=5 => format!("n{}", rng.below(1000)).into(),
        _ => match rng.pick(FIXED) {
            "." => "dot".into(),
            n => n.into(),
        },
    }
}

/// Sizes around the limits of the pieces: SFTP packets, the reads of the library and of `fetch_to`.
fn size(rng: &mut Rng) -> usize {
    const EDGES: &[usize] = &[
        0,
        1,
        32_768,
        65_536,
        255 * 1024,
        256 * 1024,
        261_120,
        262_131,
        1 << 20,
    ];
    match rng.below(4) {
        0 => rng.below(200),
        1 => rng.below(700_000),
        _ => (EDGES[rng.below(EDGES.len())] + 1).saturating_sub(rng.below(3)),
    }
}

#[derive(Debug, Default)]
struct Expected {
    /// Files that can be read, by their path in the tree.
    files: BTreeMap<PathBuf, Vec<u8>>,
    dirs: BTreeSet<PathBuf>,
    links: usize,
    special: usize,
    /// Files and directories the account must not read, or with names that do not come through.
    closed: usize,
}

/// Makes a random tree in `dir`. `locked` allows items without the right to read them, `odd` allows
/// names outside UTF-8.
struct Maker<'a> {
    env: &'a Env,
    rng: &'a mut Rng,
    root: PathBuf,
    outside: PathBuf,
    locked: bool,
    odd: bool,
    left: usize,
    made: Expected,
}

impl Maker<'_> {
    fn fill(&mut self, rel: &Path, depth: usize) {
        let mut names = BTreeSet::new();
        for _ in 0..self.rng.below(9) {
            let n = name(self.rng);
            if self.odd || n.to_str().is_some() {
                names.insert(n);
            }
        }
        for n in names {
            if self.left == 0 {
                return;
            }
            self.left -= 1;
            let rel = rel.join(&n);
            let path = self.root.join(&rel);
            let garbled = n.to_str().is_none();
            match self.rng.below(12) {
                0 => {
                    // Dangling, a loop, up the tree, out of it (a file and a directory).
                    let target = match self.rng.below(5) {
                        0 => PathBuf::from("nowhere"),
                        1 => PathBuf::from(&n),
                        2 => PathBuf::from(".."),
                        3 => self.outside.join("file"),
                        _ => self.outside.clone(),
                    };
                    symlink(target, &path).unwrap();
                    self.env.give(&path);
                    self.made.links += 1;
                }
                1 => {
                    assert!(
                        Command::new("mkfifo")
                            .arg("--")
                            .arg(&path)
                            .status()
                            .unwrap()
                            .success()
                    );
                    self.env.give(&path);
                    self.made.special += 1;
                }
                2..=4 if depth < 6 => {
                    std::fs::create_dir(&path).unwrap();
                    self.env.give(&path);
                    let locked = self.locked && self.rng.one_in(5);
                    if garbled {
                        // Its name does not lead anywhere, so neither do the names in it.
                        self.made.closed += 1;
                    } else {
                        self.made.dirs.insert(rel.clone());
                        if locked {
                            std::fs::write(path.join("hidden"), "x").unwrap();
                            let mode = self.rng.pick(&[&0o000, &0o300, &0o100]);
                            let mode = std::fs::Permissions::from_mode(*mode);
                            std::fs::set_permissions(&path, mode).unwrap();
                            self.made.closed += 1;
                        } else {
                            self.fill(&rel, depth + 1);
                        }
                    }
                }
                _ => {
                    let len = size(self.rng);
                    let data = self.rng.bytes(len);
                    std::fs::write(&path, &data).unwrap();
                    self.env.give(&path);
                    if garbled || (self.locked && self.rng.one_in(6)) {
                        let mode = std::fs::Permissions::from_mode(0o000);
                        std::fs::set_permissions(&path, mode).unwrap();
                        self.made.closed += 1;
                    } else {
                        self.made.files.insert(rel, data);
                    }
                }
            }
        }
    }
}

fn make(
    env: &Env,
    rng: &mut Rng,
    root: &Path,
    outside: &Path,
    locked: bool,
    odd: bool,
) -> Expected {
    let mut m = Maker {
        env,
        rng,
        root: root.to_path_buf(),
        outside: outside.to_path_buf(),
        locked,
        odd,
        left: 60,
        made: Expected::default(),
    };
    m.fill(Path::new(""), 0);
    m.made
}

/// Everything under `dir`: the path, and what is there (the content, the target of a link, the mode
/// is left out). What the tests themselves must not read is only named.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(dir: &Path, rel: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for e in std::fs::read_dir(dir).into_iter().flatten() {
            let e = e.unwrap();
            let rel = rel.join(e.file_name());
            let meta = e.path().symlink_metadata().unwrap();
            let what = if meta.is_symlink() {
                let target = std::fs::read_link(e.path()).unwrap();
                [b"link ", target.as_os_str().as_bytes()].concat()
            } else if meta.is_dir() {
                walk(&e.path(), &rel, out);
                b"dir".to_vec()
            } else if meta.is_file() {
                match std::fs::read(e.path()) {
                    Ok(data) => [b"file ", &data[..]].concat(),
                    Err(_) => b"locked".to_vec(),
                }
            } else {
                format!("special {}", meta.ino()).into_bytes()
            };
            out.insert(rel, what);
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, Path::new(""), &mut out);
    out
}

/// The local names that `fetch_to` may give a file or a directory with this name on the server.
fn local_name_of(name: &OsStr) -> String {
    ssh::local_name(name.to_str().unwrap(), false).unwrap()
}

/// Compares a download with the server: every file exactly once with its content, in the directory of
/// its parent, under its name or this name with a number; nothing else.
fn compare(what: &str, made: &Expected, local: &Path) {
    let got = snapshot(local);
    // Local directory of every directory on the server, from the top down (the order of the set).
    let mut taken: BTreeSet<PathBuf> = BTreeSet::new();
    let fits =
        |rel: &Path, parent: &Path, is: &dyn Fn(&[u8]) -> bool, taken: &BTreeSet<PathBuf>| {
            let want = local_name_of(rel.file_name().unwrap());
            let candidates = got
                .iter()
                .filter(|(p, w)| p.parent() == Some(parent) && !taken.contains(*p) && is(w));
            let mut names: Vec<&PathBuf> = candidates.map(|(p, _)| p).collect();
            names.sort_by_key(|p| p.file_name() != Some(OsStr::new(&want)));
            names.first().map(|p| (*p).clone())
        };
    let mut place: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    place.insert(PathBuf::new(), PathBuf::new());
    for dir in &made.dirs {
        let parent = place[dir.parent().unwrap()].clone();
        let name = local_name_of(dir.file_name().unwrap());
        // Exactly the name, or with a number when two names became the same.
        let exact = parent.join(&name);
        let found = if got.get(&exact).is_some_and(|w| w == b"dir") && !taken.contains(&exact) {
            Some(exact)
        } else {
            fits(dir, &parent, &|w| w == b"dir", &taken)
        };
        let found = found.unwrap_or_else(|| panic!("{what}: no directory {dir:?}"));
        taken.insert(found.clone());
        place.insert(dir.clone(), found);
    }
    for (file, data) in &made.files {
        let parent = &place[file.parent().unwrap()];
        let content = [b"file ", &data[..]].concat();
        let found = fits(file, parent, &|w| w == content, &taken);
        let found = found.unwrap_or_else(|| panic!("{what}: {file:?} missing or damaged"));
        taken.insert(found);
    }
    let extra: Vec<_> = got.keys().filter(|p| !taken.contains(*p)).collect();
    assert!(extra.is_empty(), "{what}: not on the server: {extra:?}");
}

async fn fetch(
    sftp: &Sftp,
    from: &Path,
    to: &Path,
    cancel: &AtomicBool,
) -> Result<FetchOutcome, String> {
    let tree = sftp
        .scan(from.to_str().unwrap())
        .await
        .map_err(|e| e.to_string())?;
    ssh::fetch_to(sftp, &tree, to, cancel, &|_, _| {}, false)
        .await
        .map_err(|e| e.message)
}

async fn write_all(up: &mut Upload, data: &[u8]) -> ssh::Result<()> {
    for part in data.chunks(1 << 20) {
        up.write(part).await?;
    }
    Ok(())
}

async fn send(sftp: &Sftp, dir: &str, name: &str, data: &[u8], over: bool) -> ssh::Result<()> {
    let mut up = sftp.begin_upload(dir, name, over).await?;
    if let Err(e) = write_all(&mut up, data).await {
        up.abort().await;
        return Err(e);
    }
    up.finish().await
}

/// The seeds of this run.
fn seeds() -> Vec<u64> {
    let text = std::env::var("KEJA_TREE_SEEDS").unwrap_or_else(|_| "1-4".into());
    let (from, to) = text.split_once('-').unwrap_or((&text, &text));
    (from.parse().unwrap()..=to.parse().unwrap()).collect()
}

/// Something next to the trees that no operation on them may touch.
fn outside(env: &Env) -> PathBuf {
    let dir = env.place("outside");
    for f in ["file", "other", "sub/deep"] {
        let path = dir.join(f);
        let _ = std::fs::create_dir(path.parent().unwrap());
        std::fs::write(&path, "keep").unwrap();
        env.give(&path);
        env.give(path.parent().unwrap());
    }
    dir
}

#[tokio::test(flavor = "multi_thread")]
async fn trees_come_down_whole_and_go_back() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd");
    };
    let (_session, sftp) = env.connect().await;
    let outside = outside(&env);
    let never = AtomicBool::new(false);
    for seed in seeds() {
        let what = format!("seed {seed}");
        let rng = &mut Rng(seed);
        let root = env.place(&format!("tree {seed} "));
        let made = make(&env, rng, &root, &outside, true, true);
        let tree = sftp.scan(root.to_str().unwrap()).await.unwrap();
        assert_eq!(tree.skipped_links, made.links, "{what}");
        assert_eq!(tree.skipped_other, made.special, "{what}");
        let local = env.dir.join(format!("local {seed}"));
        let done = fetch(&sftp, &root, &local, &never).await.unwrap();
        // What could not be read is counted, never left out in silence.
        assert_eq!(done.files, made.files.len(), "{what}");
        assert_eq!(
            done.unreadable + tree.unreadable,
            made.closed,
            "{what}: {done:?} {tree:?}"
        );
        assert_eq!(done.unnamed, 0, "{what}");
        let mut with_garbled = made;
        // A directory whose name is outside UTF-8 comes empty under a changed name.
        for item in &tree.items {
            if item.kind == TreeKind::Dir && item.rel.iter().any(|n| n.contains('\u{fffd}')) {
                with_garbled.dirs.insert(item.rel.iter().collect());
            }
        }
        compare(&what, &with_garbled, &local);

        // Back to the server under the names the program lets through.
        let back = env.place(&format!("back {seed}"));
        let mut sent = BTreeMap::new();
        for (rel, w) in snapshot(&local) {
            let to = back.join(rel.parent().unwrap());
            if !to.is_dir() {
                continue;
            }
            let (to, name) = (
                to.to_str().unwrap(),
                rel.file_name().unwrap().to_str().unwrap(),
            );
            let res = match w.strip_prefix(b"file ") {
                Some(data) => send(&sftp, to, name, data, false).await,
                None => sftp.make_dir(to, name).await.map(|_| ()),
            };
            if ssh::valid_file_name(name) {
                res.unwrap_or_else(|e| panic!("{what}: {rel:?}: {e}"));
                sent.insert(rel, w);
            } else {
                assert!(
                    matches!(res, Err(ssh::Error::InvalidFileName)),
                    "{what}: {rel:?}"
                );
            }
        }
        assert_eq!(snapshot(&back), sent, "{what}");
    }
}

/// Downloads and uploads broken off at a random moment, by the user or by a server that goes away.
#[tokio::test(flavor = "multi_thread")]
async fn broken_off_transfers_leave_nothing_half_done() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd");
    };
    let outside = outside(&env);
    let seeds = seeds();
    let mut broken = 0;
    for seed in &seeds {
        let what = format!("seed {seed}");
        let rng = &mut Rng(!seed);
        let (session, sftp) = env.connect().await;
        let root = env.place(&format!("tree {seed}"));
        let mut made = make(&env, rng, &root, &outside, false, false);
        for n in 0..2 {
            let (rel, data) = (PathBuf::from(format!("zz{n}")), rng.bytes(3_000_000));
            std::fs::write(root.join(&rel), &data).unwrap();
            env.give(&root.join(&rel));
            made.files.insert(rel, data);
        }
        let local = env.dir.join(format!("local {seed}"));
        let cancel = AtomicBool::new(false);
        let wait = Duration::from_micros(rng.next() % 200_000);
        let kill = rng.one_in(2);
        let (res, ()) = tokio::join!(fetch(&sftp, &root, &local, &cancel), async {
            tokio::time::sleep(wait).await;
            if kill {
                env.cut();
            } else {
                cancel.store(true, Ordering::SeqCst);
            }
        });
        let whole = matches!(&res, Ok(done) if !done.cancelled);
        broken += usize::from(!whole);
        if whole || local.exists() {
            // Only whole files, each of them one of the server.
            let known: BTreeSet<&[u8]> = made.files.values().map(|d| &d[..]).collect();
            for (rel, w) in snapshot(&local) {
                if let Some(data) = w.strip_prefix(b"file ") {
                    assert!(known.contains(data), "{what}: {rel:?} is cut");
                }
            }
        }
        if whole {
            compare(&what, &made, &local);
        }

        // The same with a file that replaces another one: the old or the new content, never a cut
        // file and never no file.
        drop(session);
        let (session, sftp) = env.connect().await;
        let dir = env.place(&format!("up {seed}"));
        let len = 2_000_000 + rng.below(3_000_000);
        let (old, new) = (rng.bytes(1000), rng.bytes(len));
        std::fs::write(dir.join("file"), &old).unwrap();
        env.give(&dir.join("file"));
        let wait = Duration::from_micros(rng.next() % 100_000);
        let to = dir.to_str().unwrap();
        let mut up = sftp.begin_upload(to, "file", true).await.unwrap();
        let (cut, res) = if kill {
            let (_, res) = tokio::join!(
                async {
                    tokio::time::sleep(wait).await;
                    env.cut();
                },
                async {
                    write_all(&mut up, &new).await?;
                    up.finish().await
                }
            );
            (true, res)
        } else {
            match tokio::time::timeout(wait, write_all(&mut up, &new)).await {
                Ok(res) => {
                    res.unwrap();
                    (false, up.finish().await)
                }
                Err(_) => {
                    up.abort().await;
                    (false, Err(ssh::Error::Sftp("stopped".into())))
                }
            }
        };
        let now = std::fs::read(dir.join("file")).unwrap_or_else(|e| panic!("{what}: lost: {e}"));
        match res {
            Ok(()) => assert!(now == new, "{what}: reported as sent"),
            Err(_) => {
                broken += 1;
                assert!(
                    now == old || (cut && now == new),
                    "{what}: {} bytes",
                    now.len()
                );
            }
        }
        for name in snapshot(&dir)
            .into_keys()
            .filter(|n| n != Path::new("file"))
        {
            let name = name.to_str().unwrap();
            // Only a lost connection leaves its hidden temporary file.
            assert!(
                cut && name.starts_with(".keja-") && name.ends_with(".part"),
                "{what}: {name}"
            );
        }
        drop(session);
    }
    eprintln!("{broken} of {} transfers broken off", 2 * seeds.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn removal_stays_in_its_tree() {
    let Some(env) = setup() else {
        return eprintln!("skipped: no sshd");
    };
    let (_session, sftp) = env.connect().await;
    let outside = outside(&env);
    let kept = snapshot(&outside);
    for seed in seeds() {
        let what = format!("seed {seed}");
        let rng = &mut Rng(seed.wrapping_mul(7919));
        let parent = env.place(&format!("parent {seed}"));
        // A name that differs from its neighbors only a little.
        let (name, near) = [
            ("a", "A"),
            ("a", "a "),
            (" a", "a"),
            ("e\u{301}", "\u{e9}"),
            ("*", "ab"),
            ("a\\b", "b"),
        ][rng.below(6)];
        for n in [name, near] {
            std::fs::create_dir(parent.join(n)).unwrap();
            env.give(&parent.join(n));
        }
        std::fs::write(parent.join(near).join("keep"), "keep").unwrap();
        let root = parent.join(name);
        // Control characters are refused in a path from the interface, not inside the tree.
        let (locked, odd) = (rng.one_in(3), rng.one_in(3));
        let made = make(&env, rng, &root, &outside, locked, odd);
        let before = snapshot(&parent);
        let path = root.to_str().unwrap();
        let plan = sftp.plan_removal(path).await;
        if let Ok(plan) = &plan {
            assert_eq!(plan.files + plan.dirs, before.len() - 2, "{what}");
            let e = sftp.remove(path, plan.files + 1, plan.dirs).await;
            assert!(e.is_err(), "{what}");
            assert_eq!(snapshot(&parent), before, "{what}: other numbers");
            sftp.remove(path, plan.files, plan.dirs)
                .await
                .unwrap_or_else(|e| panic!("{what}: {e}"));
            assert!(!root.exists(), "{what}");
        } else {
            assert!(
                made.closed > 0
                    || before
                        .keys()
                        .any(|p| p.to_string_lossy().contains('\u{fffd}')),
                "{what}: {plan:?}"
            );
            assert_eq!(snapshot(&parent), before, "{what}: refused");
        }
        let near = parent.join(near).join("keep");
        assert_eq!(std::fs::read(near).unwrap(), b"keep", "{what}");
        assert_eq!(snapshot(&outside), kept, "{what}: outside");
    }
}
