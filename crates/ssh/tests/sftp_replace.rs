//! Replacing and removing files over SFTP on a server in the test process, with real files on the
//! disk. The server can do what an OpenSSH one does not: have no `posix-rename`, refuse a chosen
//! rename, or report a link to a directory as a directory.
#![cfg(unix)]

use std::collections::HashMap;
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use russh::server::{Auth as ServerAuth, Config, Handler, Msg, Session as ServerSession};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use russh_sftp::protocol::{
    Attrs, File, FileAttributes, Handle, Name, OpenFlags, Packet, SftpHandle, Status, StatusCode,
    Version,
};
use ssh::{Auth, Hop, HostKeyVerifier, Session, Sftp, fetch_to};
use tokio::sync::Notify;
use zeroize::Zeroizing;

#[derive(Clone, Default)]
struct Behavior {
    /// The `posix-rename@openssh.com` extension.
    posix_rename: bool,
    /// These plain renames are refused (counted from 1).
    refuse_rename: Vec<usize>,
    /// `READDIR` gives the attributes of link targets.
    readdir_follows: bool,
    /// Only the group can be changed, as for an ordinary user.
    not_root: bool,
    /// The first removed file makes this directory a link to the other one.
    swap: Option<(PathBuf, PathBuf)>,
    /// Ends the SFTP channels, but not the connection.
    stop: Arc<Notify>,
}

type Log = Arc<Mutex<Vec<String>>>;

struct Files {
    behavior: Behavior,
    log: Log,
    files: HashMap<String, std::fs::File>,
    dirs: HashMap<String, (PathBuf, bool)>,
    next: u32,
}

fn key(h: &SftpHandle) -> String {
    String::from_utf8_lossy(h.as_bytes()).into_owned()
}

fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".into(),
        language_tag: "en".into(),
    }
}

fn err(e: std::io::Error) -> StatusCode {
    match e.kind() {
        std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    }
}

fn attrs(m: &std::fs::Metadata) -> FileAttributes {
    FileAttributes {
        size: Some(m.len()),
        uid: Some(m.uid()),
        gid: Some(m.gid()),
        permissions: Some(m.mode()),
        ..FileAttributes::empty()
    }
}

impl Files {
    fn handle(&mut self, id: u32) -> (String, Handle) {
        self.next += 1;
        let h = format!("h{}", self.next);
        let handle = h.as_str().into();
        (h, Handle { id, handle })
    }
}

impl russh_sftp::server::Handler for Files {
    type Error = StatusCode;

    fn unimplemented(&self) -> StatusCode {
        StatusCode::OpUnsupported
    }

    async fn init(&mut self, _: u32, _: HashMap<String, String>) -> Result<Version, StatusCode> {
        let mut v = Version::new();
        if self.behavior.posix_rename {
            v.extensions
                .insert("posix-rename@openssh.com".into(), "1".into());
        }
        Ok(v)
    }

    async fn extended(&mut self, id: u32, _: String, d: Vec<u8>) -> Result<Packet, StatusCode> {
        let len = u32::from_be_bytes(d[..4].try_into().unwrap()) as usize;
        let from = String::from_utf8(d[4..4 + len].to_vec()).unwrap();
        let to = String::from_utf8(d[8 + len..].to_vec()).unwrap();
        std::fs::rename(from, to).map_err(err)?;
        Ok(Packet::Status(ok(id)))
    }

    async fn realpath(&mut self, id: u32, p: String) -> Result<Name, StatusCode> {
        self.log.lock().unwrap().push("realpath".into());
        let files = vec![File::dummy(p)];
        Ok(Name { id, files })
    }

    async fn stat(&mut self, id: u32, p: String) -> Result<Attrs, StatusCode> {
        let attrs = attrs(&std::fs::metadata(p).map_err(err)?);
        Ok(Attrs { id, attrs })
    }

    async fn lstat(&mut self, id: u32, p: String) -> Result<Attrs, StatusCode> {
        let attrs = attrs(&std::fs::symlink_metadata(p).map_err(err)?);
        Ok(Attrs { id, attrs })
    }

    async fn setstat(
        &mut self,
        id: u32,
        p: String,
        a: FileAttributes,
    ) -> Result<Status, StatusCode> {
        if let (Some(u), Some(g)) = (a.uid, a.gid) {
            let now = std::fs::metadata(&p).map_err(err)?.uid();
            self.log.lock().unwrap().push(format!("chown {u}:{g}"));
            if self.behavior.not_root && u != now {
                return Err(StatusCode::PermissionDenied);
            }
            chown(&p, Some(u), Some(g)).map_err(err)?;
        }
        if let Some(m) = a.permissions {
            let mode = std::fs::Permissions::from_mode(m & 0o7777);
            std::fs::set_permissions(p, mode).map_err(err)?;
        }
        Ok(ok(id))
    }

    async fn open(
        &mut self,
        id: u32,
        p: String,
        flags: OpenFlags,
        _: FileAttributes,
    ) -> Result<Handle, StatusCode> {
        if flags.contains(OpenFlags::READ) {
            // Reading is not served: the channels end while the client waits for the answer.
            self.behavior.stop.notify_waiters();
            std::future::pending::<()>().await;
        }
        let mut options = std::fs::OpenOptions::new();
        let file = options.write(true).create_new(true).open(&p);
        let (h, handle) = self.handle(id);
        self.files.insert(h, file.map_err(|_| StatusCode::Failure)?);
        Ok(handle)
    }

    async fn write(
        &mut self,
        id: u32,
        h: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, StatusCode> {
        let file = self.files.get_mut(&key(&h)).ok_or(StatusCode::Failure)?;
        file.seek(SeekFrom::Start(offset)).map_err(err)?;
        file.write_all(&data).map_err(err)?;
        Ok(ok(id))
    }

    async fn close(&mut self, id: u32, h: SftpHandle) -> Result<Status, StatusCode> {
        self.files.remove(&key(&h));
        Ok(ok(id))
    }

    async fn opendir(&mut self, id: u32, p: String) -> Result<Handle, StatusCode> {
        if !std::fs::metadata(&p).map_err(err)?.is_dir() {
            return Err(StatusCode::Failure);
        }
        let (h, handle) = self.handle(id);
        self.dirs.insert(h, (p.into(), false));
        Ok(handle)
    }

    async fn readdir(&mut self, id: u32, h: SftpHandle) -> Result<Name, StatusCode> {
        let follows = self.behavior.readdir_follows;
        let (dir, read) = self.dirs.get_mut(&key(&h)).ok_or(StatusCode::Failure)?;
        if std::mem::replace(read, true) {
            return Err(StatusCode::Eof);
        }
        let files = std::fs::read_dir(dir).map_err(err)?.map(|e| {
            let path = e.unwrap().path();
            let meta = if follows {
                std::fs::metadata(&path)
            } else {
                std::fs::symlink_metadata(&path)
            };
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            File::new(name, attrs(&meta.unwrap()))
        });
        let files = files.collect();
        Ok(Name { id, files })
    }

    async fn remove(&mut self, id: u32, p: String) -> Result<Status, StatusCode> {
        std::fs::remove_file(p).map_err(err)?;
        if let Some((dir, to)) = self.behavior.swap.take() {
            std::fs::remove_dir_all(&dir).map_err(err)?;
            symlink(to, dir).map_err(err)?;
        }
        Ok(ok(id))
    }

    async fn rmdir(&mut self, id: u32, p: String) -> Result<Status, StatusCode> {
        std::fs::remove_dir(p).map_err(err)?;
        Ok(ok(id))
    }

    async fn rename(&mut self, id: u32, a: String, b: String) -> Result<Status, StatusCode> {
        let n = {
            let mut log = self.log.lock().unwrap();
            log.push("rename".into());
            log.iter().filter(|l| *l == "rename").count()
        };
        // A plain SFTP rename never replaces a file.
        if self.behavior.refuse_rename.contains(&n) || Path::new(&b).symlink_metadata().is_ok() {
            return Err(StatusCode::Failure);
        }
        std::fs::rename(a, b).map_err(err)?;
        Ok(ok(id))
    }
}

struct Server {
    behavior: Behavior,
    log: Log,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl Handler for Server {
    type Error = russh::Error;

    async fn auth_none(&mut self, _: &str) -> Result<ServerAuth, Self::Error> {
        Ok(ServerAuth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        _: &str,
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        session.channel_success(id)?;
        let files = Files {
            behavior: self.behavior.clone(),
            log: self.log.clone(),
            files: HashMap::new(),
            dirs: HashMap::new(),
            next: 0,
        };
        let channel = self.channels.remove(&id).unwrap();
        let (stop, handle) = (self.behavior.stop.clone(), session.handle());
        tokio::spawn(async move {
            stop.notified().await;
            let _ = handle.close(id).await;
        });
        russh_sftp::server::run(channel.into_stream(), files).await;
        Ok(())
    }
}

/// The session has to live as long as the channel.
async fn connect(behavior: Behavior) -> (Session, Sftp, Log) {
    let pair = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[7; 32]);
    let config = Arc::new(Config {
        methods: MethodSet::from(&[MethodKind::None][..]),
        keys: vec![russh::keys::PrivateKey::from(pair)],
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Log::default();
    let server_log = log.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let server = Server {
                behavior: behavior.clone(),
                log: server_log.clone(),
                channels: HashMap::new(),
            };
            let config = config.clone();
            tokio::spawn(async move {
                if let Ok(s) = russh::server::run_stream(config, sock, server).await {
                    let _ = s.await;
                }
            });
        }
    });
    let verify: HostKeyVerifier = Arc::new(|_| Box::pin(async { true }));
    let hop = Hop {
        host: "127.0.0.1".into(),
        port,
        username: "u".into(),
        methods: vec![Auth::Password(Arc::new(Zeroizing::new(port.to_string())))],
        legacy: false,
        keepalive: None,
    };
    let session = Session::connect(&[hop], verify).await.unwrap();
    let sftp = session.open_sftp().await.unwrap();
    (session, sftp, log)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(what: &str) -> TempDir {
        let name = format!("keja-sftp-{what}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir.canonicalize().unwrap())
    }

    fn names(&self) -> Vec<String> {
        let read = std::fs::read_dir(&self.0).unwrap();
        read.map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn replace(sftp: &Sftp, dir: &TempDir, name: &str) -> ssh::Result<()> {
    let dir = dir.0.display().to_string();
    let mut up = sftp.begin_upload(&dir, name, true).await?;
    up.write(b"NEW").await?;
    up.finish().await
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_renames_lose_nothing() {
    for (refuse, content, left) in [
        (vec![], "NEW", 1),
        // The new file cannot get its name: the old one comes back.
        (vec![2], "OLD", 1),
        // It does not come back either: both stay, and the message names them.
        (vec![2, 3], "", 2),
    ] {
        let dir = TempDir::new("refused");
        let file = dir.0.join("a.conf");
        std::fs::write(&file, "OLD").unwrap();
        let (_session, sftp, _) = connect(Behavior {
            refuse_rename: refuse.clone(),
            ..Default::default()
        })
        .await;
        let res = replace(&sftp, &dir, "a.conf").await;
        assert_eq!(res.is_ok(), refuse.is_empty());
        let now = std::fs::read_to_string(&file).unwrap_or_default();
        assert_eq!((now.as_str(), dir.names().len()), (content, left));
        if left == 2 {
            let e = res.unwrap_err().to_string();
            assert!(dir.names().iter().all(|n| e.contains(n)), "{e}");
            assert_eq!(e.matches("SFTP: ").count(), 1, "{e}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directory_that_took_the_name_is_not_moved_away() {
    for posix_rename in [false, true] {
        let dir = TempDir::new("taken");
        let target = dir.0.join("data");
        std::fs::write(&target, "OLD").unwrap();
        let (_session, sftp, _) = connect(Behavior {
            posix_rename,
            ..Default::default()
        })
        .await;
        let place = dir.0.display().to_string();
        let mut up = sftp.begin_upload(&place, "data", true).await.unwrap();
        up.write(b"NEW").await.unwrap();
        std::fs::remove_file(&target).unwrap();
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("precious"), "p").unwrap();
        up.finish().await.unwrap_err();
        assert!(target.join("precious").exists(), "{posix_rename}");
        assert_eq!(dir.names(), ["data"]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn replaced_file_keeps_its_owner_and_group() {
    // Giving a file away needs root; without it the test has nothing to check.
    let dir = TempDir::new("owner");
    let file = dir.0.join("config.php");
    std::fs::write(&file, "OLD").unwrap();
    let me = std::fs::metadata(&file).unwrap().uid();
    if chown(&file, Some(1000), Some(33)).is_err() {
        eprintln!("skipped: not root");
        return;
    }
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o6750)).unwrap();
    for not_root in [false, true] {
        let (_session, sftp, log) = connect(Behavior {
            posix_rename: true,
            not_root,
            ..Default::default()
        })
        .await;
        replace(&sftp, &dir, "config.php").await.unwrap();
        let m = std::fs::metadata(&file).unwrap();
        // An ordinary user keeps at least the group. Without the user the setuid bit goes too: the
        // program would run with the rights of whoever sent it.
        assert_eq!(m.mode() & 0o7777, if not_root { 0o2750 } else { 0o6750 });
        let owner = if not_root { me } else { 1000 };
        assert_eq!((m.uid(), m.gid()), (owner, 33), "{:?}", log.lock());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn removal_leaves_the_targets_of_links() {
    for readdir_follows in [false, true] {
        let dir = TempDir::new("links");
        let root = &dir.0;
        std::fs::create_dir_all(root.join("tree/sub")).unwrap();
        std::fs::create_dir_all(root.join("outside")).unwrap();
        std::fs::write(root.join("tree/sub/a"), "a").unwrap();
        std::fs::write(root.join("outside/precious"), "p").unwrap();
        symlink(root.join("outside"), root.join("tree/sub/to-dir")).unwrap();
        let (_session, sftp, _) = connect(Behavior {
            readdir_follows,
            ..Default::default()
        })
        .await;
        let tree = root.join("tree").display().to_string();
        let plan = sftp.plan_removal(&tree).await.unwrap();
        assert_eq!((plan.files, plan.dirs), (2, 2));
        sftp.remove(&tree, 2, 2).await.unwrap();
        assert!(!root.join("tree").exists());
        assert!(root.join("outside/precious").exists());
    }
}

/// A directory that becomes a link after its contents were counted: the names under it now lead
/// somewhere else.
#[tokio::test(flavor = "multi_thread")]
async fn removal_stops_at_a_directory_swapped_for_a_link() {
    // The swapped directory itself, or one above the next file.
    for (made, swapped) in [("tree/sub", "tree/sub"), ("tree/sub/deep", "tree/sub")] {
        let dir = TempDir::new("swapped");
        let root = &dir.0;
        let (made, swapped) = (root.join(made), root.join(swapped));
        let outside = root
            .join("outside")
            .join(made.strip_prefix(&swapped).unwrap());
        for d in [&made, &outside] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("a"), "a").unwrap();
        }
        std::fs::write(root.join("tree/first"), "f").unwrap();
        let (_session, sftp, _) = connect(Behavior {
            swap: Some((swapped, root.join("outside"))),
            ..Default::default()
        })
        .await;
        let tree = root.join("tree").display().to_string();
        let plan = sftp.plan_removal(&tree).await.unwrap();
        let e = sftp.remove(&tree, plan.files, plan.dirs).await.unwrap_err();
        assert!(outside.join("a").exists(), "{e}");
        assert!(e.to_string().contains("after 1 of"), "{e}");
    }
}

/// Removing would stop halfway: the server does not find a file under a name with U+FFFD.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn directory_with_a_name_outside_utf8_is_not_removed_at_all() {
    use std::os::unix::ffi::OsStrExt;
    let dir = TempDir::new("bytes");
    let tree = dir.0.join("tree");
    std::fs::create_dir(&tree).unwrap();
    std::fs::write(tree.join("a"), "a").unwrap();
    std::fs::write(tree.join(std::ffi::OsStr::from_bytes(b"\xb1.txt")), "b").unwrap();
    let (_session, sftp, _) = connect(Behavior::default()).await;
    assert!(
        sftp.plan_removal(&tree.display().to_string())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_dir(&tree).unwrap().count(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_batch_asks_about_its_directory_once() {
    let dir = TempDir::new("batch");
    let (_session, sftp, log) = connect(Behavior::default()).await;
    for name in ["a", "b", "c"] {
        replace(&sftp, &dir, name).await.unwrap();
    }
    let asked = log
        .lock()
        .unwrap()
        .iter()
        .filter(|l| *l == "realpath")
        .count();
    assert_eq!((asked, dir.names().len()), (1, 3));
}

#[tokio::test(flavor = "multi_thread")]
async fn closed_channel_stops_a_download_and_a_new_one_works() {
    let dir = TempDir::new("closed");
    let tree = dir.0.join("tree");
    std::fs::create_dir(&tree).unwrap();
    for name in ["a", "b", "c"] {
        std::fs::write(tree.join(name), name).unwrap();
    }
    let (session, sftp, _) = connect(Behavior::default()).await;
    let scanned = sftp.scan(&tree.display().to_string()).await.unwrap();
    assert!(!sftp.is_closed());
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let target = dir.0.join("copy");
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        fetch_to(&sftp, &scanned, &target, &cancel, &|_, _| {}, false),
    )
    .await
    .expect("the download does not wait for the request limit");
    assert!(res.is_err(), "the other files are not merely unreadable");
    assert!(sftp.is_closed());
    // The connection itself works.
    let again = session.open_sftp().await.unwrap();
    assert!(!again.is_closed());
    again.scan(&tree.display().to_string()).await.unwrap();
}
