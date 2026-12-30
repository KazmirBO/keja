//! Hostile or unusual SFTP servers: a directory that never ends, repeated and impossible names, a
//! file bigger than its attributes say and a read the server does not answer. The server is
//! `russh::server` with `russh_sftp::server` in the same process.

mod common;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use russh::server::{Auth as ServerAuth, Config, Handler, Msg, Session as ServerSession};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Packet, SftpHandle, Status,
    StatusCode, Version,
};
use ssh::{Auth, Hop, HostKeyVerifier, Session};
use zeroize::Zeroizing;

/// Behavior of the SFTP server.
#[derive(Clone, Copy, PartialEq)]
enum Fs {
    /// Every READDIR gets 1000 new names, the directory has no end.
    EndlessDir,
    /// A directory with a repeated name, an empty name and a name with `/`.
    OddNames,
    /// The file `/f` has 10 bytes in its attributes, and the read never ends.
    EndlessFile,
    /// The server does not answer a file read.
    SilentRead,
    /// READDIR gives the attributes of the target of a link (stat instead of lstat): `/d/link` is
    /// shown as a directory. `/d/odd` cannot be checked at all.
    LinksAsDirs,
    /// Letter case does not matter in names, and an ordinary rename does not take the name of the
    /// file itself (OpenSSH on macOS). The names are in `CASE_BLIND`.
    CaseBlind,
}

/// The files of `Fs::CaseBlind` (one test uses it).
static CASE_BLIND: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn last_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap()
}

struct SftpSrv {
    fs: Fs,
    counter: usize,
    served: bool,
    dir: String,
}

fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".into(),
        language_tag: "en-US".into(),
    }
}

fn dir_attrs() -> FileAttributes {
    FileAttributes {
        permissions: Some(0o040_755),
        ..Default::default()
    }
}

fn file_attrs(size: u64) -> FileAttributes {
    FileAttributes {
        size: Some(size),
        permissions: Some(0o100_644),
        ..Default::default()
    }
}

impl russh_sftp::server::Handler for SftpSrv {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        let mut version = Version::new();
        if self.fs == Fs::CaseBlind {
            let name = "posix-rename@openssh.com".to_string();
            version.extensions.insert(name, "1".into());
        }
        Ok(version)
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let name = last_name(&path);
        let attrs = match self.fs {
            Fs::LinksAsDirs if name == "link" => FileAttributes {
                permissions: Some(0o120_777),
                ..Default::default()
            },
            Fs::LinksAsDirs if name == "odd" => return Err(StatusCode::PermissionDenied),
            Fs::CaseBlind => {
                let names = CASE_BLIND.lock().unwrap();
                if !names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                    return Err(StatusCode::NoSuchFile);
                }
                file_attrs(1)
            }
            _ => dir_attrs(),
        };
        Ok(Attrs { id, attrs })
    }

    async fn rename(
        &mut self,
        _id: u32,
        _old: String,
        _new: String,
    ) -> Result<Status, Self::Error> {
        Err(StatusCode::Failure)
    }

    async fn extended(
        &mut self,
        id: u32,
        request: String,
        data: Vec<u8>,
    ) -> Result<Packet, Self::Error> {
        assert_eq!(request, "posix-rename@openssh.com");
        // Two strings, each after its length.
        let len = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
        let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
        let (old, new) = (text(&data[4..4 + len]), text(&data[8 + len..]));
        let mut names = CASE_BLIND.lock().unwrap();
        names.retain(|n| !n.eq_ignore_ascii_case(last_name(&old)));
        names.push(last_name(&new).to_string());
        Ok(Packet::Status(ok(id)))
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        Ok(Name {
            id,
            files: vec![File::dummy(path)],
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let attrs = if path == "/f" {
            file_attrs(10)
        } else {
            dir_attrs()
        };
        Ok(Attrs { id, attrs })
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        self.served = false;
        self.dir = path;
        Ok(Handle {
            id,
            handle: "d".into(),
        })
    }

    async fn readdir(&mut self, id: u32, _handle: SftpHandle) -> Result<Name, Self::Error> {
        match self.fs {
            Fs::OddNames => {
                if self.served {
                    return Err(StatusCode::Eof);
                }
                self.served = true;
                let files = ["a", "a", "", "x/y", ".", "..", "b"]
                    .iter()
                    .map(|n| File::new(*n, file_attrs(1)))
                    .collect();
                Ok(Name { id, files })
            }
            Fs::LinksAsDirs | Fs::CaseBlind => {
                if self.served {
                    return Err(StatusCode::Eof);
                }
                self.served = true;
                let files = match self.fs {
                    Fs::CaseBlind => {
                        let names = CASE_BLIND.lock().unwrap();
                        let names = names.iter();
                        names.map(|n| File::new(n, file_attrs(1))).collect()
                    }
                    _ if self.dir == "/d" => ["real", "link", "odd"]
                        .iter()
                        .map(|n| File::new(*n, dir_attrs()))
                        .collect(),
                    _ => vec![File::new("x", file_attrs(1))],
                };
                Ok(Name { id, files })
            }
            _ => {
                let files = (0..1000)
                    .map(|_| {
                        self.counter += 1;
                        File::new(format!("p{}", self.counter), file_attrs(1))
                    })
                    .collect();
                Ok(Name { id, files })
            }
        }
    }

    async fn close(&mut self, id: u32, _handle: SftpHandle) -> Result<Status, Self::Error> {
        Ok(ok(id))
    }

    async fn open(
        &mut self,
        id: u32,
        _filename: String,
        _pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        Ok(Handle {
            id,
            handle: "f".into(),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        _handle: SftpHandle,
        _offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        if self.fs == Fs::SilentRead {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
        Ok(Data {
            id,
            data: vec![7; len.min(32 * 1024) as usize],
        })
    }
}

struct Srv {
    fs: Fs,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl Handler for Srv {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<ServerAuth, Self::Error> {
        Ok(ServerAuth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        match self.channels.remove(&channel) {
            Some(ch) if name == "sftp" => {
                session.channel_success(channel)?;
                let handler = SftpSrv {
                    fs: self.fs,
                    counter: 0,
                    served: false,
                    dir: String::new(),
                };
                russh_sftp::server::run(ch.into_stream(), handler).await;
            }
            _ => session.channel_failure(channel)?,
        }
        Ok(())
    }
}

/// Directory with the key, removed after the test.
struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(tag: &str) -> Dir {
    let d = std::env::temp_dir().join(format!("keja-hsftp-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    Dir(d)
}

/// Starts the server and connects to it; returns the SFTP session (and the SSH session, which must
/// stay alive).
async fn connect(fs: Fs) -> (Session, ssh::Sftp) {
    let host = common::key("host");
    let config = Arc::new(Config {
        methods: MethodSet::from(&[MethodKind::None][..]),
        keys: vec![host],
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let config = config.clone();
            let handler = Srv {
                fs,
                channels: HashMap::new(),
            };
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, socket, handler).await {
                    let _ = session.await;
                }
            });
        }
    });
    let verifier: HostKeyVerifier = Arc::new(|_| Box::pin(async { true }));
    let hop = Hop {
        host: "127.0.0.1".into(),
        port,
        username: "admin".into(),
        methods: vec![Auth::Password(Arc::new(Zeroizing::new("x".to_owned())))],
        legacy: false,
        keepalive: None,
    };
    let session = Session::connect(&[hop], verifier).await.unwrap();
    let sftp = session.open_sftp().await.unwrap();
    (session, sftp)
}

#[tokio::test]
async fn endless_directory_is_read_with_a_limit() {
    let (session, sftp) = connect(Fs::EndlessDir).await;
    // Panel: the first entries and a lower bound of the rest, instead of collecting a directory
    // without end.
    let list = tokio::time::timeout(Duration::from_secs(60), sftp.list("/d"))
        .await
        .expect("reading a directory without end must finish")
        .unwrap();
    assert_eq!(list.entries.len(), ssh::MAX_ENTRIES);
    assert!(list.more > 0);
    // Download: an error instead of a scan without end.
    let err = tokio::time::timeout(Duration::from_secs(60), sftp.scan("/d"))
        .await
        .expect("scanning a directory without end must finish")
        .unwrap_err();
    assert!(err.to_string().contains("more than"), "{err}");
    session.disconnect().await;
}

#[tokio::test]
async fn repeated_and_impossible_names_are_skipped() {
    let (session, sftp) = connect(Fs::OddNames).await;
    let list = sftp.list("/d").await.unwrap();
    let names: Vec<&str> = list.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["a", "b"]);
    // A repeated "a", an empty name and "x/y" (without "." and "..").
    assert_eq!(list.more, 3);
    let tree = sftp.scan("/d").await.unwrap();
    let rels: Vec<String> = tree.items.iter().map(|i| i.rel.join("/")).collect();
    assert_eq!(rels, ["a", "a", "b"]);
    assert_eq!(tree.skipped_other, 2);
    session.disconnect().await;
}

#[tokio::test]
async fn file_larger_than_announced_does_not_fill_the_disk() {
    let dir = temp_dir("big");
    let (session, sftp) = connect(Fs::EndlessFile).await;
    let tree = sftp.scan("/f").await.unwrap();
    assert_eq!((tree.kind, tree.size), (ssh::TreeKind::File, 10));
    let never = AtomicBool::new(false);
    let target = dir.0.join("file");
    let err = ssh::fetch_to(&sftp, &tree, &target, &never, &|_, _| {}, false)
        .await
        .unwrap_err();
    assert!(err.message.contains("much larger"), "{}", err.message);
    // Only the stage goes to the log, without the path.
    assert!(!err.log.contains(&*dir.0.to_string_lossy()), "{}", err.log);
    assert!(!target.exists());
    let left: Vec<_> = std::fs::read_dir(&dir.0)
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.starts_with(".keja-"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    session.disconnect().await;
}

#[tokio::test]
async fn cancel_does_not_wait_for_a_silent_server() {
    let dir = temp_dir("silent");
    let (session, sftp) = connect(Fs::SilentRead).await;
    let tree = sftp.scan("/f").await.unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let c2 = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        c2.store(true, Ordering::SeqCst);
    });
    let target = dir.0.join("file");
    let started = Instant::now();
    let done = ssh::fetch_to(&sftp, &tree, &target, &cancel, &|_, _| {}, false)
        .await
        .unwrap();
    assert!(done.cancelled, "{done:?}");
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(!target.exists());
    drop(sftp);
    drop(session);
}

#[tokio::test]
async fn a_scan_does_not_enter_a_link_shown_as_a_directory() {
    let (session, sftp) = connect(Fs::LinksAsDirs).await;
    let tree = sftp.scan("/d").await.unwrap();
    let rels: Vec<String> = tree.items.iter().map(|i| i.rel.join("/")).collect();
    assert_eq!(rels, ["real", "odd", "real/x"]);
    assert_eq!((tree.skipped_links, tree.unreadable), (1, 1));
    session.disconnect().await;
}

#[tokio::test]
async fn letter_case_of_a_name_can_be_changed_where_it_does_not_matter() {
    let (session, sftp) = connect(Fs::CaseBlind).await;
    let set = |names: &[&str]| {
        *CASE_BLIND.lock().unwrap() = names.iter().map(|n| n.to_string()).collect();
    };
    set(&["readme", "other"]);
    let path = sftp.rename_entry("/d/readme", "README").await.unwrap();
    assert_eq!(path, "/d/README");
    assert_eq!(*CASE_BLIND.lock().unwrap(), ["other", "README"]);
    // Another file stays, also one that differs only in the letter case.
    set(&["readme", "README", "other"]);
    for taken in ["README", "OTHER"] {
        let e = sftp.rename_entry("/d/readme", taken).await.unwrap_err();
        assert!(matches!(e, ssh::Error::NameTaken(_)), "{e}");
    }
    // The replacing rename is never used for a new name.
    assert!(sftp.rename_entry("/d/readme", "new").await.is_err());
    assert_eq!(CASE_BLIND.lock().unwrap().len(), 3);
    session.disconnect().await;
}
