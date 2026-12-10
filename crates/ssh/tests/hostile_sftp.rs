//! Hostile or unusual SFTP servers: a directory that never ends, repeated and impossible names, a
//! file bigger than its attributes say and a read the server does not answer. The server is
//! `russh::server` with `russh_sftp::server` in the same process; the host key is made by
//! `ssh-keygen` (without it the tests are skipped).
#![cfg(unix)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use russh::server::{Auth as ServerAuth, Config, Handler, Msg, Session as ServerSession};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, Status, StatusCode,
    Version,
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
}

struct SftpSrv {
    fs: Fs,
    counter: usize,
    served: bool,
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
        Ok(Version::new())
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

    async fn opendir(&mut self, id: u32, _path: String) -> Result<Handle, Self::Error> {
        self.served = false;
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

/// An Ed25519 key without a passphrase (OpenSSH text); `None` without `ssh-keygen`.
fn keygen(dir: &Dir) -> Option<String> {
    let path = dir.0.join("host");
    let ok = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&path)
        .stdin(std::process::Stdio::null())
        .status()
        .ok()?
        .success();
    ok.then(|| std::fs::read_to_string(&path).ok()).flatten()
}

/// Starts the server and connects to it; returns the SFTP session (and the SSH session, which must
/// stay alive).
async fn connect(dir: &Dir, fs: Fs) -> Option<(Session, ssh::Sftp)> {
    let host = russh::keys::decode_secret_key(&keygen(dir)?, None).ok()?;
    let config = Arc::new(Config {
        methods: MethodSet::from(&[MethodKind::None][..]),
        keys: vec![host],
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.ok()?;
    let port = listener.local_addr().ok()?.port();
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
    Some((session, sftp))
}

#[tokio::test]
async fn endless_directory_is_read_with_a_limit() {
    let dir = temp_dir("endless");
    let Some((session, sftp)) = connect(&dir, Fs::EndlessDir).await else {
        return eprintln!("skipped: no ssh-keygen");
    };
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
    let dir = temp_dir("odd");
    let Some((session, sftp)) = connect(&dir, Fs::OddNames).await else {
        return eprintln!("skipped: no ssh-keygen");
    };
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
    let Some((session, sftp)) = connect(&dir, Fs::EndlessFile).await else {
        return eprintln!("skipped: no ssh-keygen");
    };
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
    let Some((session, sftp)) = connect(&dir, Fs::SilentRead).await else {
        return eprintln!("skipped: no ssh-keygen");
    };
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
