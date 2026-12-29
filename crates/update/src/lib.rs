//! Updating the program from its own window: finding the package of a release on GitHub, downloading
//! it and checking it (`Source`), and telling how the running copy was installed (`method`), because
//! only the way it came can replace it.
//!
//! The interface names only the version. Everything else is fixed here: the repository, the names of
//! the files and the servers a download may be redirected to; a version that is not newer than the
//! running one is refused. So code injected into the window can at most install a newer release of
//! this program. The SHA-256 comes from the GitHub API over TLS: it catches a damaged or swapped
//! file, not a release published by someone who took over the repository (the packages are unsigned).

use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

mod method;
mod version;

pub use method::{Method, install_deb, method, start_installer};
pub use version::Version;

/// Limit of opening a connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Limit of waiting for the next piece of an answer.
const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Limit of the answer that describes a release.
const MAX_ANSWER: usize = 4 * 1024 * 1024;
/// Limit of a package (the packages have about 20 MB).
const MAX_PACKAGE: u64 = 300 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{}", lang::tr!("{0} is not a version newer than the one in use.", "{0} nie jest wersją nowszą od używanej.", .0))]
    NotNewer(String),
    #[error(
        "{}",
        lang::pick(
            "This release has no package for this system yet.",
            "To wydanie nie ma jeszcze pakietu dla tego systemu."
        )
    )]
    NoPackage,
    #[error("{}", lang::tr!("Could not download from GitHub: {}", "Nie udało się pobrać z GitHuba: {}", network(.0)))]
    Network(#[from] reqwest::Error),
    #[error("{}", lang::tr!("GitHub refused the download (status {0}). Try again later.", "GitHub odmówił pobrania (status {0}). Spróbuj ponownie później.", .0))]
    Status(u16),
    #[error(
        "{}",
        lang::pick(
            "GitHub sent an answer the program does not understand.",
            "GitHub przysłał odpowiedź, której program nie rozumie."
        )
    )]
    Answer,
    #[error(
        "{}",
        lang::pick(
            "The downloaded package is damaged: its checksum does not match the release. Nothing was installed.",
            "Pobrany pakiet jest uszkodzony: suma kontrolna nie zgadza się z wydaniem. Nic nie zostało zainstalowane."
        )
    )]
    Digest,
    #[error("{}", lang::tr!("Could not save the package: {0}", "Nie udało się zapisać pakietu: {0}", .0))]
    Disk(#[from] std::io::Error),
}

impl Error {
    /// Text for the diagnostic log, which is always in English.
    pub fn log(&self) -> String {
        match self {
            Self::NotNewer(_) => "not a newer version".into(),
            Self::NoPackage => "no package for this system".into(),
            Self::Network(e) => format!("network: {}", network(e)),
            Self::Status(code) => format!("GitHub answered with status {code}"),
            Self::Answer => "an answer that is not understood".into(),
            Self::Digest => "the checksum or the size does not match".into(),
            Self::Disk(e) => format!("disk: {e}"),
        }
    }
}

/// The innermost cause: the outer texts only say that a request failed.
fn network(e: &reqwest::Error) -> String {
    let mut cause: &dyn std::error::Error = e;
    while let Some(next) = cause.source() {
        cause = next;
    }
    cause.to_string()
}

/// A package of a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub name: String,
    pub size: u64,
    pub sha256: [u8; 32],
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    size: u64,
    digest: Option<String>,
}

/// The releases of the program.
pub struct Source {
    client: reqwest::Client,
    /// Address of the release descriptions, up to the tag.
    api: String,
    /// Address of the files, up to the tag.
    files: String,
}

/// Servers of GitHub: the ones that keep the files of releases (a download is redirected there) and
/// the API, which redirects to itself when the repository gets another name or owner.
fn github_host(host: &str) -> bool {
    matches!(host, "github.com" | "api.github.com") || host.ends_with(".githubusercontent.com")
}

impl Source {
    pub fn github() -> Result<Self, Error> {
        Self::new(
            "https://api.github.com/repos/KazmirBO/keja/releases/tags",
            "https://github.com/KazmirBO/keja/releases/download",
            true,
            github_host,
        )
    }

    fn new(
        api: &str,
        files: &str,
        https_only: bool,
        allowed: fn(&str) -> bool,
    ) -> Result<Self, Error> {
        let redirects = reqwest::redirect::Policy::custom(move |next| {
            if next.previous().len() > MAX_REDIRECTS {
                next.error("too many redirects")
            } else if next.url().host_str().is_some_and(allowed) {
                next.follow()
            } else {
                next.error("a redirect to another server")
            }
        });
        let client = reqwest::Client::builder()
            // The API refuses requests without a name of the program.
            .user_agent("keja")
            .https_only(https_only)
            .redirect(redirects)
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .build()?;
        Ok(Self {
            client,
            api: api.to_owned(),
            files: files.to_owned(),
        })
    }

    /// The package of the release `version` for the given kind of installation. `current` is the
    /// running version: only a newer one is looked for.
    pub async fn find(
        &self,
        version: &str,
        current: &str,
        method: &Method,
    ) -> Result<Package, Error> {
        let wanted = newer(version, current)?;
        let name = method.package(&wanted).ok_or(Error::NoPackage)?;
        let mut answer = self
            .client
            .get(format!("{}/v{wanted}", self.api))
            .header("accept", "application/vnd.github+json")
            .send()
            .await?;
        if !answer.status().is_success() {
            return Err(Error::Status(answer.status().as_u16()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = answer.chunk().await? {
            if body.len() + chunk.len() > MAX_ANSWER {
                return Err(Error::Answer);
            }
            body.extend_from_slice(&chunk);
        }
        package_in(&body, &wanted, &name)
    }

    /// Downloads a package to a new file and checks its size and checksum. A file that is not
    /// complete and correct is removed, also after an error and when the caller stops waiting.
    /// `progress` gets the number of bytes so far.
    pub async fn fetch(
        &self,
        version: &str,
        package: &Package,
        path: &Path,
        mut progress: impl FnMut(u64),
    ) -> Result<(), Error> {
        let version = Version::parse(version).ok_or_else(|| Error::NotNewer(version.to_owned()))?;
        let mut answer = self
            .client
            .get(format!("{}/v{version}/{}", self.files, package.name))
            .send()
            .await?;
        if !answer.status().is_success() {
            return Err(Error::Status(answer.status().as_u16()));
        }
        // Declared before `file`, so the file is closed first (Windows does not remove an open one).
        let mut partial = Partial(None);
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .await?;
        partial.0 = Some(path);
        let mut hash = Sha256::new();
        let mut done = 0u64;
        while let Some(chunk) = answer.chunk().await? {
            done += chunk.len() as u64;
            if done > package.size {
                break;
            }
            hash.update(&chunk);
            file.write_all(&chunk).await?;
            progress(done);
        }
        file.flush().await?;
        file.sync_all().await?;
        drop(file);
        if done != package.size || hash.finalize()[..] != package.sha256[..] {
            return Err(Error::Digest);
        }
        partial.0 = None;
        Ok(())
    }
}

/// Removes the file of a download that did not end well: what is left of it takes room on a disk
/// that may just have run out of it.
struct Partial<'a>(Option<&'a Path>);

impl Drop for Partial<'_> {
    fn drop(&mut self) {
        if let Some(path) = self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Checks a downloaded package again, right before it is installed: it may have waited on the disk
/// for an answer of the user.
pub fn verify(path: &Path, package: &Package) -> Result<(), Error> {
    let mut hash = Sha256::new();
    let mut file = std::fs::File::open(path)?;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = std::io::Read::read(&mut file, &mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    if hash.finalize()[..] == package.sha256[..] {
        Ok(())
    } else {
        Err(Error::Digest)
    }
}

fn newer(version: &str, current: &str) -> Result<Version, Error> {
    match (Version::parse(version), Version::parse(current)) {
        (Some(v), Some(c)) if v > c => Ok(v),
        _ => Err(Error::NotNewer(version.chars().take(40).collect())),
    }
}

/// The package called `name` in the description of a release.
fn package_in(body: &[u8], version: &Version, name: &str) -> Result<Package, Error> {
    let release: Release = serde_json::from_slice(body).map_err(|_| Error::Answer)?;
    if release.draft || release.tag_name != format!("v{version}") {
        return Err(Error::Answer);
    }
    let asset = release
        .assets
        .into_iter()
        .find(|a| a.name == name)
        .ok_or(Error::NoPackage)?;
    let sha256 = asset
        .digest
        .as_deref()
        .and_then(|d| d.strip_prefix("sha256:"))
        .and_then(digest_bytes)
        .ok_or(Error::Answer)?;
    if asset.size == 0 || asset.size > MAX_PACKAGE {
        return Err(Error::Answer);
    }
    Ok(Package {
        name: asset.name,
        size: asset.size,
        sha256,
    })
}

fn digest_bytes(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use tokio::io::AsyncReadExt;

    /// An HTTP server that gives fixed answers by path, one connection at a time.
    async fn server(routes: Vec<(&'static str, String, Vec<u8>)>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut b = [0u8; 1024];
                    let n = socket.read(&mut b).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    request.extend_from_slice(&b[..n]);
                }
                let request = String::from_utf8_lossy(&request).into_owned();
                let path = request.split(' ').nth(1).unwrap_or_default();
                let (head, body) = routes
                    .iter()
                    .find(|(p, _, _)| *p == path)
                    .map(|(_, h, b)| (h.clone(), b.clone()))
                    .unwrap_or(("404 Not Found\r\n".into(), Vec::new()));
                let head = format!(
                    "HTTP/1.1 {head}content-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(&body).await;
            }
        });
        address
    }

    fn source(address: &str) -> Source {
        Source::new(
            &format!("{address}/api"),
            &format!("{address}/files"),
            false,
            |host| host == "127.0.0.1",
        )
        .unwrap()
    }

    fn package(body: &[u8]) -> Package {
        Package {
            name: "keja_0.3.0_amd64.deb".into(),
            size: body.len() as u64,
            sha256: Sha256::digest(body).into(),
        }
    }

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("keja-update-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn description(tag: &str, digest: &str) -> Vec<u8> {
        format!(
            r#"{{"tag_name":"{tag}","draft":false,"prerelease":true,"assets":[
                {{"name":"SHA256SUMS","size":10,"digest":null}},
                {{"name":"keja_0.3.0_amd64.deb","size":5,"digest":"{digest}"}}]}}"#
        )
        .into_bytes()
    }

    #[test]
    fn reads_the_package_of_a_release() {
        let v = Version::parse("0.3.0").unwrap();
        let digest = format!("sha256:{}", "ab".repeat(32));
        let name = "keja_0.3.0_amd64.deb";
        let p = package_in(&description("v0.3.0", &digest), &v, name).unwrap();
        assert_eq!((p.size, p.sha256), (5, [0xab; 32]));
        // Another release, a missing package, no usable checksum.
        assert!(matches!(
            package_in(&description("v0.2.9", &digest), &v, name),
            Err(Error::Answer)
        ));
        assert!(matches!(
            package_in(
                &description("v0.3.0", &digest),
                &v,
                "keja_0.3.0_aarch64.dmg"
            ),
            Err(Error::NoPackage)
        ));
        assert!(matches!(
            package_in(&description("v0.3.0", "sha512:00"), &v, name),
            Err(Error::Answer)
        ));
        assert!(matches!(
            package_in(b"<html>", &v, name),
            Err(Error::Answer)
        ));
    }

    #[test]
    fn only_a_newer_version() {
        assert!(newer("0.2.2-rc15", "0.2.2-rc9").is_ok());
        assert!(newer("0.2.2", "0.2.2-rc14").is_ok());
        for v in ["0.2.2-rc9", "0.2.1", "", "../0.9.0", "0.9.0/x", "latest"] {
            assert!(
                matches!(newer(v, "0.2.2-rc9"), Err(Error::NotNewer(_))),
                "{v}"
            );
        }
    }

    #[test]
    fn servers_of_github() {
        assert!(github_host("github.com"));
        assert!(github_host("api.github.com"));
        assert!(!github_host("api.github.com.example.org"));
        assert!(!github_host("evil.github.com"));
        assert!(github_host("release-assets.githubusercontent.com"));
        assert!(!github_host("githubusercontent.com.example.org"));
        assert!(!github_host("evilgithub.com"));
    }

    #[tokio::test]
    async fn downloads_and_checks() {
        let dir = Dir::new("ok");
        let body = vec![7u8; 100_000];
        let address = server(vec![(
            "/files/v0.3.0/keja_0.3.0_amd64.deb",
            "200 OK\r\n".into(),
            body.clone(),
        )])
        .await;
        let path = dir.0.join("p.deb");
        let mut last = 0;
        let p = package(&body);
        source(&address)
            .fetch("0.3.0", &p, &path, |n| last = n)
            .await
            .unwrap();
        assert_eq!(last, 100_000);
        assert_eq!(std::fs::read(&path).unwrap(), body);
        verify(&path, &p).unwrap();
        std::fs::write(&path, b"swapped").unwrap();
        assert!(matches!(verify(&path, &p), Err(Error::Digest)));
    }

    #[tokio::test]
    async fn refuses_a_changed_file() {
        let dir = Dir::new("bad");
        let address = server(vec![(
            "/files/v0.3.0/keja_0.3.0_amd64.deb",
            "200 OK\r\n".into(),
            b"other".to_vec(),
        )])
        .await;
        let source = source(&address);
        // The same length with other bytes, a longer file and a shorter one.
        for expected in [&b"bytes"[..], b"byt", b"bytes and more"] {
            let path = dir.0.join("p.deb");
            let res = source
                .fetch("0.3.0", &package(expected), &path, |_| {})
                .await;
            assert!(matches!(res, Err(Error::Digest)), "{res:?}");
            assert!(!path.exists());
        }
    }

    /// The server gives a half of the package and then breaks the connection or falls silent.
    #[tokio::test]
    async fn an_interrupted_download_leaves_no_file() {
        let dir = Dir::new("broken");
        for silent in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let _ = socket.read(&mut [0u8; 4096]).await;
                let head = b"HTTP/1.1 200 OK\r\ncontent-length: 100000\r\n\r\n";
                socket.write_all(head).await.unwrap();
                socket.write_all(&[7u8; 50_000]).await.unwrap();
                if silent {
                    std::future::pending::<()>().await;
                }
            });
            let path = dir.0.join("p.deb");
            let (some, mut started) = tokio::sync::mpsc::unbounded_channel();
            let (source, package) = (source(&address), package(&[7u8; 100_000]));
            let work = source.fetch("0.3.0", &package, &path, |n| {
                let _ = some.send(n);
            });
            if silent {
                // A cancelled download: `select!` drops the future in the middle.
                tokio::select! {
                    r = work => panic!("{r:?}"),
                    n = started.recv() => assert!(n.is_some()),
                }
            } else {
                let res = work.await;
                assert!(matches!(res, Err(Error::Network(_))), "{res:?}");
                assert!(started.recv().await.is_some());
            }
            assert!(!path.exists(), "silent: {silent}");
        }
    }

    #[tokio::test]
    async fn does_not_follow_redirects_elsewhere() {
        let dir = Dir::new("redirect");
        let address = server(vec![(
            "/files/v0.3.0/keja_0.3.0_amd64.deb",
            "302 Found\r\nlocation: http://localhost:1/x\r\n".into(),
            Vec::new(),
        )])
        .await;
        let path = dir.0.join("p.deb");
        let res = source(&address)
            .fetch("0.3.0", &package(b"x"), &path, |_| {})
            .await;
        let text = res.unwrap_err().to_string();
        assert!(text.contains("a redirect to another server"), "{text}");
        assert!(!path.exists());
    }

    #[test]
    fn the_log_stays_in_english() {
        lang::with(lang::Lang::Pl, || {
            for e in [Error::Digest, Error::Status(503), Error::NoPackage] {
                assert!(e.log().is_ascii());
                assert_ne!(e.to_string(), e.log());
            }
            assert_eq!(Error::Status(503).log(), "GitHub answered with status 503");
        });
    }

    #[tokio::test]
    async fn a_missing_release_is_a_status() {
        let address = server(Vec::new()).await;
        let res = source(&address).find("0.3.0", "0.2.0", &Method::Deb).await;
        assert!(matches!(res, Err(Error::Status(404))), "{res:?}");
    }
}
