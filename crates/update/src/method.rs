//! How the running copy was installed, and starting the installation of a downloaded package.

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::Version;

/// What can replace the running copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Method {
    /// The NSIS installer (Windows).
    Installer,
    /// The deb package, through apt.
    Deb,
    /// Portage owns the files, so the user updates the package. The name of the overlay the package
    /// came from, when known.
    Portage(Option<String>),
    /// Portage has replaced the program under this copy, which is still the old version: it only has
    /// to be started again.
    Restart,
    /// The disk image, from which the user moves the program (macOS).
    Dmg,
    /// Anything else (built from source, unpacked by hand): only the releases page.
    Page,
}

impl Method {
    /// Name of the release file for this way of installing.
    pub fn package(&self, version: &Version) -> Option<String> {
        match self {
            Self::Installer => Some(format!("keja_{version}_x64-setup.exe")),
            Self::Deb => Some(format!("keja_{version}_amd64.deb")),
            Self::Dmg => Some(format!("keja_{version}_aarch64.dmg")),
            Self::Portage(_) | Self::Restart | Self::Page => None,
        }
    }

    /// The command that updates the package, for a copy owned by Portage (to be run as root).
    pub fn command(&self) -> Option<String> {
        let Self::Portage(overlay) = self else {
            return None;
        };
        let sync = match overlay {
            Some(name) => format!("emaint sync -r {name}"),
            None => "emaint sync -a".to_owned(),
        };
        Some(format!(
            "{sync} && emerge --ask --update --oneshot net-misc/keja-bin"
        ))
    }
}

/// How the running program was installed.
pub fn method() -> Method {
    match std::env::current_exe() {
        Ok(exe) if cfg!(windows) => windows(&exe),
        Ok(exe) if cfg!(target_os = "macos") => macos(&exe),
        Ok(exe) => linux(&exe, Path::new("/")),
        Err(_) => Method::Page,
    }
}

/// The installer puts its uninstaller next to the program.
fn windows(exe: &Path) -> Method {
    if cfg!(target_arch = "x86_64") && exe.with_file_name("uninstall.exe").is_file() {
        Method::Installer
    } else {
        Method::Page
    }
}

fn macos(exe: &Path) -> Method {
    let bundled = exe.parent().is_some_and(|p| p.ends_with("Contents/MacOS"));
    if cfg!(target_arch = "aarch64") && bundled {
        Method::Dmg
    } else {
        Method::Page
    }
}

/// Asks the databases of the package managers which package owns the program (`root` is `/` outside
/// the tests).
fn linux(exe: &Path, root: &Path) -> Method {
    let new = replaced(exe, root);
    let exe = new.as_deref().unwrap_or(exe);
    if let Some(entry) = portage_entry(exe, root) {
        if new.is_some() {
            return Method::Restart;
        }
        let overlay = std::fs::read_to_string(entry.join("repository"))
            .ok()
            .map(|r| r.trim().to_owned())
            // The name goes into a command that the user copies.
            .filter(|r| {
                !r.is_empty()
                    && !r.starts_with('-')
                    && r.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            });
        return Method::Portage(overlay);
    }
    let owned = std::fs::read_to_string(root.join("var/lib/dpkg/info/keja.list"))
        .is_ok_and(|list| list.lines().any(|l| Path::new(l) == exe));
    let tools = [PKEXEC, APT_GET]
        .iter()
        .all(|t| root.join(t.trim_start_matches('/')).is_file());
    if cfg!(target_arch = "x86_64") && owned && tools {
        Method::Deb
    } else {
        Method::Page
    }
}

/// The path of the program when another file has taken its place since the start: the system then
/// gives the path of the running one with ` (deleted)` at the end, which no package owns.
fn replaced(exe: &Path, root: &Path) -> Option<PathBuf> {
    let path = exe.to_str()?.strip_suffix(" (deleted)")?;
    let file = |p: &str| root.join(p.trim_start_matches('/')).is_file();
    (file(path) && !file(exe.to_str()?)).then(|| PathBuf::from(path))
}

fn portage_entry(exe: &Path, root: &Path) -> Option<PathBuf> {
    // An entry of CONTENTS: `obj <path> <md5> <time>`.
    let line = format!("obj {} ", exe.to_str()?);
    std::fs::read_dir(root.join("var/db/pkg/net-misc"))
        .ok()?
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("keja-bin-"))
        .map(|e| e.path())
        .find(|p| {
            std::fs::read_to_string(p.join("CONTENTS"))
                .is_ok_and(|c| c.lines().any(|l| l.starts_with(&line)))
        })
}

/// Starts the installer with a progress bar only (`/P`), as an update (`/UPDATE`: shortcuts and data
/// stay) that starts the program again (`/R`). The program has to end right after that, because the
/// installer replaces its files.
pub fn start_installer(path: &Path) -> io::Result<()> {
    Command::new(path)
        .args(["/P", "/R", "/UPDATE"])
        .stdin(Stdio::null())
        .spawn()
        .map(|_| ())
}

const PKEXEC: &str = "/usr/bin/pkexec";
const APT_GET: &str = "/usr/bin/apt-get";

/// Arguments of pkexec that install the package `path`. dpkg reads `0.2.2-rc16` as newer than
/// `0.2.2`, so without `--allow-downgrades` apt refuses a stable release in place of a pre-release;
/// that the package is newer has already been checked by the order of the releases (`Source::find`).
fn deb_args(path: &Path) -> [&OsStr; 5] {
    [
        OsStr::new(APT_GET),
        OsStr::new("install"),
        OsStr::new("--yes"),
        OsStr::new("--allow-downgrades"),
        path.as_os_str(),
    ]
}

/// Installs a deb package with apt, which also brings new dependencies; the system asks for the
/// administrator password (polkit). Waits for the end, so it must not run on a runtime thread.
/// An error is a text for the user and one for the diagnostic log.
pub fn install_deb(path: &Path) -> Result<(), (String, String)> {
    let out = Command::new(PKEXEC)
        .args(deb_args(path))
        .stdin(Stdio::null())
        // Nobody reads it, and a pipe would break under dpkg when the program is closed meanwhile.
        .stdout(Stdio::null())
        .output()
        .map_err(|e| (deb_error(None, ""), e.to_string()))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    // apt starts the lines that say why it failed with `E: `.
    let reason = stderr
        .lines()
        .rev()
        .find(|l| l.starts_with("E: "))
        .unwrap_or_default();
    Err((
        deb_error(out.status.code(), reason),
        format!("{} {reason}", out.status),
    ))
}

fn deb_error(code: Option<i32>, reason: &str) -> String {
    match code {
        // pkexec: 126 when the user closed the question, 127 when permission was not given or
        // nothing could ask for it.
        Some(126) => lang::pick(
            "The installation was cancelled: no permission was given.",
            "Instalacja przerwana: nie udzielono uprawnień.",
        )
        .into(),
        Some(127) => lang::pick(
            "The system did not give permission to install the package.",
            "System nie udzielił uprawnień do instalacji pakietu.",
        )
        .into(),
        _ if reason.is_empty() => lang::pick(
            "The package could not be installed.",
            "Nie udało się zainstalować pakietu.",
        )
        .into(),
        _ => lang::tr!(
            "The package could not be installed. {reason}",
            "Nie udało się zainstalować pakietu. {reason}"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Root(PathBuf);
    impl Root {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("keja-method-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }
        fn file(&self, path: &str, text: &str) {
            let path = self.0.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
    }
    impl Drop for Root {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const EXE: &str = "/usr/bin/keja";

    #[test]
    fn portage() {
        let root = Root::new("portage");
        let entry = "var/db/pkg/net-misc/keja-bin-0.2.2_rc14";
        root.file(
            &format!("{entry}/CONTENTS"),
            "dir /usr\nobj /usr/bin/keja-rdp-worker 00 1\nobj /usr/bin/keja 00 1\n",
        );
        assert_eq!(linux(Path::new(EXE), &root.0), Method::Portage(None));
        root.file(&format!("{entry}/repository"), "kazmir-overlay\n");
        let m = linux(Path::new(EXE), &root.0);
        assert_eq!(
            m.command().unwrap(),
            "emaint sync -r kazmir-overlay && emerge --ask --update --oneshot net-misc/keja-bin"
        );
        // A strange name does not get into the command.
        root.file(&format!("{entry}/repository"), "a; reboot\n");
        assert_eq!(linux(Path::new(EXE), &root.0), Method::Portage(None));
        // A copy built from source on the same computer does not belong to the package.
        let built = Path::new("/home/user/keja/target/debug/keja");
        assert_eq!(linux(built, &root.0), Method::Page);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn deb() {
        let root = Root::new("deb");
        root.file(
            "var/lib/dpkg/info/keja.list",
            "/.\n/usr/bin\n/usr/bin/keja\n/usr/bin/keja-rdp-worker\n",
        );
        // Without pkexec there is nothing to ask for the password.
        root.file("usr/bin/apt-get", "");
        assert_eq!(linux(Path::new(EXE), &root.0), Method::Page);
        root.file("usr/bin/pkexec", "");
        assert_eq!(linux(Path::new(EXE), &root.0), Method::Deb);
        assert_eq!(linux(Path::new("/opt/keja"), &root.0), Method::Page);
    }

    /// The file of the running program was replaced: the system adds a note to its path.
    #[test]
    fn a_replaced_program_still_belongs_to_its_package() {
        let old = Path::new("/usr/bin/keja (deleted)");
        let root = Root::new("replaced");
        root.file(
            "var/db/pkg/net-misc/keja-bin-0.2.2/CONTENTS",
            "obj /usr/bin/keja 00 1\n",
        );
        // Removed, not replaced: a new start would not help.
        assert_eq!(linux(old, &root.0), Method::Page);
        root.file("usr/bin/keja", "");
        assert_eq!(linux(old, &root.0), Method::Restart);
        assert_eq!(linux(Path::new(EXE), &root.0), Method::Portage(None));
        assert_eq!(
            linux(Path::new("/usr/bin/other (deleted)"), &root.0),
            Method::Page
        );
    }

    /// An installation that failed after it had replaced the files can be tried again.
    #[test]
    #[cfg(target_arch = "x86_64")]
    fn a_replaced_program_from_a_deb_can_be_installed_again() {
        let root = Root::new("replaced-deb");
        root.file("var/lib/dpkg/info/keja.list", "/usr/bin/keja\n");
        for file in ["usr/bin/apt-get", "usr/bin/pkexec", "usr/bin/keja"] {
            root.file(file, "");
        }
        assert_eq!(
            linux(Path::new("/usr/bin/keja (deleted)"), &root.0),
            Method::Deb
        );
    }

    /// The path that Linux gives for a running program whose file was replaced.
    #[test]
    #[cfg(target_os = "linux")]
    fn the_system_marks_a_replaced_program() {
        let root = Root::new("running");
        // Not another name: `sleep` may be a program that chooses the command by its own name.
        let exe = root.0.join("sleep");
        std::fs::copy("/bin/sleep", &exe).unwrap();
        let mut child = Command::new(&exe).arg("60").spawn().unwrap();
        std::fs::copy("/bin/sleep", root.0.join("new")).unwrap();
        std::fs::rename(root.0.join("new"), &exe).unwrap();
        let running = std::fs::read_link(format!("/proc/{}/exe", child.id())).unwrap();
        let _ = child.kill();
        let _ = child.wait();
        assert_ne!(running, exe);
        assert_eq!(replaced(&running, Path::new("/")), Some(exe.clone()));
        assert_eq!(replaced(&exe, Path::new("/")), None);
    }

    #[test]
    fn apt_may_replace_a_pre_release_with_the_stable_release() {
        let args = deb_args(Path::new("/data/keja_0.2.2_amd64.deb"));
        assert_eq!(args[..2], ["/usr/bin/apt-get", "install"]);
        assert!(args.contains(&OsStr::new("--allow-downgrades")));
        assert_eq!(args[4], "/data/keja_0.2.2_amd64.deb");
    }

    #[test]
    fn names_of_the_packages() {
        let v = Version::parse("0.2.2-rc14").unwrap();
        let name = |m: Method| m.package(&v);
        assert_eq!(
            name(Method::Installer).unwrap(),
            "keja_0.2.2-rc14_x64-setup.exe"
        );
        assert_eq!(name(Method::Deb).unwrap(), "keja_0.2.2-rc14_amd64.deb");
        assert_eq!(name(Method::Dmg).unwrap(), "keja_0.2.2-rc14_aarch64.dmg");
        assert_eq!(name(Method::Page), None);
        assert_eq!(name(Method::Restart), None);
        assert_eq!(name(Method::Portage(None)), None);
    }
}
