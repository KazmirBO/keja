//! Local configuration for this machine (outside the encrypted file, which is synchronized).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Config {
    /// Sync folder of the hosts file.
    #[serde(default)]
    pub sync_folder: Option<PathBuf>,
    /// Hash of the file from the last successful sync.
    #[serde(default)]
    pub sync_base: Option<String>,
    /// Shares the clipboard with RDP sessions (both ways). Enabled by default.
    #[serde(default = "default_true")]
    pub rdp_clipboard: bool,
    /// Writes the output of SSH sessions to files in the data directory (`logs/`).
    #[serde(default)]
    pub log_sessions: bool,
    /// Number of backup copies of the hosts file (`.bak1..N`) on this machine.
    #[serde(default = "default_backup_count")]
    pub backup_count: usize,
    /// After start the interface asks GitHub for the latest release. Enabled by default.
    #[serde(default = "default_true")]
    pub check_updates: bool,
    /// The version check also reports pre-releases (rc). It applies to a pre-release in use too:
    /// with the option off its user hears only about newer stable releases. Disabled by default.
    #[serde(default)]
    pub prerelease_updates: bool,
    /// Interface language chosen on this machine (`en` or `pl`). No choice (`None`, also a file
    /// from before the language choice) means the system language, and English when that is not
    /// Polish; the interface decides. It lives here and not in the encrypted file, because the
    /// unlock screen must know it before the file is opened, and the file may be shared by several
    /// people.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Hardware acceleration: the window draws through the graphics card (WebKitGTK, WebView2) and
    /// RDP sessions decode H.264 on it. Off means the processor only, for drivers that show a blank
    /// window or a broken image. Enabled by default; the window part applies after a restart.
    #[serde(default = "default_true")]
    pub hardware_acceleration: bool,
    /// What the user of this machine allowed the hosts file to do here, as hashes (`approvals.rs`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub approved: BTreeSet<String>,
}

/// The largest number of `.bakN` backup copies: the backup window sees and restores this many
/// numbers.
pub const MAX_BACKUPS: usize = 20;

/// Interface languages the program knows. English is the main language.
pub const LANGUAGES: [&str; 2] = ["en", "pl"];

fn default_backup_count() -> usize {
    vault::DEFAULT_BACKUPS
}

fn default_true() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Self {
            sync_folder: None,
            sync_base: None,
            rdp_clipboard: true,
            log_sessions: false,
            backup_count: vault::DEFAULT_BACKUPS,
            check_updates: true,
            prerelease_updates: false,
            language: None,
            hardware_acceleration: true,
            approved: BTreeSet::new(),
        }
    }
}

/// Runs a file operation again for a moment when another program holds the file open on Windows (an
/// antivirus, a backup program): there it is refused until the file is closed. Without that a file
/// locked at the start would count as damaged and lose to the defaults.
fn patiently<T>(op: impl Fn() -> std::io::Result<T>) -> std::io::Result<T> {
    if cfg!(windows) {
        for wait in [50, 100, 150] {
            match op() {
                // ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION
                Err(e) if matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
                    std::thread::sleep(std::time::Duration::from_millis(wait));
                }
                done => return done,
            }
        }
    }
    op()
}

/// A problem found while loading the configuration.
#[derive(Debug, PartialEq, Eq)]
pub struct Problem {
    /// Description for the diagnostic log.
    pub log: String,
    /// Set when the whole file could not be used, so the defaults took its place.
    pub reset: Option<Reset>,
}

/// The defaults took the place of a file that could not be used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Reset {
    /// Name under which the previous file was kept, if that worked.
    pub kept: Option<String>,
}

impl Config {
    /// Loads the configuration. A missing file gives the defaults. A file that exists but cannot be
    /// used (bad JSON, invalid UTF-8, a read error) is set aside as `config.json.bad`, so that the
    /// first save does not wipe out e.g. the sync folder, and the second element of the result
    /// describes the problem.
    pub fn load(path: &Path) -> (Self, Option<Problem>) {
        // Reading bytes, not text: invalid UTF-8 should go down the same path as bad JSON.
        let problem = match patiently(|| std::fs::read(path)) {
            // Some editors on Windows put a byte order mark before the text.
            Ok(bytes) => match serde_json::from_slice::<Self>(
                bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes),
            ) {
                Ok(mut c) => {
                    let problem = c.sanitize().map(|log| Problem { log, reset: None });
                    return (c, problem);
                }
                Err(e) => format!("damaged configuration ({e})"),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (Self::default(), None),
            Err(e) => format!("cannot read the configuration ({e})"),
        };
        // A free name (.bad, .bad-2, ...): another damaged file must not wipe out the one set aside
        // earlier.
        let with_suffix = |suffix: &str| {
            let mut s = path.as_os_str().to_owned();
            s.push(suffix);
            PathBuf::from(s)
        };
        let bad = std::iter::once(with_suffix(".bad"))
            .chain((2..1000).map(|n| with_suffix(&format!(".bad-{n}"))))
            .find(|p| std::fs::symlink_metadata(p).is_err());
        let kept = bad
            .filter(|b| patiently(|| std::fs::rename(path, b)).is_ok())
            .and_then(|b| Some(b.file_name()?.to_string_lossy().into_owned()));
        let log = format!(
            "{problem}, default values were used{}",
            match &kept {
                Some(name) => format!("; the previous file was kept as {name}"),
                None => String::new(),
            }
        );
        let reset = Some(Reset { kept });
        (Self::default(), Some(Problem { log, reset }))
    }

    /// Fixes values that the settings commands do not allow but that someone could have typed into
    /// the file by hand. Returns a description of the changes for the diagnostic log (without
    /// paths). Does not save the file: the fixed values will get there with the next settings
    /// change.
    fn sanitize(&mut self) -> Option<String> {
        let mut notes = Vec::new();
        // A relative path would depend on the directory the program was started from, so it would
        // point at one folder one time and at another the next.
        if self.sync_folder.as_ref().is_some_and(|f| !f.is_absolute()) {
            self.sync_folder = None;
            self.sync_base = None;
            notes.push("skipped the sync folder given as a relative path".to_string());
        }
        let count = self.backup_count.clamp(1, MAX_BACKUPS);
        if count != self.backup_count {
            notes.push(format!(
                "number of backups {} outside the range 1..{MAX_BACKUPS}, used {count}",
                self.backup_count
            ));
            self.backup_count = count;
        }
        (!notes.is_empty()).then(|| format!("configuration: {}", notes.join("; ")))
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        use std::io::Write;
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?)?;
        f.sync_all()?;
        drop(f);
        patiently(|| std::fs::rename(&tmp, path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_defaults_on_garbage() {
        let dir = std::env::temp_dir().join(format!("mrm-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.json");
        assert_eq!(Config::load(&p), (Config::default(), None));
        let c = Config {
            // An absolute path on every system: on Windows `/x` is relative and `load` skips it.
            sync_folder: Some(dir.join("folder")),
            sync_base: Some("abc".into()),
            rdp_clipboard: false,
            log_sessions: true,
            backup_count: 12,
            check_updates: false,
            prerelease_updates: true,
            language: Some("pl".into()),
            hardware_acceleration: false,
            approved: BTreeSet::from(["a1".to_string()]),
        };
        assert!(
            Config::default().rdp_clipboard,
            "the clipboard is on by default"
        );
        assert!(
            Config::default().hardware_acceleration,
            "hardware acceleration is on by default"
        );
        c.save(&p).unwrap();
        assert_eq!(Config::load(&p), (c, None));
        std::fs::write(&p, b"{not json").unwrap();
        let (loaded, problem) = Config::load(&p);
        assert_eq!(loaded, Config::default());
        let problem = problem.unwrap();
        assert!(problem.log.contains("config.json.bad"));
        assert_eq!(
            problem.reset.unwrap().kept.as_deref(),
            Some("config.json.bad")
        );
        assert_eq!(
            std::fs::read(dir.join("config.json.bad")).unwrap(),
            b"{not json"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn old_config_without_backup_count_gets_default() {
        let c: Config = serde_json::from_str(r#"{"log_sessions":true}"#).unwrap();
        assert_eq!(c.backup_count, 5);
        assert_eq!(c.backup_count, vault::DEFAULT_BACKUPS);
        // A file from before the language choice: there is no choice, so the interface takes the
        // system language.
        assert_eq!(c.language, None);
        // A file from before hardware acceleration: on.
        assert!(c.hardware_acceleration);
        let pl: Config = serde_json::from_str(r#"{"language":"pl"}"#).unwrap();
        assert_eq!(pl.language.as_deref(), Some("pl"));
        // No choice is not written to the file, so saving another setting does not fix the
        // language.
        assert!(!serde_json::to_string(&c).unwrap().contains("language"));
    }

    #[test]
    fn out_of_range_values_are_corrected_on_load() {
        let dir = std::env::temp_dir().join(format!("mrm-cfg-range-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.json");
        std::fs::write(
            &p,
            br#"{"backup_count":1000000000000,"sync_folder":"Sync","sync_base":"abc"}"#,
        )
        .unwrap();
        let (c, warning) = Config::load(&p);
        assert_eq!(c.backup_count, MAX_BACKUPS);
        assert_eq!(c.sync_folder, None);
        assert_eq!(c.sync_base, None);
        let problem = warning.unwrap();
        assert_eq!(problem.reset, None, "the rest of the file is in use");
        let warning = problem.log;
        assert!(warning.contains("number of backups"));
        assert!(warning.contains("relative path"));
        assert!(!warning.contains("Sync"), "no paths in the log");
        std::fs::write(&p, br#"{"backup_count":0}"#).unwrap();
        assert_eq!(Config::load(&p).0.backup_count, 1);
        // Valid values give no warning.
        let abs = std::env::temp_dir().join("folder");
        let good = Config {
            sync_folder: Some(abs.clone()),
            backup_count: MAX_BACKUPS,
            ..Config::default()
        };
        good.save(&p).unwrap();
        assert_eq!(Config::load(&p), (good, None));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The README tells to edit the file by hand, and e.g. PowerShell 5 saves UTF-8 with the mark.
    #[test]
    fn a_byte_order_mark_does_not_lose_the_settings() {
        let dir = std::env::temp_dir().join(format!("mrm-cfg-bom-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.json");
        std::fs::write(&p, b"\xef\xbb\xbf{\"hardware_acceleration\": false}\r\n").unwrap();
        let (c, problem) = Config::load(&p);
        assert_eq!(problem, None);
        assert!(!c.hardware_acceleration);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn second_broken_file_does_not_overwrite_first_backup() {
        let dir = std::env::temp_dir().join(format!("mrm-cfg-twice-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.json");
        std::fs::write(&p, b"{first").unwrap();
        let _ = Config::load(&p);
        std::fs::write(&p, b"{second").unwrap();
        let (_, warning) = Config::load(&p);
        assert!(warning.unwrap().log.contains("config.json.bad-2"));
        assert_eq!(
            std::fs::read(dir.join("config.json.bad")).unwrap(),
            b"{first"
        );
        assert_eq!(
            std::fs::read(dir.join("config.json.bad-2")).unwrap(),
            b"{second"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn file_that_is_not_utf8_is_kept_aside_too() {
        let dir = std::env::temp_dir().join(format!("mrm-cfg-utf8-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.json");
        let broken = [b'{', 0xff, 0xfe, b'}'];
        std::fs::write(&p, broken).unwrap();
        let (loaded, warning) = Config::load(&p);
        assert_eq!(loaded, Config::default());
        assert!(warning.unwrap().log.contains("config.json.bad"));
        assert_eq!(std::fs::read(dir.join("config.json.bad")).unwrap(), broken);
        // Saving the defaults does not touch the file set aside.
        loaded.save(&p).unwrap();
        assert_eq!(std::fs::read(dir.join("config.json.bad")).unwrap(), broken);
        let _ = std::fs::remove_dir_all(dir);
    }
}
