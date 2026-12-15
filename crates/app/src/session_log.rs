//! Session log: terminal output written to a file (only data from the server, not what you type).

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

/// Largest session log file. Output past it is not written (the session goes on).
pub const MAX_LOG: u64 = 1024 * 1024 * 1024;

/// Turns a host name into a safe file name. On Windows a name starting with a reserved device name
/// (`con.corp` would open the console) gets a `_` in front, as names in downloads do.
pub fn sanitize(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let s = s.trim_matches('.').to_owned();
    if s.is_empty() {
        return "session".into();
    }
    let s: String = s.chars().take(64).collect();
    ssh::local_name(&s, cfg!(windows)).unwrap_or_else(|| "session".into())
}

/// Opens a new file `logs/<host>-<time>-<tag>.log` in the data directory. The tag (e.g. the
/// beginning of the session identifier) tells apart two sessions with the same host opened in the
/// same second. On Unix the directory gets mode 0700 and the file 0600, because terminal output may
/// contain secrets.
pub fn open(data_dir: &Path, host: &str, tag: &str) -> io::Result<File> {
    let dir = data_dir.join("logs");
    fs::create_dir_all(&dir)?;
    // The directory may already exist with wider permissions, so we always set the mode.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    let secs = crate::state::unix_secs();
    let mut options = OpenOptions::new();
    options.create_new(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(dir.join(format!("{}-{secs}-{}.log", sanitize(host), sanitize(tag))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn sanitize_blocks_path_tricks() {
        assert_eq!(sanitize("../../etc/passwd"), "_.._etc_passwd");
        assert_eq!(sanitize("db-01.corp"), "db-01.corp");
        assert_eq!(sanitize("..."), "session");
        assert_eq!(sanitize(""), "session");
        assert_eq!(sanitize("żółć host"), "żółć_host");
        assert!(sanitize(&"a".repeat(500)).len() <= 64);
        #[cfg(windows)]
        {
            assert_eq!(sanitize("con.corp"), "_con.corp");
            assert_eq!(sanitize("NUL"), "_NUL");
        }
    }

    #[test]
    fn open_creates_file_inside_logs_dir() {
        let dir = std::env::temp_dir().join(format!("mrm-log-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut f = open(&dir, "../zły/host", "a1").unwrap();
        f.write_all(b"data").unwrap();
        // A second session with the same host in the same second gets a separate file.
        open(&dir, "../zły/host", "b2").unwrap();
        let entries: Vec<_> = fs::read_dir(dir.join("logs"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|e| e.starts_with(dir.join("logs"))));
        let with_data = entries
            .iter()
            .find(|e| e.to_string_lossy().ends_with("-a1.log"))
            .unwrap();
        assert_eq!(fs::read(with_data).unwrap(), b"data");
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn open_restricts_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("mrm-log-perm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let f = open(&dir, "host", "p1").unwrap();
        assert_eq!(f.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(
            fs::metadata(dir.join("logs")).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // A directory created earlier with wide permissions should be narrowed too.
        fs::set_permissions(dir.join("logs"), fs::Permissions::from_mode(0o755)).unwrap();
        open(&dir, "host", "p2").unwrap();
        assert_eq!(
            fs::metadata(dir.join("logs")).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let _ = fs::remove_dir_all(dir);
    }
}
