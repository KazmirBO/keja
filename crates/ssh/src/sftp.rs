//! Wysyłanie plików przez SFTP w osobnym kanale istniejącego połączenia (bez ponownego logowania,
//! także przez bastiony).
//!
//! Plik trafia najpierw do ukrytego pliku tymczasowego w katalogu docelowym, a właściwą nazwę dostaje
//! dopiero po odebraniu wszystkich danych. Przerwana wysyłka nie zostawia więc uciętego pliku pod
//! właściwą nazwą, a plik, którego nie wolno nadpisać, nie jest ruszany nawet na chwilę.

use std::sync::Arc;
use std::time::Duration;

use russh::ChannelMsg;
use russh_sftp::client::SftpSession;
use russh_sftp::client::error::Error as SftpErr;
use russh_sftp::client::fs::File;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use tokio::io::AsyncWriteExt;

use crate::{Error, Result, Session};

/// Najdłuższa nazwa pliku w bajtach (typowy limit systemów plików).
pub const MAX_NAME_LEN: usize = 255;
/// Najdłuższa ścieżka katalogu docelowego w bajtach.
pub const MAX_DIR_LEN: usize = 4096;
/// Czas na odpowiedź serwera na prośbę o podsystem `sftp`.
const SUBSYSTEM_TIMEOUT: Duration = Duration::from_secs(15);
/// Czas na odpowiedź na pojedyncze żądanie SFTP. Dłuższy od domyślnych 10 s biblioteki, bo przy
/// wolnym łączu odpowiedź na zapis czeka za danymi wysłanymi przed nim.
const REQUEST_TIMEOUT_SECS: u64 = 60;

/// Czy `name` nadaje się na nazwę pliku w katalogu docelowym: niepusta, bez `/`, znaków sterujących
/// i nazw specjalnych `.` i `..`, najwyżej `MAX_NAME_LEN` bajtów.
pub fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name != "."
        && name != ".."
        && !name.chars().any(|c| c == '/' || c.is_control())
}

/// Zamienia ścieżkę katalogu podaną przez użytkownika na ścieżkę dla serwera: `~` i `~/...`
/// oznaczają katalog domowy (serwer SFTP rozwiązuje ścieżki względne od niego). `None` dla ścieżki
/// pustej, za długiej albo ze znakami sterującymi.
pub fn remote_dir(dir: &str) -> Option<String> {
    let dir = dir.trim();
    if dir.is_empty() || dir.len() > MAX_DIR_LEN || dir.chars().any(char::is_control) {
        return None;
    }
    let dir = if dir == "~" {
        "."
    } else if let Some(rest) = dir.strip_prefix("~/") {
        match rest.trim_start_matches('/') {
            "" => ".",
            rest => rest,
        }
    } else if dir.starts_with('~') {
        // `~user` (katalog innego użytkownika) nie ma odpowiednika w SFTP.
        return None;
    } else {
        dir
    };
    Some(dir.to_string())
}

/// Łączy katalog i nazwę pliku znakiem `/`.
fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// Czytelny opis błędu SFTP (kody stanu po polsku, z komunikatem serwera, gdy go podał).
pub(crate) fn describe(e: &SftpErr) -> String {
    match e {
        SftpErr::Status(s) => {
            let what = match s.status_code {
                StatusCode::NoSuchFile => "nie ma takiego pliku ani katalogu",
                StatusCode::PermissionDenied => "brak uprawnień",
                StatusCode::NoConnection | StatusCode::ConnectionLost => "połączenie przerwane",
                StatusCode::OpUnsupported => "serwer nie obsługuje tej operacji",
                _ => "operacja nie powiodła się",
            };
            let msg = s.error_message.trim();
            if msg.is_empty() || msg.eq_ignore_ascii_case(&s.status_code.to_string()) {
                what.to_string()
            } else {
                format!("{what} ({msg})")
            }
        }
        SftpErr::Timeout => "serwer nie odpowiedział w czasie".to_string(),
        other => other.to_string(),
    }
}

fn sftp_err(what: &str, e: SftpErr) -> Error {
    Error::Sftp(format!("{what}: {}", describe(&e)))
}

pub(crate) fn is_no_such_file(e: &SftpErr) -> bool {
    matches!(e, SftpErr::Status(s) if s.status_code == StatusCode::NoSuchFile)
}

/// Unikalna nazwa ukrytego pliku tymczasowego. Nie zależy od nazwy wysyłanego pliku, więc nie
/// przekracza limitu długości nazwy; kolizję wyklucza otwarcie z `EXCLUDE`.
pub(crate) fn temp_name() -> String {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    if let Ok(t) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        h.write_u128(t.as_nanos());
    }
    format!(".keja-{:016x}.part", h.finish())
}

/// Sesja SFTP w kanale połączenia. Kanał zamyka się razem z połączeniem.
pub struct Sftp {
    pub(crate) inner: Arc<SftpSession>,
}

impl Session {
    /// Otwiera kanał z podsystemem `sftp` u celu (ostatniego przystanku). Serwer bez SFTP daje
    /// `Error::SftpUnavailable`.
    pub async fn open_sftp(&self) -> Result<Sftp> {
        let target = self.handles.last().expect("co najmniej jeden przystanek");
        let mut channel = target.channel_open_session().await?;
        channel.request_subsystem(true, "sftp").await?;
        // Odpowiedź na prośbę o podsystem przychodzi kanałem; przed nią mogą przyjść inne komunikaty.
        let reply = tokio::time::timeout(SUBSYSTEM_TIMEOUT, async {
            loop {
                match channel.wait().await {
                    Some(ChannelMsg::Success) => return true,
                    Some(ChannelMsg::Failure) | Some(ChannelMsg::Close) | None => return false,
                    Some(_) => continue,
                }
            }
        })
        .await;
        if !matches!(reply, Ok(true)) {
            let _ = channel.close().await;
            return Err(Error::SftpUnavailable);
        }
        let sftp = SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| sftp_err("start SFTP", e))?;
        sftp.set_timeout(REQUEST_TIMEOUT_SECS);
        Ok(Sftp {
            inner: Arc::new(sftp),
        })
    }
}

impl Sftp {
    /// Pełna ścieżka katalogu domowego (punkt startowy serwera SFTP).
    pub async fn home(&self) -> Result<String> {
        self.inner
            .canonicalize(".")
            .await
            .map_err(|e| sftp_err("katalog domowy", e))
    }

    /// Zaczyna wysyłanie pliku `name` do katalogu `dir` (ścieżka jak w `remote_dir`). Gdy plik
    /// o tej nazwie już istnieje, a `overwrite` jest fałszywe, zwraca `Error::FileExists` i niczego
    /// nie tworzy. Katalogu o tej nazwie nie zastępuje nigdy.
    pub async fn begin_upload(&self, dir: &str, name: &str, overwrite: bool) -> Result<Upload> {
        if !valid_file_name(name) {
            return Err(Error::InvalidFileName);
        }
        let requested = remote_dir(dir).ok_or(Error::NotADirectory(dir.trim().to_string()))?;
        let dir = match self.inner.canonicalize(requested.as_str()).await {
            Ok(d) => d,
            Err(e) if is_no_such_file(&e) => return Err(Error::NotADirectory(requested)),
            Err(e) => return Err(sftp_err("katalog docelowy", e)),
        };
        match self.inner.metadata(dir.as_str()).await {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(Error::NotADirectory(dir)),
            Err(e) if is_no_such_file(&e) => return Err(Error::NotADirectory(dir)),
            Err(e) => return Err(sftp_err("katalog docelowy", e)),
        }
        let target = join(&dir, name);
        // `lstat`: dowiązanie symboliczne pod tą nazwą to istniejący plik, który zostałby zastąpiony
        // (nowy plik zajmuje miejsce dowiązania, a nie pisze przez nie).
        let existing = match self.inner.symlink_metadata(target.as_str()).await {
            Ok(m) => Some(m),
            Err(e) if is_no_such_file(&e) => None,
            Err(e) => return Err(sftp_err("sprawdzenie pliku docelowego", e)),
        };
        if let Some(m) = &existing {
            if m.is_dir() {
                return Err(Error::Sftp(format!(
                    "w katalogu docelowym jest katalog o nazwie {name}"
                )));
            }
            if !overwrite {
                return Err(Error::FileExists(name.to_string()));
            }
        }
        // Nadpisany plik zachowuje swoje uprawnienia (np. bit wykonywania skryptu).
        let keep_mode = existing
            .filter(|m| !m.is_symlink())
            .and_then(|m| m.permissions)
            .map(|p| p & 0o7777);
        let flags = OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE;
        let mut last = None;
        for _ in 0..3 {
            let temp = join(&dir, &temp_name());
            match self.inner.open_with_flags(temp.as_str(), flags).await {
                Ok(file) => {
                    return Ok(Upload {
                        sftp: self.inner.clone(),
                        file: Some(file),
                        temp,
                        target,
                        name: name.to_string(),
                        overwrite,
                        keep_mode,
                        written: 0,
                    });
                }
                Err(SftpErr::Status(s)) if s.status_code == StatusCode::Failure => {
                    // `EXCLUDE` przy (bardzo mało prawdopodobnej) kolizji nazw daje ogólny błąd:
                    // próbujemy z inną nazwą.
                    last = Some(SftpErr::Status(s));
                }
                Err(e) => return Err(sftp_err("utworzenie pliku", e)),
            }
        }
        Err(sftp_err(
            "utworzenie pliku",
            last.expect("co najmniej jedna próba"),
        ))
    }
}

/// Rozpoczęta wysyłka jednego pliku. Bez `finish` plik docelowy nie powstaje; `abort` usuwa plik
/// tymczasowy (upuszczenie bez `abort` zostawia go na serwerze, np. po zerwaniu połączenia).
pub struct Upload {
    sftp: Arc<SftpSession>,
    file: Option<File>,
    temp: String,
    target: String,
    name: String,
    overwrite: bool,
    keep_mode: Option<u32>,
    written: u64,
}

impl Upload {
    /// Liczba bajtów przekazanych do wysłania.
    pub fn written(&self) -> u64 {
        self.written
    }

    /// Pełna ścieżka pliku docelowego.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Dopisuje kolejną porcję danych. Zapisy idą potokowo: błąd wcześniejszej porcji może wyjść
    /// dopiero przy kolejnej albo przy `finish`.
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| Error::Sftp("plik jest już zamknięty".into()))?;
        file.write_all(data)
            .await
            .map_err(|e| Error::Sftp(format!("zapis: {e}")))?;
        self.written += data.len() as u64;
        Ok(())
    }

    /// Czeka na potwierdzenie wszystkich zapisów, zamyka plik i nadaje mu właściwą nazwę.
    /// Po błędzie plik tymczasowy jest usuwany.
    pub async fn finish(mut self) -> Result<()> {
        let res = self.complete().await;
        if res.is_err() {
            let _ = self.sftp.remove_file(self.temp.as_str()).await;
        }
        res
    }

    async fn complete(&mut self) -> Result<()> {
        if let Some(mut file) = self.file.take() {
            file.shutdown()
                .await
                .map_err(|e| Error::Sftp(format!("zapis: {e}")))?;
        }
        if let Some(mode) = self.keep_mode {
            let attrs = FileAttributes {
                permissions: Some(mode),
                ..FileAttributes::empty()
            };
            // Uprawnienia są dodatkiem: ich brak nie przerywa wysyłki.
            let _ = self.sftp.set_metadata(self.temp.as_str(), attrs).await;
        }
        let (temp, target) = (self.temp.as_str(), self.target.as_str());
        if self.overwrite {
            // Atomowe zastąpienie, gdy serwer ma rozszerzenie OpenSSH; inaczej usunięcie i zmiana nazwy.
            match self.sftp.posix_rename(temp, target).await {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(e) => return Err(sftp_err("zmiana nazwy", e)),
            }
            match self.sftp.remove_file(target).await {
                Ok(()) => {}
                Err(e) if is_no_such_file(&e) => {}
                Err(e) => return Err(sftp_err("zastąpienie pliku", e)),
            }
        }
        // Zwykła zmiana nazwy w SFTP nie zastępuje istniejącego pliku, więc plik, który pojawił się
        // w trakcie wysyłki, zostaje nietknięty.
        match self.sftp.rename(temp, target).await {
            Ok(()) => Ok(()),
            Err(e) => {
                if !self.overwrite && self.sftp.symlink_metadata(target).await.is_ok() {
                    Err(Error::FileExists(self.name.clone()))
                } else {
                    Err(sftp_err("zmiana nazwy", e))
                }
            }
        }
    }

    /// Przerywa wysyłkę i usuwa plik tymczasowy (błędy są pomijane: połączenie mogło już zniknąć).
    pub async fn abort(mut self) {
        if let Some(mut file) = self.file.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), file.shutdown()).await;
        }
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            self.sftp.remove_file(self.temp.as_str()),
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names() {
        for ok in [
            "a.txt",
            "-plik",
            "zażółć gęślą jaźń",
            " spacja ",
            "a\\b",
            &"x".repeat(255),
        ] {
            assert!(valid_file_name(ok), "{ok:?}");
        }
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "/",
            "a\nb",
            "a\0b",
            "a\u{7f}",
            &"x".repeat(256),
        ] {
            assert!(!valid_file_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn remote_dirs() {
        assert_eq!(remote_dir("~").as_deref(), Some("."));
        assert_eq!(remote_dir(" ~/ ").as_deref(), Some("."));
        assert_eq!(remote_dir("~/srv/a").as_deref(), Some("srv/a"));
        assert_eq!(remote_dir("~//srv").as_deref(), Some("srv"));
        assert_eq!(remote_dir("/tmp").as_deref(), Some("/tmp"));
        assert_eq!(remote_dir("dane").as_deref(), Some("dane"));
        assert_eq!(remote_dir("~root"), None);
        assert_eq!(remote_dir(""), None);
        assert_eq!(remote_dir("  "), None);
        assert_eq!(remote_dir("/a\nb"), None);
        assert_eq!(remote_dir(&"a".repeat(MAX_DIR_LEN + 1)), None);
    }

    #[test]
    fn joining_and_temp_names() {
        assert_eq!(join("/", "a"), "/a");
        assert_eq!(join("/srv", "a"), "/srv/a");
        let (a, b) = (temp_name(), temp_name());
        assert_ne!(a, b);
        assert!(a.starts_with(".keja-") && a.ends_with(".part") && valid_file_name(&a));
    }
}
