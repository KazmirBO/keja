//! Wysyłanie plików przez SFTP w osobnym kanale istniejącego połączenia (bez ponownego logowania,
//! także przez bastiony).
//!
//! Plik trafia najpierw do ukrytego pliku tymczasowego w katalogu docelowym, a właściwą nazwę dostaje
//! dopiero po odebraniu wszystkich danych. Przerwana wysyłka nie zostawia więc uciętego pliku pod
//! właściwą nazwą, a plik, którego nie wolno nadpisać, nie jest ruszany nawet na chwilę.

use std::sync::Arc;
use std::time::Duration;

use russh::ChannelMsg;
use russh_sftp::client::error::Error as SftpErr;
use russh_sftp::client::fs::File;
use russh_sftp::client::{RawSftpSession, SftpSession};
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
/// Najwięcej żądań READDIR przy czytaniu jednego katalogu. Serwer odpowiadający pustymi listami
/// i nigdy nie zgłaszający końca katalogu nie zatrzyma przeglądu na zawsze.
const MAX_DIR_REQUESTS: usize = 10_000;
/// Najdłuższa nazwa pozycji katalogu z serwera w bajtach. Systemy plików mają limit 255 bajtów,
/// a nazwa spoza UTF-8 po zamianie na tekst może urosnąć do trzech razy tyle; dłuższa nazwa nie
/// jest prawdziwa i jest pomijana.
const MAX_ENTRY_NAME: usize = 1024;
/// Komunikat, gdy serwer nie pozwolił otworzyć kanału do czytania katalogów.
fn no_dir_channel() -> &'static str {
    lang::pick(
        "the server did not allow opening the second SFTP channel needed for reading directories",
        "serwer nie pozwolił otworzyć drugiego kanału SFTP potrzebnego do czytania katalogów",
    )
}

/// Czy `name` nadaje się na nazwę pliku w katalogu docelowym: niepusta, bez `/`, `\`, znaków
/// sterujących i nazw specjalnych `.` i `..`, najwyżej `MAX_NAME_LEN` bajtów. Ukośnik wsteczny jest
/// separatorem ścieżki na serwerach Windows (Win32-OpenSSH): nazwa `..\x` wyszłaby tam poza katalog
/// docelowy.
pub fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c == '/' || c == '\\' || c.is_control())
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
pub(crate) fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// Czytelny opis błędu SFTP (kody stanu w bieżącym języku, z komunikatem serwera, gdy go podał).
pub(crate) fn describe(e: &SftpErr) -> String {
    match e {
        SftpErr::Status(s) => {
            let what = match s.status_code {
                StatusCode::NoSuchFile => lang::pick(
                    "no such file or directory",
                    "nie ma takiego pliku ani katalogu",
                ),
                StatusCode::PermissionDenied => lang::pick("permission denied", "brak uprawnień"),
                StatusCode::NoConnection | StatusCode::ConnectionLost => {
                    lang::pick("connection lost", "połączenie przerwane")
                }
                StatusCode::OpUnsupported => lang::pick(
                    "the server does not support this operation",
                    "serwer nie obsługuje tej operacji",
                ),
                _ => lang::pick("the operation failed", "operacja nie powiodła się"),
            };
            let msg = s.error_message.trim();
            if msg.is_empty() || msg.eq_ignore_ascii_case(&s.status_code.to_string()) {
                what.to_string()
            } else {
                format!("{what} ({msg})")
            }
        }
        SftpErr::Timeout => lang::pick(
            "the server did not respond in time",
            "serwer nie odpowiedział w czasie",
        )
        .to_string(),
        SftpErr::UnexpectedBehavior(m) => m.clone(),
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
    /// Drugi kanał SFTP tylko do czytania katalogów (`read_dir_limited`). `SftpSession::read_dir`
    /// zbiera cały katalog w pamięci, dopóki serwer nie zgłosi końca, więc wrogi serwer mógłby nią
    /// zająć całą pamięć programu, a wysoki poziom biblioteki nie daje dostępu do pojedynczych
    /// żądań READDIR. `None`, gdy serwer nie pozwolił otworzyć drugiego kanału (np. `MaxSessions`):
    /// wysyłanie działa wtedy dalej, a odczyt katalogów zwraca błąd.
    dirs: Option<RawSftpSession>,
}

/// Pozycja katalogu przeczytana przez `read_dir_limited`.
pub(crate) struct DirItem {
    pub name: String,
    pub attrs: FileAttributes,
}

/// Wynik `read_dir_limited`.
pub(crate) struct DirRead {
    /// Pozycje (najwyżej `keep`), bez `.` i `..`.
    pub items: Vec<DirItem>,
    /// Pozycje ponad `keep`, tylko policzone.
    pub extra: usize,
    /// Pominięte nazwy, które nie mogą być nazwą w katalogu: pusta, z `/`, dłuższa niż
    /// `MAX_ENTRY_NAME`.
    pub bad: usize,
    /// Czytanie przerwano po `cap` pozycjach albo `MAX_DIR_REQUESTS` żądaniach, więc katalog może
    /// mieć więcej pozycji, niż policzono.
    pub truncated: bool,
}

impl Session {
    /// Otwiera kanał z podsystemem `sftp` u celu (ostatniego przystanku); `None`, gdy serwer go
    /// odmówił.
    async fn sftp_channel(&self) -> Result<Option<russh::Channel<russh::client::Msg>>> {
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
            return Ok(None);
        }
        Ok(Some(channel))
    }

    /// Otwiera kanał z podsystemem `sftp` u celu (ostatniego przystanku) i drugi kanał do czytania
    /// katalogów. Serwer bez SFTP daje `Error::SftpUnavailable`.
    pub async fn open_sftp(&self) -> Result<Sftp> {
        let channel = self.sftp_channel().await?.ok_or(Error::SftpUnavailable)?;
        let sftp = SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| sftp_err(lang::pick("starting SFTP", "start SFTP"), e))?;
        sftp.set_timeout(REQUEST_TIMEOUT_SECS);
        // Kanał katalogów jest dodatkiem: jego brak nie odbiera wysyłania plików.
        let dirs = match self.sftp_channel().await {
            Ok(Some(channel)) => {
                let raw = RawSftpSession::new(channel.into_stream());
                raw.set_timeout(REQUEST_TIMEOUT_SECS);
                raw.init().await.ok().map(|_| raw)
            }
            _ => None,
        };
        Ok(Sftp {
            inner: Arc::new(sftp),
            dirs,
        })
    }
}

impl Sftp {
    /// Czyta katalog `path` żądanie po żądaniu: zatrzymuje `keep` pozycji, kolejne tylko liczy
    /// i kończy po `cap` pozycjach (`truncated`). Pamięć jest więc ograniczona także wtedy, gdy
    /// serwer nigdy nie zgłasza końca katalogu.
    pub(crate) async fn read_dir_limited(
        &self,
        path: &str,
        keep: usize,
        cap: usize,
    ) -> std::result::Result<DirRead, SftpErr> {
        let raw = self
            .dirs
            .as_ref()
            .ok_or_else(|| SftpErr::UnexpectedBehavior(no_dir_channel().into()))?;
        let handle = raw.opendir(path).await?.handle;
        let mut out = DirRead {
            items: Vec::new(),
            extra: 0,
            bad: 0,
            truncated: true,
        };
        let mut seen = 0usize;
        let mut res = Ok(());
        'read: for _ in 0..MAX_DIR_REQUESTS {
            match raw.readdir(handle.clone()).await {
                Ok(name) => {
                    for f in name.files {
                        let n = f.filename;
                        if n == "." || n == ".." {
                            continue;
                        }
                        if seen >= cap {
                            break 'read;
                        }
                        seen += 1;
                        if n.is_empty() || n.contains('/') || n.len() > MAX_ENTRY_NAME {
                            out.bad += 1;
                        } else if out.items.len() < keep {
                            out.items.push(DirItem {
                                name: n,
                                attrs: f.attrs,
                            });
                        } else {
                            out.extra += 1;
                        }
                    }
                }
                Err(SftpErr::Status(s)) if s.status_code == StatusCode::Eof => {
                    out.truncated = false;
                    break;
                }
                Err(e) => {
                    res = Err(e);
                    break;
                }
            }
        }
        let _ = raw.close(handle).await;
        res.map(|()| out)
    }

    /// Pełna ścieżka katalogu domowego (punkt startowy serwera SFTP).
    pub async fn home(&self) -> Result<String> {
        self.inner
            .canonicalize(".")
            .await
            .map_err(|e| sftp_err(lang::pick("home directory", "katalog domowy"), e))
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
            Err(e) => {
                return Err(sftp_err(
                    lang::pick("target directory", "katalog docelowy"),
                    e,
                ));
            }
        };
        match self.inner.metadata(dir.as_str()).await {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(Error::NotADirectory(dir)),
            Err(e) if is_no_such_file(&e) => return Err(Error::NotADirectory(dir)),
            Err(e) => {
                return Err(sftp_err(
                    lang::pick("target directory", "katalog docelowy"),
                    e,
                ));
            }
        }
        let target = join(&dir, name);
        // `lstat`: dowiązanie symboliczne pod tą nazwą to istniejący plik, który zostałby zastąpiony
        // (nowy plik zajmuje miejsce dowiązania, a nie pisze przez nie).
        let existing = match self.inner.symlink_metadata(target.as_str()).await {
            Ok(m) => Some(m),
            Err(e) if is_no_such_file(&e) => None,
            Err(e) => {
                return Err(sftp_err(
                    lang::pick("checking the target file", "sprawdzenie pliku docelowego"),
                    e,
                ));
            }
        };
        if let Some(m) = &existing {
            if m.is_dir() {
                return Err(Error::Sftp(lang::tr!(
                    "the target directory contains a directory named {name}",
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
        // Plik tymczasowy zastępujący istniejący plik powstaje od razu z jego uprawnieniami dla grupy
        // i innych (plus odczyt i zapis właściciela), a nie z domyślnymi serwera: treść nowej wersji
        // np. pliku 0600 nie jest w trakcie wysyłki czytelna dla innych użytkowników serwera, a gdy
        // serwer odrzuci późniejsze ustawienie uprawnień, plik nie zostaje szerzej dostępny niż
        // poprzednio. Nowy plik dostaje uprawnienia domyślne serwera, tak jak plik docelowy.
        let attrs = FileAttributes {
            permissions: keep_mode.map(|m| (m & 0o777) | 0o600),
            ..FileAttributes::empty()
        };
        let mut last = None;
        for _ in 0..3 {
            let temp = join(&dir, &temp_name());
            match self
                .inner
                .open_with_flags_and_attributes(temp.as_str(), flags, attrs.clone())
                .await
            {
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
                Err(e) => {
                    return Err(sftp_err(
                        lang::pick("creating the file", "utworzenie pliku"),
                        e,
                    ));
                }
            }
        }
        Err(sftp_err(
            lang::pick("creating the file", "utworzenie pliku"),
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
        let file = self.file.as_mut().ok_or_else(|| {
            Error::Sftp(lang::pick("the file is already closed", "plik jest już zamknięty").into())
        })?;
        file.write_all(data)
            .await
            .map_err(|e| Error::Sftp(lang::tr!("write: {e}", "zapis: {e}")))?;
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
                .map_err(|e| Error::Sftp(lang::tr!("write: {e}", "zapis: {e}")))?;
        }
        if let Some(mode) = self.keep_mode {
            let attrs = FileAttributes {
                permissions: Some(mode),
                ..FileAttributes::empty()
            };
            // Uprawnienia są dodatkiem: ich brak nie przerywa wysyłki. Plik tymczasowy ma już
            // uprawnienia grupy i innych z zastępowanego pliku (`begin_upload`), więc przy odmowie
            // serwera nie staje się szerzej dostępny.
            let _ = self.sftp.set_metadata(self.temp.as_str(), attrs).await;
        }
        let (temp, target) = (self.temp.as_str(), self.target.as_str());
        if self.overwrite {
            // Atomowe zastąpienie, gdy serwer ma rozszerzenie OpenSSH; inaczej usunięcie i zmiana nazwy.
            match self.sftp.posix_rename(temp, target).await {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(e) => return Err(sftp_err(lang::pick("renaming", "zmiana nazwy"), e)),
            }
            match self.sftp.remove_file(target).await {
                Ok(()) => {}
                Err(e) if is_no_such_file(&e) => {}
                Err(e) => {
                    return Err(sftp_err(
                        lang::pick("replacing the file", "zastąpienie pliku"),
                        e,
                    ));
                }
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
                    Err(sftp_err(lang::pick("renaming", "zmiana nazwy"), e))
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
            "a:b",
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
            "a\\b",
            "..\\..\\x.bat",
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
