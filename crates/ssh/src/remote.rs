//! Odczyt stanu serwera dla panelu plików: bieżący katalog powłoki (osobny kanał exec ze stałym
//! poleceniem) i zawartość katalogu przez SFTP.

use std::collections::HashSet;
use std::time::Duration;

use russh::ChannelMsg;
use russh_sftp::protocol::FileType;

use crate::sftp::{Sftp, describe, is_no_such_file, join};
use crate::{Error, Result, Session};

/// Najwięcej pozycji katalogu zwracanych do interfejsu; reszta jest tylko liczona.
pub const MAX_ENTRIES: usize = 5000;
/// Najwięcej pozycji katalogu czytanych z serwera (zwracanych i liczonych); dalej odczyt się kończy.
const MAX_LIST_SCAN: usize = 100_000;
/// Najwięcej dowiązań symbolicznych w jednym katalogu, dla których sprawdzamy, czy wskazują katalog
/// (każde to osobne zapytanie do serwera).
const MAX_LINK_CHECKS: usize = 200;
/// Limit czasu i wielkości wyjścia polecenia odczytu katalogu powłoki.
const CWD_TIMEOUT: Duration = Duration::from_secs(10);
const CWD_OUTPUT: usize = 8192;

/// Skrypt POSIX sh szukający katalogu powłoki tej sesji. Każda karta ma własne połączenie, więc pod
/// procesem `sshd` tego połączenia jedynym procesem z terminalem jest powłoka karty (kanał exec
/// terminala nie ma). Zwraca katalog procesu na pierwszym planie terminala (np. podpowłoki), a gdy
/// ten jest nieczytelny (inny użytkownik po `sudo`), katalog samej powłoki. Rodzicem skryptu bywa
/// `sshd` albo powłoka użytkownika uruchamiająca polecenie (np. fish), stąd dwa poziomy.
/// Działa tylko na Linuksie (`/proc`). Skrypt jest w jednym wierszu, bez apostrofów, ukośników
/// wstecznych i wykrzykników, bo przechodzi najpierw przez powłokę użytkownika (bash, zsh, fish, tcsh).
const CWD_SCRIPT: &str = "st() { s=$(cat /proc/$1/stat 2>/dev/null) || return 1; echo ${s##*)}; }; \
pp=$(set -- $(st $PPID); echo $2); \
for parent in $PPID $pp; do for d in /proc/[0-9]*; do p=${d#/proc/}; set -- $(st $p); \
[ $# -ge 6 ] || continue; [ \"$2\" = \"$parent\" ] || continue; [ \"$5\" != 0 ] || continue; \
for c in $6 $p; do w=$(readlink /proc/$c/cwd 2>/dev/null) && [ -n \"$w\" ] && { printf %s \"$w\"; exit 0; }; done; \
done; done; exit 1";

/// Rodzaj pozycji katalogu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Dir,
    File,
    /// Dowiązanie symboliczne do katalogu (da się je rozwinąć).
    LinkDir,
    /// Dowiązanie do pliku, wiszące albo niesprawdzone.
    Link,
    Other,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub kind: EntryKind,
    pub size: Option<u64>,
}

/// Zawartość katalogu: pełna ścieżka, pozycje (najwyżej `MAX_ENTRIES`) i liczba pominiętych.
#[derive(Debug, Clone)]
pub struct Listing {
    pub path: String,
    pub entries: Vec<Entry>,
    pub more: usize,
}

impl Session {
    /// Uruchamia `command` w osobnym kanale celu i zwraca jego wyjście (najwyżej `limit` bajtów) oraz
    /// kod wyjścia. Po `timeout` kanał jest zamykany, a wynik to `Error::Timeout`.
    pub async fn exec_capture(
        &self,
        command: &str,
        limit: usize,
        timeout: Duration,
    ) -> Result<(Vec<u8>, Option<u32>)> {
        let target = self.handles.last().expect("co najmniej jeden przystanek");
        let mut channel = target.channel_open_session().await?;
        channel.exec(true, command).await?;
        let run = async {
            let mut out = Vec::new();
            let mut code = None;
            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { data } => {
                        let room = limit.saturating_sub(out.len());
                        out.extend_from_slice(&data[..data.len().min(room)]);
                    }
                    ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
                    ChannelMsg::Failure => {
                        return Err(Error::Protocol(
                            lang::pick(
                                "the server rejected the command",
                                "serwer odrzucił polecenie",
                            )
                            .into(),
                        ));
                    }
                    ChannelMsg::Close => break,
                    _ => {}
                }
            }
            Ok((out, code))
        };
        match tokio::time::timeout(timeout, run).await {
            Ok(res) => res,
            Err(_) => {
                let _ = channel.close().await;
                Err(Error::Timeout(
                    lang::pick("the command on the server", "polecenie na serwerze").into(),
                ))
            }
        }
    }

    /// Bieżący katalog powłoki tej sesji (tylko serwery z Linuksem). `None`, gdy nie da się go
    /// ustalić; błąd tylko przy problemie z połączeniem.
    pub async fn shell_cwd(&self) -> Result<Option<String>> {
        let command = format!("sh -c '{CWD_SCRIPT}'");
        let (out, code) = self.exec_capture(&command, CWD_OUTPUT, CWD_TIMEOUT).await?;
        if code != Some(0) {
            return Ok(None);
        }
        Ok(String::from_utf8(out)
            .ok()
            .filter(|p| p.starts_with('/') && !p.chars().any(char::is_control)))
    }
}

fn kind_of(t: FileType) -> EntryKind {
    match t {
        FileType::Dir => EntryKind::Dir,
        FileType::File => EntryKind::File,
        FileType::Symlink => EntryKind::Link,
        FileType::Other => EntryKind::Other,
    }
}

impl Sftp {
    /// Zawartość katalogu `path` (ścieżka jak w `remote_dir`, rozwiązywana przez serwer).
    /// Dowiązania do katalogów są rozpoznawane (do `MAX_LINK_CHECKS` na katalog). Nazwy, których
    /// nie da się pokazać jako osobnej pozycji (pusta, z `/`, powtórzona, np. dwie nazwy spoza UTF-8
    /// zamienione na ten sam tekst), są pomijane i liczone w `more`. Czytanie kończy się po
    /// `MAX_LIST_SCAN` pozycjach, więc przy bardzo dużym katalogu `more` jest dolną granicą.
    pub async fn list(&self, path: &str) -> Result<Listing> {
        let requested =
            crate::sftp::remote_dir(path).ok_or(Error::NotADirectory(path.trim().to_string()))?;
        let path = match self.inner.canonicalize(requested.as_str()).await {
            Ok(p) => p,
            Err(e) if is_no_such_file(&e) => return Err(Error::NotADirectory(requested)),
            Err(e) => {
                return Err(Error::Sftp(lang::tr!(
                    "directory: {}",
                    "katalog: {}",
                    describe(&e)
                )));
            }
        };
        // OpenSSH rozwiązuje także ścieżkę do nieistniejącego katalogu, więc jego brak wychodzi
        // dopiero tutaj.
        let read = match self
            .read_dir_limited(path.as_str(), MAX_ENTRIES, MAX_LIST_SCAN)
            .await
        {
            Ok(d) => d,
            Err(e) if is_no_such_file(&e) => return Err(Error::NotADirectory(path)),
            Err(e) => {
                return Err(Error::Sftp(lang::tr!(
                    "reading the directory: {}",
                    "odczyt katalogu: {}",
                    describe(&e)
                )));
            }
        };
        let mut entries = Vec::new();
        let mut more = read.extra + read.bad;
        let mut names = HashSet::new();
        let mut checks = 0;
        for item in read.items {
            if !names.insert(item.name.clone()) {
                more += 1;
                continue;
            }
            let mut kind = kind_of(item.attrs.file_type());
            if kind == EntryKind::Link && checks < MAX_LINK_CHECKS {
                checks += 1;
                if let Ok(target) = self.inner.metadata(join(&path, &item.name)).await
                    && target.is_dir()
                {
                    kind = EntryKind::LinkDir;
                }
            }
            let size = (kind == EntryKind::File)
                .then_some(item.attrs.size)
                .flatten();
            entries.push(Entry {
                name: item.name,
                kind,
                size,
            });
        }
        Ok(Listing {
            path,
            entries,
            more,
        })
    }
}
