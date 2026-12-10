//! Pobieranie z serwera przez SFTP: przegląd drzewa katalogu (z limitami), odczyt pliku i kopiowanie
//! drzewa na dysk lokalny (`fetch_to`).
//!
//! Nic lokalnie nie jest nadpisywane: cel musi być wolny, a nazwa, która po oczyszczeniu koliduje
//! z inną, dostaje dopisek " (n)". Każdy plik powstaje najpierw jako ukryty plik tymczasowy obok
//! i dostaje właściwą nazwę po odebraniu całości. Nazwy z serwera są niezaufane (`local_name`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use russh_sftp::client::fs::File;
use russh_sftp::protocol::FileType;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::sftp::{Sftp, describe, is_no_such_file, temp_name};
use crate::{Error, Result};

/// Najwięcej elementów (plików i katalogów) w jednym pobraniu.
pub const MAX_FETCH_ITEMS: usize = 20_000;
/// Najgłębsze zagnieżdżenie katalogów w jednym pobraniu.
pub const MAX_FETCH_DEPTH: usize = 64;
/// Najwięcej pozycji katalogów czytanych przy jednym przeglądzie, razem z pomijanymi (dowiązania,
/// pliki specjalne, nazwy niemożliwe do odtworzenia).
const MAX_SCAN_ENTRIES: usize = 4 * MAX_FETCH_ITEMS;
/// Najwięcej bajtów w ścieżkach względnych wszystkich elementów przeglądu (głęboko zagnieżdżone
/// długie nazwy od wrogiego serwera zajęłyby inaczej dużo pamięci).
const MAX_SCAN_PATH_BYTES: usize = 64 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeKind {
    File,
    Dir,
}

/// Element drzewa: ścieżka względem pobieranego katalogu (nazwy kolejnych poziomów, tak jak podał
/// je serwer), rodzaj i rozmiar.
#[derive(Debug, Clone)]
pub struct TreeItem {
    pub rel: Vec<String>,
    pub kind: TreeKind,
    pub size: u64,
}

/// Wynik przeglądu: co dokładnie zostanie pobrane. Katalog nadrzędny jest zawsze przed swoją
/// zawartością (`items` w kolejności przeglądu w głąb).
#[derive(Debug, Clone)]
pub struct Tree {
    /// Pełna ścieżka na serwerze (po rozwiązaniu dowiązania wskazanego przez użytkownika).
    pub root: String,
    /// Nazwa ostatniego członu ścieżki wskazanej przez użytkownika.
    pub name: String,
    pub kind: TreeKind,
    pub items: Vec<TreeItem>,
    /// Łączny rozmiar plików.
    pub size: u64,
    pub files: usize,
    pub dirs: usize,
    /// Pominięte dowiązania symboliczne wewnątrz katalogu.
    pub skipped_links: usize,
    /// Pominięte pliki specjalne (potoki, gniazda, urządzenia) i nazwy niemożliwe do odtworzenia.
    pub skipped_other: usize,
    /// Podkatalogi, których nie dało się odczytać (zostaną utworzone puste).
    pub unreadable: usize,
}

impl Tree {
    /// Pełna ścieżka elementu na serwerze.
    pub fn remote_path(&self, item: &TreeItem) -> String {
        let mut p = self.root.trim_end_matches('/').to_string();
        for part in &item.rel {
            p.push('/');
            p.push_str(part);
        }
        p
    }
}

/// Ostatni człon ścieżki (dla `/` pusty).
fn last_part(path: &str) -> &str {
    path.trim_end_matches('/').rsplit('/').next().unwrap_or("")
}

/// Plik otwarty do czytania.
pub struct RemoteFile {
    file: File,
}

impl RemoteFile {
    /// Czyta kolejną porcję; 0 oznacza koniec pliku. Odczyty idą potokowo (biblioteka czyta
    /// z wyprzedzeniem).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.file
            .read(buf)
            .await
            .map_err(|e| Error::Sftp(lang::tr!("read: {e}", "odczyt: {e}")))
    }
}

impl Sftp {
    /// Przegląda plik albo katalog `path` przed pobraniem. Dowiązanie wskazane wprost jest
    /// rozwiązywane, a dowiązania wewnątrz katalogu są pomijane (bez pętli i bez wychodzenia poza
    /// katalog). Za duże drzewo (`MAX_FETCH_ITEMS`, `MAX_FETCH_DEPTH`) daje błąd.
    pub async fn scan(&self, path: &str) -> Result<Tree> {
        let path = path.trim();
        if !path.starts_with('/') || path.chars().any(char::is_control) {
            return Err(Error::Sftp(
                lang::pick(
                    "invalid path on the server",
                    "niepoprawna ścieżka na serwerze",
                )
                .into(),
            ));
        }
        let name = match last_part(path) {
            "" => lang::pick("root-directory", "katalog-glowny").to_string(),
            n => n.to_string(),
        };
        let root = match self.inner.canonicalize(path).await {
            Ok(p) => p,
            Err(e) => {
                return Err(Error::Sftp(lang::tr!(
                    "path: {}",
                    "ścieżka: {}",
                    describe(&e)
                )));
            }
        };
        let meta = match self.inner.metadata(root.as_str()).await {
            Ok(m) => m,
            Err(e) if is_no_such_file(&e) => {
                return Err(Error::Sftp(lang::tr!(
                    "{path}: no such file or directory",
                    "{path}: nie ma takiego pliku ani katalogu"
                )));
            }
            Err(e) => {
                return Err(Error::Sftp(lang::tr!(
                    "path: {}",
                    "ścieżka: {}",
                    describe(&e)
                )));
            }
        };
        let mut tree = Tree {
            root,
            name,
            kind: TreeKind::File,
            items: Vec::new(),
            size: 0,
            files: 0,
            dirs: 0,
            skipped_links: 0,
            skipped_other: 0,
            unreadable: 0,
        };
        match meta.file_type() {
            FileType::File => {
                tree.size = meta.size.unwrap_or(0);
                tree.files = 1;
                return Ok(tree);
            }
            FileType::Dir => tree.kind = TreeKind::Dir,
            _ => {
                return Err(Error::Sftp(
                    lang::pick(
                        "this is not a regular file or a directory",
                        "to nie jest zwykły plik ani katalog",
                    )
                    .to_string(),
                ));
            }
        }
        // Przegląd w głąb ze stosem; katalog trafia do listy, zanim zostanie przeczytany. Katalogi
        // są czytane z limitem (`read_dir_limited`), więc serwer, który nie kończy listy, nie zajmie
        // całej pamięci; każda przeczytana pozycja, także pominięta, zużywa `MAX_SCAN_ENTRIES`.
        let too_many = || {
            Error::Sftp(lang::tr!(
                "the directory has more than {MAX_FETCH_ITEMS} items",
                "katalog ma więcej niż {MAX_FETCH_ITEMS} elementów"
            ))
        };
        let mut seen = 0usize;
        let mut path_bytes = 0usize;
        let mut stack: Vec<Vec<String>> = vec![Vec::new()];
        while let Some(rel) = stack.pop() {
            let dir = Tree::remote_path(
                &tree,
                &TreeItem {
                    rel: rel.clone(),
                    kind: TreeKind::Dir,
                    size: 0,
                },
            );
            let budget = MAX_SCAN_ENTRIES.saturating_sub(seen);
            let read = match self.read_dir_limited(dir.as_str(), budget, budget).await {
                Ok(d) => d,
                Err(e) if rel.is_empty() => {
                    return Err(Error::Sftp(lang::tr!(
                        "reading the directory: {}",
                        "odczyt katalogu: {}",
                        describe(&e)
                    )));
                }
                Err(_) => {
                    tree.unreadable += 1;
                    continue;
                }
            };
            if read.truncated {
                return Err(too_many());
            }
            seen += read.items.len() + read.bad + read.extra;
            tree.skipped_other += read.bad + read.extra;
            let mut children = Vec::new();
            for e in read.items {
                let meta = e.attrs;
                let mut child = rel.clone();
                child.push(e.name);
                if matches!(meta.file_type(), FileType::Dir | FileType::File) {
                    path_bytes += child.iter().map(String::len).sum::<usize>();
                    if path_bytes > MAX_SCAN_PATH_BYTES {
                        return Err(Error::Sftp(
                            lang::pick(
                                "paths in the directory are too long to download",
                                "ścieżki w katalogu są za długie do pobrania",
                            )
                            .to_string(),
                        ));
                    }
                }
                match meta.file_type() {
                    FileType::Dir => {
                        if child.len() > MAX_FETCH_DEPTH {
                            return Err(Error::Sftp(lang::tr!(
                                "the directory is nested deeper than {MAX_FETCH_DEPTH} levels",
                                "katalog jest zagnieżdżony głębiej niż {MAX_FETCH_DEPTH} poziomy"
                            )));
                        }
                        tree.dirs += 1;
                        tree.items.push(TreeItem {
                            rel: child.clone(),
                            kind: TreeKind::Dir,
                            size: 0,
                        });
                        children.push(child);
                    }
                    FileType::File => {
                        let size = meta.size.unwrap_or(0);
                        tree.files += 1;
                        tree.size = tree.size.saturating_add(size);
                        tree.items.push(TreeItem {
                            rel: child,
                            kind: TreeKind::File,
                            size,
                        });
                    }
                    FileType::Symlink => tree.skipped_links += 1,
                    FileType::Other => tree.skipped_other += 1,
                }
                if tree.items.len() > MAX_FETCH_ITEMS {
                    return Err(too_many());
                }
            }
            // Odwrotnie na stos, żeby podkatalogi czytać w kolejności z serwera.
            stack.extend(children.into_iter().rev());
        }
        Ok(tree)
    }

    /// Otwiera plik do czytania.
    pub async fn open_read(&self, path: &str) -> Result<RemoteFile> {
        let file = self.inner.open(path).await.map_err(|e| {
            Error::Sftp(lang::tr!(
                "opening the file: {}",
                "otwarcie pliku: {}",
                describe(&e)
            ))
        })?;
        Ok(RemoteFile { file })
    }
}

/// Porcja odczytu z serwera przy kopiowaniu.
const CHUNK: usize = 256 * 1024;
/// Najczęściej co tyle zgłaszany jest postęp.
const PROGRESS_EVERY: Duration = Duration::from_millis(100);

/// Nazwy zastrzeżone w Windows (bez względu na rozszerzenie i wielkość liter).
/// Cyfry w indeksie górnym (`COM¹`) Windows traktuje jak zwykłe (`COM1`).
const RESERVED: &[&str] = &[
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "CONIN$",
    "CONOUT$",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "COM\u{b9}",
    "COM\u{b2}",
    "COM\u{b3}",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
    "LPT\u{b9}",
    "LPT\u{b2}",
    "LPT\u{b3}",
];

/// Znak sterujący kierunkiem tekstu (bidi). Niewidoczny, a przestawia kolejność wyświetlania:
/// `faktura` + U+202E + `fdp.exe` menedżer plików pokazuje jako `fakturaexe.pdf`.
fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Nazwa z serwera zamieniona na bezpieczną nazwę lokalną. `None` dla nazw, których nie da się
/// odtworzyć (pusta, `.`, `..`, z `/`). Znaki sterujące (także kierunku tekstu) zawsze, a na
/// Windows także `<>:"\|?*`, stają się `_`; na Windows obcinane są kropki i spacje z końca,
/// a nazwy zastrzeżone dostają `_` na początku. Długość jest ograniczona do 255 bajtów.
pub fn local_name(raw: &str, windows: bool) -> Option<String> {
    if raw.is_empty() || raw == "." || raw == ".." || raw.contains('/') {
        return None;
    }
    let mut name: String = raw
        .chars()
        .map(|c| {
            let bad_win = matches!(c, '<' | '>' | ':' | '"' | '\\' | '|' | '?' | '*');
            if c.is_control() || is_bidi_control(c) || (windows && bad_win) {
                '_'
            } else {
                c
            }
        })
        .collect();
    if windows {
        name = name.trim_end_matches(['.', ' ']).to_string();
        if name.is_empty() {
            return None;
        }
        let stem = name.split('.').next().unwrap_or("").trim_end();
        if RESERVED.iter().any(|r| r.eq_ignore_ascii_case(stem)) {
            name.insert(0, '_');
        }
    }
    while name.len() > 255 {
        name.pop();
    }
    (name != "." && name != "..").then_some(name)
}

/// Czy coś zajmuje ścieżkę (także wiszące dowiązanie).
pub fn path_taken(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Najdłuższa nazwa lokalna w bajtach (`NAME_MAX` w ext4; w NTFS 255 jednostek UTF-16, czyli nie
/// mniej niż 255 bajtów UTF-8).
const MAX_LOCAL_NAME: usize = 255;
/// Najdłuższe rozszerzenie zachowywane przy dopisku " (n)"; dłuższe jest traktowane jak część nazwy.
const MAX_EXT: usize = 32;

/// Najdłuższy początek `s` mieszczący się w `max` bajtach (na granicy znaku).
fn truncate_at_char(s: &str, max: usize) -> &str {
    let mut end = max.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Pierwsza wolna ścieżka: `path`, a gdy zajęta, `nazwa (n).rozszerzenie` (dla katalogu bez
/// rozszerzenia). Nazwa jest skracana tak, żeby z dopiskiem zmieściła się w `MAX_LOCAL_NAME`
/// bajtach. `None`, gdy zajęte są wszystkie do 999.
pub fn unique_path(path: &Path, dir: bool) -> Option<PathBuf> {
    if !path_taken(path) {
        return Some(path.to_path_buf());
    }
    let name = path.file_name()?.to_string_lossy().into_owned();
    let (stem, ext) = match name.rfind('.') {
        Some(i) if !dir && i > 0 && name.len() - i <= MAX_EXT => {
            (name[..i].to_string(), name[i..].to_string())
        }
        _ => (name.clone(), String::new()),
    };
    (1..1000)
        .map(|n| {
            let suffix = format!(" ({n})");
            let room = MAX_LOCAL_NAME.saturating_sub(suffix.len() + ext.len());
            let stem = truncate_at_char(&stem, room);
            path.with_file_name(format!("{stem}{suffix}{ext}"))
        })
        .find(|p| !path_taken(p))
}

/// Pliki tymczasowe trwających pobrań (`remove_partial_downloads`).
static PARTIAL: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

fn partial() -> std::sync::MutexGuard<'static, Vec<PathBuf>> {
    PARTIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Plik tymczasowy pobierania: znika z dysku przy upuszczeniu (także po panice albo porzuceniu
/// zadania), a do tego czasu jest na liście `PARTIAL`.
struct TempFile(PathBuf);

impl TempFile {
    fn new(path: PathBuf) -> Self {
        partial().push(path.clone());
        TempFile(path)
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        partial().retain(|p| p != &self.0);
        // Po nadaniu nazwy przez `rename` pliku już nie ma; po dowiązaniu twardym zostaje druga nazwa.
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Usuwa pliki tymczasowe trwających pobrań. Wywoływane tuż przed zakończeniem programu, które
/// nie czeka na zadania pobierania i nie uruchamia destruktorów.
pub fn remove_partial_downloads() {
    for p in std::mem::take(&mut *partial()) {
        let _ = std::fs::remove_file(p);
    }
}

/// Czeka, aż `cancel` zostanie ustawione (sprawdza co 100 ms).
async fn wait_cancel(cancel: &AtomicBool) {
    while !cancel.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Zapas ponad rozmiar z przeglądu, o który plik może urosnąć w trakcie pobierania (np. dziennik).
/// Serwer, który przysyła więcej, niż podał, nie zapełni dysku.
fn read_limit(expected: u64) -> u64 {
    expected
        .saturating_add(expected / 4)
        .saturating_add(64 << 20)
}

/// Wynik kopiowania (także częściowy, przy błędzie albo przerwaniu).
#[derive(Debug, Clone, Default)]
pub struct FetchOutcome {
    pub files: usize,
    pub bytes: u64,
    /// Nazwy zmienione przez `local_name` albo dla uniknięcia kolizji.
    pub renamed: usize,
    /// Pliki pominięte, bo nie dało się ich otworzyć na serwerze (np. brak uprawnień).
    pub unreadable: usize,
    pub cancelled: bool,
}

/// Błąd kopiowania z tym, co zdążyło się skopiować.
#[derive(Debug)]
pub struct FetchError {
    /// Komunikat dla użytkownika (może zawierać ścieżki i nazwy).
    pub message: String,
    /// Etap i rodzaj błędu bez nazw, ścieżek i tekstów serwera, do dziennika diagnostycznego.
    pub log: String,
    pub done: FetchOutcome,
}

/// Błąd wewnętrzny kopiowania: komunikat i opis do dziennika (patrz `FetchError`).
struct Fail {
    message: String,
    log: String,
}

fn fail(log: impl Into<String>, message: String) -> Fail {
    Fail {
        message,
        log: log.into(),
    }
}

/// Kopiuje przejrzane drzewo `tree` do wolnej ścieżki `target` (plik albo nowy katalog). `cancel`
/// przerywa kopiowanie najpóźniej po 100 ms, także w trakcie czekania na serwer (pliki już
/// skopiowane zostają, niedokończony znika).
/// `progress` dostaje liczbę bajtów i plików najwyżej co 100 ms. `windows` wybiera reguły nazw.
pub async fn fetch_to(
    sftp: &Sftp,
    tree: &Tree,
    target: &Path,
    cancel: &AtomicBool,
    progress: &(dyn Fn(u64, usize) + Send + Sync),
    windows: bool,
) -> std::result::Result<FetchOutcome, FetchError> {
    let mut run = Copy {
        sftp,
        cancel,
        progress,
        windows,
        done: FetchOutcome::default(),
        last: Instant::now(),
    };
    let res = run.all(tree, target).await;
    run.done.cancelled = run.cancelled();
    match res {
        Ok(()) => Ok(run.done),
        Err(f) => Err(FetchError {
            message: f.message,
            log: f.log,
            done: run.done,
        }),
    }
}

struct Copy<'a> {
    sftp: &'a Sftp,
    cancel: &'a AtomicBool,
    progress: &'a (dyn Fn(u64, usize) + Send + Sync),
    windows: bool,
    done: FetchOutcome,
    last: Instant,
}

impl Copy<'_> {
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    fn report(&mut self, force: bool) {
        if force || self.last.elapsed() >= PROGRESS_EVERY {
            self.last = Instant::now();
            (self.progress)(self.done.bytes, self.done.files);
        }
    }

    async fn all(&mut self, tree: &Tree, target: &Path) -> std::result::Result<(), Fail> {
        if path_taken(target) {
            return Err(fail(
                "target taken",
                lang::tr!("{} already exists.", "{} już istnieje.", target.display()),
            ));
        }
        if tree.kind == TreeKind::File {
            self.file(&tree.root, target, tree.size).await?;
            self.report(true);
            return Ok(());
        }
        std::fs::create_dir(target).map_err(|e| {
            fail(
                format!("creating the directory: {}", e.kind()),
                lang::tr!(
                    "Cannot create the directory {}: {e}",
                    "Nie można utworzyć katalogu {}: {e}",
                    target.display()
                ),
            )
        })?;
        // Ścieżka lokalna każdego katalogu z drzewa (po oczyszczeniu nazw i uniknięciu kolizji).
        let mut dirs: HashMap<Vec<String>, PathBuf> = HashMap::new();
        dirs.insert(Vec::new(), target.to_path_buf());
        for item in &tree.items {
            if self.cancelled() {
                return Ok(());
            }
            let (parent_rel, raw) = item.rel.split_at(item.rel.len() - 1);
            // Katalog nadrzędny pominięty (nazwa niemożliwa do odtworzenia): pomijamy też zawartość.
            let Some(parent) = dirs.get(parent_rel).cloned() else {
                continue;
            };
            let Some(name) = local_name(&raw[0], self.windows) else {
                continue;
            };
            let dir = item.kind == TreeKind::Dir;
            let wanted = parent.join(&name);
            let Some(path) = unique_path(&wanted, dir) else {
                return Err(fail(
                    "no free name",
                    lang::tr!(
                        "No free name for {}.",
                        "Brak wolnej nazwy dla {}.",
                        wanted.display()
                    ),
                ));
            };
            if name != raw[0] || path != wanted {
                self.done.renamed += 1;
            }
            if dir {
                std::fs::create_dir(&path).map_err(|e| {
                    fail(
                        format!("creating the directory: {}", e.kind()),
                        lang::tr!(
                            "Cannot create the directory {}: {e}",
                            "Nie można utworzyć katalogu {}: {e}",
                            path.display()
                        ),
                    )
                })?;
                dirs.insert(item.rel.clone(), path);
            } else {
                self.file(&tree.remote_path(item), &path, item.size).await?;
            }
        }
        self.report(true);
        Ok(())
    }

    /// Kopiuje jeden plik do `path` przez plik tymczasowy obok; `expected` to rozmiar z przeglądu.
    /// Plik, którego nie da się otworzyć na serwerze, jest pomijany i liczony; każdy inny błąd
    /// przerywa kopiowanie.
    async fn file(
        &mut self,
        remote: &str,
        path: &Path,
        expected: u64,
    ) -> std::result::Result<(), Fail> {
        // Otwarcie i odczyt czekają na serwer do 60 s; przerwanie nie czeka na ich koniec.
        let opened = tokio::select! {
            r = self.sftp.open_read(remote) => r,
            () = wait_cancel(self.cancel) => return Ok(()),
        };
        let mut src = match opened {
            Ok(f) => f,
            // Po przerwaniu (np. zamknięciu sesji) błąd otwarcia nie jest osobnym problemem.
            Err(_) if self.cancelled() => return Ok(()),
            Err(_) => {
                self.done.unreadable += 1;
                return Ok(());
            }
        };
        let temp_path = path.with_file_name(temp_name());
        let out = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .await
            .map_err(|e| {
                let dir = path.parent().map(|p| p.display().to_string());
                fail(
                    format!("creating the temporary file: {}", e.kind()),
                    lang::tr!(
                        "Cannot create a file in {}: {e}",
                        "Nie można utworzyć pliku w {}: {e}",
                        dir.unwrap_or_default()
                    ),
                )
            })?;
        // Strażnik usuwa plik tymczasowy w każdym przypadku: po błędzie, przerwaniu, panice
        // i porzuceniu zadania, a po nadaniu nazwy dowiązaniem twardym zbędną drugą nazwę.
        let temp = TempFile::new(temp_path);
        let res = match self.copy(&mut src, out, path, read_limit(expected)).await {
            Ok(true) => place(&temp.0, path).await.map(|()| true),
            Ok(false) => Ok(false),
            Err(e) => Err(e),
        };
        drop(temp);
        if matches!(res, Ok(true)) {
            self.done.files += 1;
            self.report(false);
        }
        res.map(|_| ())
    }

    /// Kopiuje dane do pliku tymczasowego `out` (najwyżej `limit` bajtów); `false`, gdy przerwano.
    async fn copy(
        &mut self,
        src: &mut RemoteFile,
        mut out: tokio::fs::File,
        path: &Path,
        limit: u64,
    ) -> std::result::Result<bool, Fail> {
        let write_err = |e: std::io::Error| {
            fail(
                format!("writing to disk: {}", e.kind()),
                lang::tr!(
                    "Writing to disk failed: {e}",
                    "Zapis na dysk nie powiódł się: {e}"
                ),
            )
        };
        let cancel = self.cancel;
        let mut buf = vec![0u8; CHUNK];
        let mut copied = 0u64;
        loop {
            if self.cancelled() {
                return Ok(false);
            }
            let read = tokio::select! {
                r = src.read(&mut buf) => r,
                () = wait_cancel(cancel) => return Ok(false),
            };
            let n = match read {
                Ok(n) => n,
                // Błąd odczytu po przerwaniu (np. zamknięte połączenie) to tylko skutek przerwania.
                Err(_) if self.cancelled() => return Ok(false),
                Err(e) => return Err(fail("reading from the server", e.to_string())),
            };
            if n == 0 {
                break;
            }
            copied += n as u64;
            if copied > limit {
                return Err(fail(
                    "file larger than in the scan",
                    lang::tr!(
                        "{} is much larger on the server than the scan reported; the download was stopped so that the disk does not fill up.",
                        "{} jest na serwerze znacznie większy, niż podał przegląd; pobieranie przerwano, żeby nie zapełnić dysku.",
                        path.display()
                    ),
                ));
            }
            out.write_all(&buf[..n]).await.map_err(write_err)?;
            self.done.bytes += n as u64;
            self.report(false);
        }
        out.flush().await.map_err(write_err)?;
        Ok(true)
    }
}

/// Nadaje plikowi tymczasowemu nazwę `path`, nie zastępując pliku, który mógł tam powstać w trakcie
/// pobierania. Dowiązanie twarde nie zastępuje celu atomowo (sam `rename` po sprawdzeniu zostawiałby
/// okno wyścigu); na systemach plików bez dowiązań (FAT, exFAT, część udziałów sieciowych)
/// zostaje sprawdzenie i `rename`.
async fn place(temp: &Path, path: &Path) -> std::result::Result<(), Fail> {
    let taken = || {
        fail(
            "target appeared during the download",
            lang::tr!(
                "{} appeared during the download; it was not overwritten.",
                "{} powstał w trakcie pobierania; nie został nadpisany.",
                path.display()
            ),
        )
    };
    match tokio::fs::hard_link(temp, path).await {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(taken()),
        Err(_) => {}
    }
    if path_taken(path) {
        return Err(taken());
    }
    tokio::fs::rename(temp, path).await.map_err(|e| {
        fail(
            format!("renaming: {}", e.kind()),
            lang::tr!(
                "Cannot save {}: {e}",
                "Nie można zapisać {}: {e}",
                path.display()
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_names() {
        assert_eq!(
            local_name("raport.pdf", false).as_deref(),
            Some("raport.pdf")
        );
        assert_eq!(local_name("a:b*c", false).as_deref(), Some("a:b*c"));
        assert_eq!(local_name("a:b*c", true).as_deref(), Some("a_b_c"));
        assert_eq!(local_name("z\nnowej", false).as_deref(), Some("z_nowej"));
        assert_eq!(
            local_name("faktura\u{202E}fdp.exe", true).as_deref(),
            Some("faktura_fdp.exe")
        );
        assert_eq!(
            local_name("a\u{2066}b\u{2069}\u{200F}\u{061C}", false).as_deref(),
            Some("a_b___")
        );
        assert_eq!(local_name("kropka. ", true).as_deref(), Some("kropka"));
        assert_eq!(local_name("kropka. ", false).as_deref(), Some("kropka. "));
        assert_eq!(local_name("con", true).as_deref(), Some("_con"));
        assert_eq!(local_name("NUL.txt", true).as_deref(), Some("_NUL.txt"));
        assert_eq!(local_name("console", true).as_deref(), Some("console"));
        assert_eq!(local_name("con", false).as_deref(), Some("con"));
        for reserved in ["COM\u{b9}.log", "lpt\u{b3}", "CONIN$", "conout$.txt"] {
            assert_eq!(
                local_name(reserved, true),
                Some(format!("_{reserved}")),
                "{reserved:?}"
            );
        }
        for bad in ["", ".", "..", "a/b"] {
            assert_eq!(local_name(bad, false), None, "{bad:?}");
        }
        assert_eq!(local_name("...", true), None);
        let long = "ż".repeat(200);
        assert!(local_name(&long, false).unwrap().len() <= 255);
    }

    #[test]
    fn unique_paths() {
        let dir = std::env::temp_dir().join(format!("keja-up-{}", temp_name()));
        std::fs::create_dir(&dir).unwrap();
        let f = dir.join("plik.tar.gz");
        assert_eq!(unique_path(&f, false).unwrap(), f);
        std::fs::write(&f, b"").unwrap();
        assert_eq!(unique_path(&f, false).unwrap(), dir.join("plik.tar (1).gz"));
        std::fs::write(dir.join("plik.tar (1).gz"), b"").unwrap();
        assert_eq!(unique_path(&f, false).unwrap(), dir.join("plik.tar (2).gz"));
        let d = dir.join("logi.d");
        std::fs::create_dir(&d).unwrap();
        assert_eq!(unique_path(&d, true).unwrap(), dir.join("logi.d (1)"));
        assert_eq!(
            unique_path(&dir.join(".ukryty"), false).unwrap(),
            dir.join(".ukryty")
        );
        // Nazwa bliska limitowi: dopisek " (n)" skraca nazwę, a nie przekracza 255 bajtów.
        let long = dir.join(format!("{}.csv", "ż".repeat(125)));
        std::fs::write(&long, b"").unwrap();
        let next = unique_path(&long, false).unwrap();
        let name = next.file_name().unwrap().to_str().unwrap();
        assert!(
            name.len() <= MAX_LOCAL_NAME && name.ends_with(" (1).csv"),
            "{name}"
        );
        std::fs::write(&next, b"").unwrap();
        // Bardzo długie "rozszerzenie" jest częścią nazwy.
        let odd = dir.join(format!("a.{}", "x".repeat(250)));
        std::fs::write(&odd, b"").unwrap();
        let name = unique_path(&odd, false).unwrap();
        let name = name.file_name().unwrap().to_str().unwrap();
        assert!(
            name.len() <= MAX_LOCAL_NAME && name.ends_with(" (1)"),
            "{name}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn temp_files_are_removed() {
        let dir = std::env::temp_dir().join(format!("keja-tmp-{}", temp_name()));
        std::fs::create_dir(&dir).unwrap();
        // Upuszczenie strażnika usuwa plik.
        let a = dir.join(temp_name());
        std::fs::write(&a, b"x").unwrap();
        drop(TempFile::new(a.clone()));
        assert!(!a.exists());
        // Zakończenie programu usuwa pliki trwających pobrań.
        let b = dir.join(temp_name());
        std::fs::write(&b, b"x").unwrap();
        let guard = TempFile::new(b.clone());
        remove_partial_downloads();
        assert!(!b.exists());
        drop(guard);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn read_limits() {
        assert_eq!(read_limit(0), 64 << 20);
        assert_eq!(read_limit(400), 500 + (64 << 20));
        assert_eq!(read_limit(u64::MAX), u64::MAX);
    }

    #[test]
    fn last_parts() {
        assert_eq!(last_part("/var/log"), "log");
        assert_eq!(last_part("/var/log/"), "log");
        assert_eq!(last_part("/"), "");
    }
}
