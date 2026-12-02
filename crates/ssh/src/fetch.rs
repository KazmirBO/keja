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
            .map_err(|e| Error::Sftp(format!("odczyt: {e}")))
    }
}

impl Sftp {
    /// Przegląda plik albo katalog `path` przed pobraniem. Dowiązanie wskazane wprost jest
    /// rozwiązywane, a dowiązania wewnątrz katalogu są pomijane (bez pętli i bez wychodzenia poza
    /// katalog). Za duże drzewo (`MAX_FETCH_ITEMS`, `MAX_FETCH_DEPTH`) daje błąd.
    pub async fn scan(&self, path: &str) -> Result<Tree> {
        let path = path.trim();
        if !path.starts_with('/') || path.chars().any(char::is_control) {
            return Err(Error::Sftp("niepoprawna ścieżka na serwerze".into()));
        }
        let name = match last_part(path) {
            "" => "katalog-glowny".to_string(),
            n => n.to_string(),
        };
        let root = match self.inner.canonicalize(path).await {
            Ok(p) => p,
            Err(e) => return Err(Error::Sftp(format!("ścieżka: {}", describe(&e)))),
        };
        let meta = match self.inner.metadata(root.as_str()).await {
            Ok(m) => m,
            Err(e) if is_no_such_file(&e) => {
                return Err(Error::Sftp(format!(
                    "{path}: nie ma takiego pliku ani katalogu"
                )));
            }
            Err(e) => return Err(Error::Sftp(format!("ścieżka: {}", describe(&e)))),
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
                    "to nie jest zwykły plik ani katalog".to_string(),
                ));
            }
        }
        // Przegląd w głąb ze stosem; katalog trafia do listy, zanim zostanie przeczytany.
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
            let entries = match self.inner.read_dir(dir.as_str()).await {
                Ok(d) => d,
                Err(e) if rel.is_empty() => {
                    return Err(Error::Sftp(format!("odczyt katalogu: {}", describe(&e))));
                }
                Err(_) => {
                    tree.unreadable += 1;
                    continue;
                }
            };
            let mut children = Vec::new();
            for e in entries {
                let n = e.file_name();
                if n.is_empty() || n.contains('/') {
                    tree.skipped_other += 1;
                    continue;
                }
                let meta = e.metadata();
                let mut child = rel.clone();
                child.push(n);
                match e.file_type() {
                    FileType::Dir => {
                        if child.len() > MAX_FETCH_DEPTH {
                            return Err(Error::Sftp(format!(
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
                        tree.size += size;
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
                    return Err(Error::Sftp(format!(
                        "katalog ma więcej niż {MAX_FETCH_ITEMS} elementów"
                    )));
                }
            }
            // Odwrotnie na stos, żeby podkatalogi czytać w kolejności z serwera.
            stack.extend(children.into_iter().rev());
        }
        Ok(tree)
    }

    /// Otwiera plik do czytania.
    pub async fn open_read(&self, path: &str) -> Result<RemoteFile> {
        let file = self
            .inner
            .open(path)
            .await
            .map_err(|e| Error::Sftp(format!("otwarcie pliku: {}", describe(&e))))?;
        Ok(RemoteFile { file })
    }
}

/// Porcja odczytu z serwera przy kopiowaniu.
const CHUNK: usize = 256 * 1024;
/// Najczęściej co tyle zgłaszany jest postęp.
const PROGRESS_EVERY: Duration = Duration::from_millis(100);

/// Nazwy zastrzeżone w Windows (bez względu na rozszerzenie i wielkość liter).
const RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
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

/// Pierwsza wolna ścieżka: `path`, a gdy zajęta, `nazwa (n).rozszerzenie` (dla katalogu bez
/// rozszerzenia). `None`, gdy zajęte są wszystkie do 999.
pub fn unique_path(path: &Path, dir: bool) -> Option<PathBuf> {
    if !path_taken(path) {
        return Some(path.to_path_buf());
    }
    let name = path.file_name()?.to_string_lossy().into_owned();
    let (stem, ext) = match name.rfind('.') {
        Some(i) if !dir && i > 0 => (name[..i].to_string(), name[i..].to_string()),
        _ => (name.clone(), String::new()),
    };
    (1..1000)
        .map(|n| path.with_file_name(format!("{stem} ({n}){ext}")))
        .find(|p| !path_taken(p))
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
    pub message: String,
    pub done: FetchOutcome,
}

/// Kopiuje przejrzane drzewo `tree` do wolnej ścieżki `target` (plik albo nowy katalog). `cancel`
/// przerywa kopiowanie przy następnej porcji (pliki już skopiowane zostają, niedokończony znika).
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
        Err(message) => Err(FetchError {
            message,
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

    async fn all(&mut self, tree: &Tree, target: &Path) -> std::result::Result<(), String> {
        if path_taken(target) {
            return Err(format!("{} już istnieje.", target.display()));
        }
        if tree.kind == TreeKind::File {
            self.file(&tree.root, target).await?;
            self.report(true);
            return Ok(());
        }
        std::fs::create_dir(target)
            .map_err(|e| format!("Nie można utworzyć katalogu {}: {e}", target.display()))?;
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
                return Err(format!("Brak wolnej nazwy dla {}.", wanted.display()));
            };
            if name != raw[0] || path != wanted {
                self.done.renamed += 1;
            }
            if dir {
                std::fs::create_dir(&path)
                    .map_err(|e| format!("Nie można utworzyć katalogu {}: {e}", path.display()))?;
                dirs.insert(item.rel.clone(), path);
            } else {
                self.file(&tree.remote_path(item), &path).await?;
            }
        }
        self.report(true);
        Ok(())
    }

    /// Kopiuje jeden plik do `path` przez plik tymczasowy obok. Plik, którego nie da się otworzyć
    /// na serwerze, jest pomijany i liczony; każdy inny błąd przerywa kopiowanie.
    async fn file(&mut self, remote: &str, path: &Path) -> std::result::Result<(), String> {
        let mut src = match self.sftp.open_read(remote).await {
            Ok(f) => f,
            // Po przerwaniu (np. zamknięciu sesji) błąd otwarcia nie jest osobnym problemem.
            Err(_) if self.cancelled() => return Ok(()),
            Err(_) => {
                self.done.unreadable += 1;
                return Ok(());
            }
        };
        let temp = path.with_file_name(temp_name());
        let res = match self.copy(&mut src, &temp).await {
            Ok(true) if path_taken(path) => Err(format!(
                "{} powstał w trakcie pobierania; nie został nadpisany.",
                path.display()
            )),
            Ok(true) => tokio::fs::rename(&temp, path)
                .await
                .map(|()| true)
                .map_err(|e| format!("Nie można zapisać {}: {e}", path.display())),
            Ok(false) => Ok(false),
            Err(e) => Err(e),
        };
        if path_taken(&temp) {
            let _ = tokio::fs::remove_file(&temp).await;
        }
        if res == Ok(true) {
            self.done.files += 1;
            self.report(false);
        }
        res.map(|_| ())
    }

    /// Kopiuje dane do nowego pliku `temp`; `false`, gdy przerwano.
    async fn copy(
        &mut self,
        src: &mut RemoteFile,
        temp: &Path,
    ) -> std::result::Result<bool, String> {
        let mut out = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(temp)
            .await
            .map_err(|e| {
                let dir = temp.parent().map(|p| p.display().to_string());
                format!(
                    "Nie można utworzyć pliku w {}: {e}",
                    dir.unwrap_or_default()
                )
            })?;
        let mut buf = vec![0u8; CHUNK];
        loop {
            if self.cancelled() {
                return Ok(false);
            }
            let n = src.read(&mut buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])
                .await
                .map_err(|e| format!("Zapis na dysk nie powiódł się: {e}"))?;
            self.done.bytes += n as u64;
            self.report(false);
        }
        out.flush()
            .await
            .map_err(|e| format!("Zapis na dysk nie powiódł się: {e}"))?;
        Ok(true)
    }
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
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn last_parts() {
        assert_eq!(last_part("/var/log"), "log");
        assert_eq!(last_part("/var/log/"), "log");
        assert_eq!(last_part("/"), "");
    }
}
