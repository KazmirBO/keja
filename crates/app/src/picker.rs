//! Systemowe okno wyboru pliku albo folderu dla pól ze ścieżkami (folder synchronizacji, plik
//! klucza, katalog eksportu i pobierania).
//!
//! Wtyczka `tauri-plugin-dialog` jest używana wyłącznie przez API Rusta. Jej własne komendy
//! (`open`, `save`, `message`) nie mają uprawnień w `capabilities`, więc okno programu nie może ich
//! wywołać; jedyną drogą jest `pick_path`, które niczego nie czyta ani nie zapisuje i zwraca tylko
//! ścieżkę wskazaną przez użytkownika. Ścieżki nie trafiają do dziennika diagnostycznego.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::Deserialize;
use tauri_plugin_dialog::DialogExt;

/// Co wskazuje użytkownik.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PickKind {
    Folder,
    File,
}

/// Najdłuższy tytuł okna i najdłuższa ścieżka startowa przyjmowane z interfejsu.
const MAX_TITLE: usize = 120;
const MAX_START: usize = 4096;
/// Limit sprawdzania katalogu startowego: ścieżka z pola bywa zawieszonym udziałem sieciowym.
const START_TIMEOUT: Duration = Duration::from_secs(2);

/// Jedno okno wyboru naraz (na Linuksie okno nie jest modalne względem okna programu).
static OPEN: AtomicBool = AtomicBool::new(false);

struct OpenGuard;

impl Drop for OpenGuard {
    fn drop(&mut self) {
        OPEN.store(false, Ordering::SeqCst);
    }
}

/// Katalog, od którego zaczyna okno wyboru, wyliczony z tego, co stoi w polu: sam katalog albo
/// katalog pliku. `None`, gdy pole jest puste, ścieżka jest względna (także `~/...`), zawiera znaki
/// sterujące albo nie wskazuje istniejącego katalogu; okno zaczyna wtedy tam, gdzie chce system.
fn start_dir(current: &str, is_dir: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    let current = current.trim();
    if current.is_empty() || current.len() > MAX_START || current.chars().any(char::is_control) {
        return None;
    }
    let path = Path::new(current);
    if !path.is_absolute() {
        return None;
    }
    if is_dir(path) {
        return Some(path.to_owned());
    }
    path.parent()
        .filter(|p| !p.as_os_str().is_empty() && is_dir(p))
        .map(Path::to_owned)
}

/// Tytuł okna z interfejsu: bez znaków sterujących i najwyżej `MAX_TITLE` znaków.
fn clean_title(title: &str) -> String {
    title
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_TITLE)
        .collect()
}

/// Otwiera systemowe okno wyboru folderu albo pliku i zwraca wskazaną ścieżkę (`None`, gdy
/// użytkownik zamknął okno bez wyboru). `current` to bieżąca treść pola: od niej okno zaczyna.
#[tauri::command]
pub async fn pick_path(
    window: tauri::WebviewWindow,
    kind: PickKind,
    title: String,
    current: Option<String>,
) -> Result<Option<String>, String> {
    if OPEN.swap(true, Ordering::SeqCst) {
        return Err(lang::pick(
            "The selection dialog is already open.",
            "Okno wyboru jest już otwarte.",
        )
        .into());
    }
    let _open = OpenGuard;
    let current = current.unwrap_or_default();
    let start = tokio::time::timeout(
        START_TIMEOUT,
        tokio::task::spawn_blocking(move || start_dir(&current, Path::is_dir)),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .flatten();

    let mut dialog = window.dialog().file().set_title(clean_title(&title));
    // Jak we własnych komendach wtyczki: okno nadrzędne tylko tam, gdzie system je obsługuje.
    #[cfg(any(windows, target_os = "macos"))]
    {
        dialog = dialog.set_parent(&window);
    }
    if let Some(dir) = start {
        dialog = dialog.set_directory(dir);
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    let done = move |picked: Option<tauri_plugin_dialog::FilePath>| {
        let _ = tx.send(picked);
    };
    match kind {
        PickKind::Folder => dialog.pick_folder(done),
        PickKind::File => dialog.pick_file(done),
    }
    let picked = rx.await.map_err(|_| {
        lang::pick(
            "Could not open the selection dialog.",
            "Nie udało się otworzyć okna wyboru.",
        )
        .to_string()
    })?;
    let Some(picked) = picked else {
        return Ok(None);
    };
    let path = picked.into_path().map_err(|_| {
        lang::pick(
            "The selected item is not a path on this computer.",
            "Wybrana pozycja nie jest ścieżką na tym komputerze.",
        )
        .to_string()
    })?;
    match path.to_str() {
        Some(text) => Ok(Some(text.to_owned())),
        None => Err(lang::pick(
            "The selected path contains characters outside UTF-8.",
            "Wybrana ścieżka zawiera znaki spoza UTF-8.",
        )
        .into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_dir_uses_the_directory_or_the_parent_of_a_file() {
        let root = std::env::temp_dir();
        let dir = root.join(format!("mrm-picker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let text = |p: &Path| p.to_string_lossy().into_owned();
        // Istniejący katalog jest punktem startu, także ze spacjami wokół.
        assert_eq!(start_dir(&text(&dir), Path::is_dir), Some(dir.clone()));
        assert_eq!(
            start_dir(&format!("  {}  ", text(&dir)), Path::is_dir),
            Some(dir.clone())
        );
        // Plik (także jeszcze nieistniejący) daje swój katalog.
        assert_eq!(
            start_dir(&text(&dir.join("hosty.mrmx")), Path::is_dir),
            Some(dir.clone())
        );
        // Nic pewnego: okno zaczyna tam, gdzie chce system.
        assert_eq!(
            start_dir(&text(&dir.join("brak").join("plik")), Path::is_dir),
            None
        );
        assert_eq!(start_dir("", Path::is_dir), None);
        assert_eq!(start_dir("   ", Path::is_dir), None);
        assert_eq!(start_dir("~/.ssh/id_ed25519", Path::is_dir), None);
        assert_eq!(start_dir("wzgledna/sciezka", Path::is_dir), None);
        assert_eq!(
            start_dir(&format!("{}\n", text(&dir.join("a\nb"))), Path::is_dir),
            None
        );
        assert_eq!(start_dir(&"x".repeat(MAX_START + 1), |_| true), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn title_is_cleaned_and_clipped() {
        assert_eq!(
            clean_title("Folder\nsynchronizacji\u{7}"),
            "Foldersynchronizacji"
        );
        assert_eq!(
            clean_title(&"ż".repeat(MAX_TITLE + 30)).chars().count(),
            MAX_TITLE
        );
    }

    #[test]
    fn only_one_picker_at_a_time() {
        assert!(!OPEN.swap(true, Ordering::SeqCst));
        {
            let _open = OpenGuard;
            assert!(OPEN.load(Ordering::SeqCst));
        }
        assert!(!OPEN.load(Ordering::SeqCst));
    }
}
