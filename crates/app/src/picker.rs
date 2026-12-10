//! System dialog for choosing a file or folder for the path fields (sync folder, key file, export
//! and download directory).
//!
//! The `tauri-plugin-dialog` plugin is used only through the Rust API. Its own commands (`open`,
//! `save`, `message`) have no permissions in `capabilities`, so the program window cannot call
//! them; the only way is `pick_path`, which reads and writes nothing and returns only the path the
//! user pointed at. Paths do not go to the diagnostic log.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::Deserialize;
use tauri_plugin_dialog::DialogExt;

/// What the user is choosing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PickKind {
    Folder,
    File,
}

/// The longest dialog title and the longest start path accepted from the interface.
const MAX_TITLE: usize = 120;
const MAX_START: usize = 4096;
/// Limit for checking the start directory: the path from the field may be a hung network share.
const START_TIMEOUT: Duration = Duration::from_secs(2);

/// One dialog at a time (on Linux the dialog is not modal to the program window).
static OPEN: AtomicBool = AtomicBool::new(false);

struct OpenGuard;

impl Drop for OpenGuard {
    fn drop(&mut self) {
        OPEN.store(false, Ordering::SeqCst);
    }
}

/// The directory the dialog starts from, computed from what is in the field: the directory itself
/// or the directory of the file. `None` when the field is empty, the path is relative (also
/// `~/...`), contains control characters or does not point at an existing directory; the dialog
/// then starts where the system wants.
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

/// Dialog title from the interface: without control characters and at most `MAX_TITLE` characters.
fn clean_title(title: &str) -> String {
    title
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_TITLE)
        .collect()
}

/// Opens the system dialog for choosing a folder or a file and returns the chosen path (`None` when
/// the user closed the dialog without choosing). `current` is the current content of the field: the
/// dialog starts from it.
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
    // As in the plugin's own commands: a parent window only where the system supports it.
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
        // An existing directory is the starting point, also with spaces around it.
        assert_eq!(start_dir(&text(&dir), Path::is_dir), Some(dir.clone()));
        assert_eq!(
            start_dir(&format!("  {}  ", text(&dir)), Path::is_dir),
            Some(dir.clone())
        );
        // A file (also one that does not exist yet) gives its directory.
        assert_eq!(
            start_dir(&text(&dir.join("hosty.mrmx")), Path::is_dir),
            Some(dir.clone())
        );
        // Nothing certain: the dialog starts where the system wants.
        assert_eq!(
            start_dir(&text(&dir.join("missing").join("file")), Path::is_dir),
            None
        );
        assert_eq!(start_dir("", Path::is_dir), None);
        assert_eq!(start_dir("   ", Path::is_dir), None);
        assert_eq!(start_dir("~/.ssh/id_ed25519", Path::is_dir), None);
        assert_eq!(start_dir("relative/path", Path::is_dir), None);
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
