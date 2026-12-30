//! System dialog for choosing a file or folder for the path fields (sync folder, key file, export
//! and download directory).
//!
//! The `tauri-plugin-dialog` plugin is used only through the Rust API. Its own commands (`open`,
//! `save`, `message`) have no permissions in `capabilities`, so the program window cannot call
//! them; the only way is `pick_path`, which reads and writes nothing and returns only the path the
//! user pointed at. Paths do not go to the diagnostic log.
//!
//! The commands that create files at a path from the interface (download, export, sync folder) call
//! `confirm_new_file` or `confirm_folder` before they touch that path: a directory chosen in the folder dialog during
//! this run, or the downloads one, passes at once, any other one only after the user confirms it in a
//! system question that the window cannot answer by itself. Without this, code injected into the
//! window could write a file from a server to e.g. the autostart directory, or send the hosts to a
//! network share (on Windows merely checking such a path also sends the user's NTLM credentials).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::Deserialize;
use tauri::State;
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

use crate::dto::is_network_path;
use crate::state::AppState;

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
    // On Windows checking a network path connects to that server with the user's credentials.
    if is_network_path(current) {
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

/// Whether files may be created in `dir` without asking: it was chosen in the dialog or confirmed
/// earlier (`approved`), or it is one of the program's own defaults (`defaults`, e.g. the downloads
/// directory). The comparison is by path components and does not touch the disk.
fn allowed(dir: &Path, approved: &HashSet<PathBuf>, defaults: &[PathBuf]) -> bool {
    approved.iter().any(|a| a == dir) || defaults.iter().any(|d| d == dir)
}

/// A path for the system question: characters that could hide or reverse a part of it are shown as
/// escapes, so that the user sees the real target.
fn shown_path(path: &Path) -> String {
    let mut out = String::new();
    for c in path.to_string_lossy().chars() {
        let hidden = c.is_control()
            || matches!(
                c,
                '\u{00ad}'
                    | '\u{061c}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}'
                    | '\u{feff}'
            );
        if hidden {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// The directory suggested for new files (downloads, export): the downloads directory of the system
/// or, without one, the home directory.
pub fn default_dir(app: &tauri::AppHandle) -> Option<PathBuf> {
    use tauri::Manager;
    downloads_dir(app).or_else(|| app.path().home_dir().ok())
}

/// The downloads directory of the system: the only place where a new file needs no question. The
/// home directory is only a suggestion, because a file placed there (`.profile`) can run at the
/// next login.
fn downloads_dir(app: &tauri::AppHandle) -> Option<PathBuf> {
    use tauri::Manager;
    let dir = app.path().download_dir().ok()?;
    (app.path().home_dir().ok().as_ref() != Some(&dir)).then_some(dir)
}

/// Whether the program may create `target` without asking. A name that starts with a dot is a
/// settings file of some program or shell, so it is asked about in every directory.
fn quiet_target(target: &Path, approved: &HashSet<PathBuf>, defaults: &[PathBuf]) -> bool {
    let hidden = target
        .file_name()
        .is_some_and(|n| n.to_string_lossy().starts_with('.'));
    !hidden
        && target
            .parent()
            .is_some_and(|d| allowed(d, approved, defaults))
}

/// Checks a file or folder that a command is about to create (download, export). Call it before any
/// other check of the path.
pub async fn confirm_new_file(
    window: &tauri::WebviewWindow,
    state: &AppState,
    target: &Path,
) -> Result<(), String> {
    use tauri::Manager;
    let defaults: Vec<PathBuf> = downloads_dir(window.app_handle()).into_iter().collect();
    if quiet_target(
        target,
        &state.write_dirs.lock().expect("write_dirs"),
        &defaults,
    ) {
        return Ok(());
    }
    let Some(dir) = target.parent() else {
        return Ok(());
    };
    if allowed(
        dir,
        &state.write_dirs.lock().expect("write_dirs"),
        &defaults,
    ) {
        // Only the name is unusual: the question names the file and gives no lasting permission.
        return ask_save(
            window,
            lang::tr!(
                "This is a hidden file, which may hold the settings of a program or a shell:\n\n{}\n\nSave it?",
                "To plik ukryty, który może być konfiguracją programu albo powłoki:\n\n{}\n\nZapisać go?",
                shown_path(target)
            ),
        )
        .await;
    }
    confirm_write_dir(window, state, target, dir).await
}

/// Checks the directory that a command is about to use as the sync folder. See the module
/// description. Call it before any other check of the path.
pub async fn confirm_folder(
    window: &tauri::WebviewWindow,
    state: &AppState,
    dir: &Path,
    current: &[PathBuf],
) -> Result<(), String> {
    if allowed(dir, &state.write_dirs.lock().expect("write_dirs"), current) {
        return Ok(());
    }
    confirm_write_dir(window, state, dir, dir).await
}

/// Asks about saving in `dir` and remembers the consent. `shown` is what the question names: the
/// directory or the file in it.
async fn confirm_write_dir(
    window: &tauri::WebviewWindow,
    state: &AppState,
    shown: &Path,
    dir: &Path,
) -> Result<(), String> {
    let mut text = lang::tr!(
        "This folder was not chosen in the folder selection dialog:\n\n{}\n\nSave there?",
        "Tego folderu nie wybrano w oknie wyboru folderu:\n\n{}\n\nZapisać tam?",
        shown_path(shown)
    );
    if is_network_path(&dir.to_string_lossy()) {
        text.push_str(lang::pick(
            "\n\nIt is a network location: connecting to it sends the sign-in data of your account to that server.",
            "\n\nTo lokalizacja sieciowa: połączenie z nią wysyła temu serwerowi dane logowania Twojego konta.",
        ));
    }
    ask_save(window, text).await?;
    state
        .write_dirs
        .lock()
        .expect("write_dirs")
        .insert(dir.to_owned());
    Ok(())
}

/// The system question about saving; an error when the user refuses.
async fn ask_save(window: &tauri::WebviewWindow, text: String) -> Result<(), String> {
    if OPEN.swap(true, Ordering::SeqCst) {
        return Err(lang::pick(
            "The selection dialog is already open.",
            "Okno wyboru jest już otwarte.",
        )
        .into());
    }
    let _open = OpenGuard;
    let dialog = window
        .dialog()
        .message(text)
        .title(lang::pick("Save location", "Miejsce zapisu"))
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::OkCancelCustom(
            lang::pick("Save", "Zapisz").into(),
            lang::pick("Cancel", "Anuluj").into(),
        ));
    #[cfg(any(windows, target_os = "macos"))]
    let dialog = dialog.parent(window);
    let (tx, rx) = tokio::sync::oneshot::channel();
    dialog.show(move |yes| {
        let _ = tx.send(yes);
    });
    if !rx.await.unwrap_or(false) {
        return Err(lang::pick("Saving was cancelled.", "Zapis anulowano.").into());
    }
    Ok(())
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
    state: State<'_, AppState>,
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
    if kind == PickKind::Folder {
        state
            .write_dirs
            .lock()
            .expect("write_dirs")
            .insert(path.clone());
    }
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
            start_dir(&text(&dir.join("hosts.mrmx")), Path::is_dir),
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
    fn hidden_files_and_other_directories_are_asked_about() {
        let downloads = [PathBuf::from("/home/u/Downloads")];
        let approved = HashSet::from([PathBuf::from("/data")]);
        let quiet = |p: &str| quiet_target(Path::new(p), &approved, &downloads);
        assert!(quiet("/home/u/Downloads/list.mrmx"));
        assert!(quiet("/data/list.mrmx"));
        assert!(!quiet("/home/u/list.mrmx"));
        assert!(!quiet("/home/u/Downloads/.profile"));
        assert!(!quiet("/data/.zshenv"));
    }

    #[test]
    fn network_paths_do_not_start_the_dialog() {
        // `is_dir` would connect to the server; it must not even be called.
        let touched = std::cell::Cell::new(false);
        let probe = |_: &Path| {
            touched.set(true);
            true
        };
        assert_eq!(start_dir("\\\\attacker.example\\share\\x", probe), None);
        assert_eq!(start_dir("//attacker.example/share/x", probe), None);
        assert!(!touched.get());
    }

    #[test]
    fn only_chosen_and_default_directories_pass_without_asking() {
        let root = std::env::temp_dir();
        let picked = root.join("picked");
        let downloads = root.join("Downloads");
        let approved = HashSet::from([picked.clone()]);
        let defaults = [downloads.clone()];
        assert!(allowed(&picked, &approved, &defaults));
        assert!(allowed(&downloads, &approved, &defaults));
        // The same directory written with a trailing separator is the same path.
        let slash = PathBuf::from(format!("{}/", picked.display()));
        assert!(allowed(&slash, &approved, &defaults));
        // A subdirectory or a parent directory is not the chosen one.
        assert!(!allowed(&picked.join("autostart"), &approved, &defaults));
        assert!(!allowed(&root, &approved, &defaults));
        assert!(!allowed(&root.join("other"), &HashSet::new(), &[]));
    }

    #[test]
    fn shown_path_reveals_hidden_characters() {
        let p = PathBuf::from("/home/u/\u{202e}txt.exe");
        assert_eq!(shown_path(&p), "/home/u/\\u{202e}txt.exe");
        // The same characters as in links and imports (`model::link`).
        let p = PathBuf::from("/home/u/a\u{61c}b\u{ad}c\u{2060}d");
        assert_eq!(shown_path(&p), "/home/u/a\\u{61c}b\\u{ad}c\\u{2060}d");
        assert_eq!(shown_path(Path::new("/home/u/Pobrane")), "/home/u/Pobrane");
    }

    #[test]
    fn title_is_cleaned_and_clipped() {
        assert_eq!(clean_title("Sync\nfolder\u{7}"), "Syncfolder");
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
