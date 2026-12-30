//! Updating the program from its window (the `update` crate does the work). Nothing starts by itself:
//! the interface calls `update_download` after a click, asks about open sessions when there are any,
//! and then calls `update_install`. The package waits in the `update` directory of the program's
//! data, which is cleared at the next start and before the next download.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::ipc::Channel;
use tauri::{Emitter, Manager, State};
use tokio::sync::Notify;
use uuid::Uuid;

use crate::state::AppState;
use update::{Method, Package};

/// At most one progress event per this time.
const PROGRESS_GAP: Duration = Duration::from_millis(100);
/// How long the RDP processes may take to end before the installer replaces their file.
const RDP_END: Duration = Duration::from_secs(3);
/// File in the `update` directory left for the start that follows an update.
const RESTART_MARK: &str = "restarted";
/// A mark older than this was left by a restart that did not happen.
const RESTART_AGE: Duration = Duration::from_secs(60);

#[derive(Default)]
pub struct Updates {
    /// The running download; a newer one or `update_cancel` stops it.
    running: Mutex<Option<Arc<Notify>>>,
    /// The downloaded and checked package.
    ready: Mutex<Option<Ready>>,
    /// The installation has started.
    installing: AtomicBool,
    /// apt is working and nobody has tried to quit the program yet (`holds_quit`).
    hold_quit: AtomicBool,
}

impl Updates {
    /// Whether a request to quit has to wait, because the program restarts by itself when apt ends.
    /// Only the first request during an installation is held: the next one means it.
    pub fn holds_quit(&self) -> bool {
        self.hold_quit.swap(false, Ordering::SeqCst)
    }

    /// The package of `version` left by an installation that failed; forgets any other.
    fn take_ready(&self, version: &str) -> Option<Ready> {
        let ready = self.ready.lock().expect("updates").take();
        ready.filter(|r| r.version == version)
    }
}

#[derive(Clone)]
struct Ready {
    version: String,
    path: PathBuf,
    package: Package,
}

/// How this copy can be updated.
#[derive(Serialize)]
pub struct MethodView {
    /// `installer`, `deb`, `portage`, `restart`, `dmg` or `page`.
    kind: &'static str,
    /// The command to copy (`portage`).
    command: Option<String>,
}

#[derive(Serialize, Clone)]
pub struct Progress {
    bytes: u64,
    total: u64,
}

/// What happened after `update_install`.
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Installed {
    /// The program is ending and will start again.
    Restarting,
    /// The disk image is open, the rest belongs to the user.
    Opened,
}

/// Directory of the downloaded packages.
pub fn dir(data_dir: &std::path::Path) -> PathBuf {
    data_dir.join("update")
}

/// Whether this start follows an update; removes the mark.
pub fn take_restart_mark(data_dir: &std::path::Path) -> bool {
    let mark = dir(data_dir).join(RESTART_MARK);
    let fresh = std::fs::metadata(&mark)
        .and_then(|m| m.modified())
        .is_ok_and(|t| t.elapsed().is_ok_and(|age| age < RESTART_AGE));
    let _ = std::fs::remove_file(&mark);
    fresh
}

/// Stops a running download and forgets a downloaded package (also after an interface reload). An
/// installation that has started goes on.
pub fn cancel(state: &AppState) {
    if let Some(n) = state.updates.running.lock().expect("updates").take() {
        n.notify_one();
    }
    state.updates.ready.lock().expect("updates").take();
}

#[tauri::command]
pub async fn update_method() -> Result<MethodView, String> {
    // It reads the databases of the package managers.
    let method = tokio::task::spawn_blocking(update::method)
        .await
        .map_err(|e| e.to_string())?;
    Ok(MethodView {
        kind: match method {
            Method::Installer => "installer",
            Method::Deb => "deb",
            Method::Portage(_) => "portage",
            Method::Restart => "restart",
            Method::Dmg => "dmg",
            Method::Page => "page",
        },
        command: method.command(),
    })
}

fn stopped() -> String {
    lang::pick(
        "The download was interrupted.",
        "Pobieranie zostało przerwane.",
    )
    .to_owned()
}

/// An error of an update: the text for the user and the one for the diagnostic log.
struct Failure {
    text: String,
    log: String,
}

impl From<update::Error> for Failure {
    fn from(e: update::Error) -> Self {
        Self {
            text: e.to_string(),
            log: e.log(),
        }
    }
}

impl From<tokio::task::JoinError> for Failure {
    fn from(e: tokio::task::JoinError) -> Self {
        Self {
            text: e.to_string(),
            log: e.to_string(),
        }
    }
}

/// Checks a package that waited on the disk. It reads the whole file.
async fn verify(ready: &Ready) -> Result<(), Failure> {
    let (path, package) = (ready.path.clone(), ready.package.clone());
    tokio::task::spawn_blocking(move || update::verify(&path, &package)).await??;
    Ok(())
}

/// Downloads and checks the package of a newer release. Returns when it is ready to install. A
/// package that an installation left behind (e.g. no permission was given) is used again.
#[tauri::command]
pub async fn update_download(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    version: String,
    on_event: Channel<Progress>,
) -> Result<(), String> {
    if state.updates.installing.load(Ordering::SeqCst) {
        return Err(already_installing());
    }
    let kept = state.updates.take_ready(&version);
    cancel(&state);
    let stop = Arc::new(Notify::new());
    *state.updates.running.lock().expect("updates") = Some(stop.clone());
    let current = app.package_info().version.to_string();
    let base = dir(&state.data_dir);
    let started = Instant::now();
    let work = async {
        if let Some(ready) = kept
            && verify(&ready).await.is_ok()
        {
            return Ok(ready);
        }
        let method = tokio::task::spawn_blocking(update::method).await?;
        let source = update::Source::github()?;
        let package = source.find(&version, &current, &method).await?;
        // A directory of its own, so an interrupted download still being written does not matter.
        let _ = tokio::fs::remove_dir_all(&base).await;
        let folder = base.join(Uuid::new_v4().simple().to_string());
        tokio::fs::create_dir_all(&folder)
            .await
            .map_err(update::Error::from)?;
        let path = folder.join(&package.name);
        let total = package.size;
        let mut last = None::<Instant>;
        source
            .fetch(&version, &package, &path, |bytes| {
                if bytes == total || last.is_none_or(|t| t.elapsed() >= PROGRESS_GAP) {
                    last = Some(Instant::now());
                    let _ = on_event.send(Progress { bytes, total });
                }
            })
            .await?;
        Ok(Ready {
            version: version.clone(),
            path,
            package,
        })
    };
    let result: Result<Ready, Failure> = tokio::select! {
        biased;
        () = stop.notified() => return Err(stopped()),
        r = work => r,
    };
    // Under the lock of `running`, so a cancel that comes now does not leave the package behind.
    let mut running = state.updates.running.lock().expect("updates");
    if !running.as_ref().is_some_and(|n| Arc::ptr_eq(n, &stop)) {
        return Err(stopped());
    }
    *running = None;
    match result {
        Ok(ready) => {
            state.log(format!(
                "update {version}: downloaded and checked ({} B in {:.1} s)",
                ready.package.size,
                started.elapsed().as_secs_f64()
            ));
            *state.updates.ready.lock().expect("updates") = Some(ready);
            Ok(())
        }
        Err(e) => {
            state.log(format!("update {version}: not downloaded: {}", e.log));
            Err(e.text)
        }
    }
}

#[tauri::command]
pub fn update_cancel(state: State<'_, AppState>) {
    cancel(&state);
}

fn already_installing() -> String {
    lang::pick(
        "The update is already being installed.",
        "Aktualizacja jest już instalowana.",
    )
    .to_owned()
}

/// Installs the downloaded package. On Windows and with a deb package the program closes the
/// sessions and starts again; the interface has already asked about them.
#[tauri::command]
pub async fn update_install(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<Installed, String> {
    if state.updates.installing.swap(true, Ordering::SeqCst) {
        return Err(already_installing());
    }
    // It stays there for another try, unless the check before the installation finds it damaged or
    // the interface forgets it (`cancel`).
    let ready = state.updates.ready.lock().expect("updates").clone();
    let result = match &ready {
        Some(r) => install(&app, &state, r).await,
        None => Err(lang::pick(
            "The update has to be downloaded again.",
            "Aktualizację trzeba pobrać ponownie.",
        )
        .to_owned()),
    };
    if !matches!(result, Ok(Installed::Restarting)) {
        state.updates.installing.store(false, Ordering::SeqCst);
    }
    result
}

async fn install(
    app: &tauri::AppHandle,
    state: &AppState,
    ready: &Ready,
) -> Result<Installed, String> {
    let version = &ready.version;
    if let Err(e) = verify(ready).await {
        state.updates.ready.lock().expect("updates").take();
        state.log(format!("update {version}: not installed: {}", e.log));
        return Err(e.text);
    }
    let method = tokio::task::spawn_blocking(update::method)
        .await
        .map_err(|e| e.to_string())?;
    match method {
        Method::Installer => {
            // The installer ends a running copy by force, so everything is closed before it starts.
            crate::commands::prepare_quit(app, state).await;
            // It ends only the program itself, and the file of a running process cannot be replaced.
            let killed = tokio::task::spawn_blocking(|| rdp::end_all(RDP_END)).await;
            if let Ok(n @ 1..) = killed {
                state.log(format!(
                    "update {version}: RDP processes that did not end in time: {n}"
                ));
            }
            if let Err(e) = update::start_installer(&ready.path) {
                state.log(format!(
                    "update {version}: the installer did not start: {e}"
                ));
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.show();
                }
                // The program goes on, so the tabs have to learn that their sessions are gone.
                let _ = app.emit("sessions-closed", ());
                return Err(lang::tr!(
                    "The installer did not start: {e}",
                    "Instalator się nie uruchomił: {e}"
                ));
            }
            app.exit(0);
            Ok(Installed::Restarting)
        }
        Method::Deb => {
            // Sessions work on during the question about the password: when it is refused, nothing
            // is lost.
            let path = ready.path.clone();
            state.updates.hold_quit.store(true, Ordering::SeqCst);
            let done = tokio::task::spawn_blocking(move || update::install_deb(&path)).await;
            state.updates.hold_quit.store(false, Ordering::SeqCst);
            let done = done.map_err(|e| e.to_string())?;
            if let Err((text, log)) = done {
                state.log(format!("update {version}: not installed: {log}"));
                return Err(text);
            }
            crate::commands::prepare_quit(app, state).await;
            let _ = std::fs::write(dir(&state.data_dir).join(RESTART_MARK), b"");
            app.request_restart();
            Ok(Installed::Restarting)
        }
        Method::Dmg => {
            let path = ready.path.clone();
            tokio::task::spawn_blocking(move || open::that_detached(path))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| {
                    state.log(format!(
                        "update {version}: the disk image did not open: {e}"
                    ));
                    lang::tr!(
                        "Could not open the disk image: {e}",
                        "Nie udało się otworzyć obrazu dysku: {e}"
                    )
                })?;
            Ok(Installed::Opened)
        }
        Method::Portage(_) | Method::Restart | Method::Page => {
            Err(update::Error::NoPackage.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(name: &str) -> (AppState, PathBuf) {
        let dir = std::env::temp_dir().join(format!("keja-updates-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(super::dir(&dir)).unwrap();
        (AppState::new(dir.join("hosts.mrm")), dir)
    }

    fn ready(version: &str) -> Ready {
        Ready {
            version: version.into(),
            path: "p.deb".into(),
            package: Package {
                name: "p.deb".into(),
                size: 1,
                sha256: [0; 32],
            },
        }
    }

    #[test]
    fn the_mark_of_a_restart_counts_once_and_only_when_fresh() {
        let (_, data) = state("mark");
        assert!(!take_restart_mark(&data));
        let mark = dir(&data).join(RESTART_MARK);
        std::fs::write(&mark, b"").unwrap();
        assert!(take_restart_mark(&data));
        assert!(!take_restart_mark(&data));
        // The program did not start then, and somebody opens a link a day later.
        std::fs::write(&mark, b"").unwrap();
        let day = Duration::from_secs(24 * 3600);
        let file = std::fs::File::options().write(true).open(&mark).unwrap();
        file.set_modified(std::time::SystemTime::now() - day)
            .unwrap();
        assert!(!take_restart_mark(&data));
        assert!(!mark.exists());
        let _ = std::fs::remove_dir_all(data);
    }

    #[test]
    fn only_the_first_request_to_quit_waits_for_apt() {
        let updates = Updates::default();
        assert!(!updates.holds_quit());
        updates.hold_quit.store(true, Ordering::SeqCst);
        assert!(updates.holds_quit());
        assert!(!updates.holds_quit());
    }

    #[test]
    fn a_failed_installation_leaves_its_package_only_for_the_same_version() {
        let (state, data) = state("ready");
        let put = |v| *state.updates.ready.lock().unwrap() = Some(ready(v));
        put("0.3.0");
        assert!(state.updates.take_ready("0.3.0").is_some());
        put("0.3.0");
        assert!(state.updates.take_ready("0.3.1").is_none());
        assert!(state.updates.ready.lock().unwrap().is_none());
        // Closing the window forgets the package.
        put("0.3.0");
        cancel(&state);
        assert!(state.updates.take_ready("0.3.0").is_none());
        let _ = std::fs::remove_dir_all(data);
    }
}
