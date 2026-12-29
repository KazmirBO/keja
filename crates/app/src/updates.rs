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
use tauri::{Manager, State};
use tokio::sync::Notify;
use uuid::Uuid;

use crate::state::AppState;
use update::{Method, Package};

/// At most one progress event per this time.
const PROGRESS_GAP: Duration = Duration::from_millis(100);

#[derive(Default)]
pub struct Updates {
    /// The running download; a newer one or `update_cancel` stops it.
    running: Mutex<Option<Arc<Notify>>>,
    /// The downloaded and checked package.
    ready: Mutex<Option<Ready>>,
    /// The installation has started.
    installing: AtomicBool,
}

struct Ready {
    version: String,
    path: PathBuf,
    package: Package,
}

/// How this copy can be updated.
#[derive(Serialize)]
pub struct MethodView {
    /// `installer`, `deb`, `portage`, `dmg` or `page`.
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

/// Downloads and checks the package of a newer release. Returns when it is ready to install.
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
    cancel(&state);
    let stop = Arc::new(Notify::new());
    *state.updates.running.lock().expect("updates") = Some(stop.clone());
    let current = app.package_info().version.to_string();
    let base = dir(&state.data_dir);
    let started = Instant::now();
    let work = async {
        let method = tokio::task::spawn_blocking(update::method)
            .await
            .map_err(|e| e.to_string())?;
        let source = update::Source::github().map_err(|e| e.to_string())?;
        let package = source
            .find(&version, &current, &method)
            .await
            .map_err(|e| e.to_string())?;
        // A directory of its own, so an interrupted download still being written does not matter.
        let _ = tokio::fs::remove_dir_all(&base).await;
        let folder = base.join(Uuid::new_v4().simple().to_string());
        tokio::fs::create_dir_all(&folder)
            .await
            .map_err(|e| update::Error::from(e).to_string())?;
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
            .await
            .map_err(|e| e.to_string())?;
        Ok(Ready {
            version: version.clone(),
            path,
            package,
        })
    };
    let result: Result<Ready, String> = tokio::select! {
        biased;
        () = stop.notified() => Err(stopped()),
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
            state.log(format!("update {version}: not downloaded: {e}"));
            Err(e)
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
    let ready = state.updates.ready.lock().expect("updates").take();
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
    let (path, package) = (ready.path.clone(), ready.package.clone());
    let method = tokio::task::spawn_blocking(move || {
        update::verify(&path, &package).map(|()| update::method())
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    let version = &ready.version;
    match method {
        Method::Installer => {
            // The installer ends a running copy by force, so everything is closed before it starts.
            crate::commands::prepare_quit(app, state).await;
            if let Err(e) = update::start_installer(&ready.path) {
                state.log(format!(
                    "update {version}: the installer did not start: {e}"
                ));
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.show();
                }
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
            let done = tokio::task::spawn_blocking(move || update::install_deb(&path))
                .await
                .map_err(|e| e.to_string())?;
            if let Err((text, log)) = done {
                state.log(format!("update {version}: not installed: {log}"));
                return Err(text);
            }
            crate::commands::prepare_quit(app, state).await;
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
        Method::Portage(_) | Method::Page => Err(update::Error::NoPackage.to_string()),
    }
}
