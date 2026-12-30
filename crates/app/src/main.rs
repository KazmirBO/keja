// The console window on Windows is unnecessary in the release build.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod approvals;
mod attempt;
mod clipboard;
mod commands;
mod config;
mod download;
mod dto;
mod files;
mod flow;
mod ftp_sessions;
mod hwkey;
mod idle;
mod keys;
mod maintenance;
mod mfa;
mod old_copies;
mod picker;
mod present;
mod rdp_sessions;
mod remote_files;
mod session_log;
mod sessions;
mod state;
mod sync_merge;
mod transfer;
mod tray;
mod updates;
mod upload;
mod vnc_sessions;
mod window;

/// An `ssh://` or `rdp://` link from the argument list.
fn link_in(args: impl IntoIterator<Item = String>) -> Option<String> {
    args.into_iter().find(|a| {
        let l = a.to_ascii_lowercase();
        l.starts_with("ssh://") || l.starts_with("rdp://")
    })
}

/// Whether the window may navigate to `url`: only the application page (`tauri://localhost`, on
/// Windows `http://tauri.localhost`, and without the embedded frontend the `devUrl` server) or an
/// empty page. A foreign page in the program window would look like its interface, and every
/// navigation closes the sessions. Outside Windows `tauri.localhost` is an ordinary name of the
/// loopback interface, where any local server could answer, so it is not the application there; a
/// port is never part of the application page.
fn app_page(url: &tauri::Url, dev_url: Option<&tauri::Url>) -> bool {
    match url.scheme() {
        "tauri" => url.host_str() == Some("localhost") && url.port().is_none(),
        "http"
            if cfg!(windows)
                && url.host_str() == Some("tauri.localhost")
                && url.port().is_none() =>
        {
            true
        }
        "about" => url.path() == "blank",
        _ => dev_url.is_some_and(|d| d.origin() == url.origin()),
    }
}

/// Shows why the program does not start. Started from a menu it has no console, so without this window
/// it would just disappear.
fn startup_error(e: &dyn std::fmt::Display) {
    let text = lang::tr!(
        "Keja could not start: {e}",
        "Nie udało się uruchomić Kei: {e}"
    );
    eprintln!("{text}");
    // GTK directly: the main thread already runs its loop here, and `rfd` would wait for another one.
    #[cfg(target_os = "linux")]
    if gtk::init().is_ok() {
        use gtk::prelude::{DialogExt, GtkWindowExt};
        let dialog = gtk::MessageDialog::new(
            None::<&gtk::Window>,
            gtk::DialogFlags::MODAL,
            gtk::MessageType::Error,
            gtk::ButtonsType::Close,
            &text,
        );
        dialog.set_title("Keja");
        dialog.run();
    }
    #[cfg(not(target_os = "linux"))]
    rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Error)
        .set_title("Keja")
        .set_description(text)
        .show();
}

/// The tray icon is optional: the Linux library behind it is loaded at run time, and its absence is a
/// panic, not an error.
fn setup_tray(app: &tauri::AppHandle) {
    use tauri::Manager;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| tray::setup(app)));
    let reason = match result {
        Ok(Ok(())) => return,
        Ok(Err(e)) => e.to_string(),
        Err(_) => "its library did not load (libayatana-appindicator3)".to_owned(),
    };
    app.state::<state::AppState>()
        .log(format!("no tray icon: {reason}"));
}

/// Data directory, state, main window and tray.
fn setup(app: &mut tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    use tauri::Manager;
    let dir = app.path().app_data_dir()?;
    std::fs::create_dir_all(&dir)?;
    // Files downloaded through the RDP clipboard in earlier runs are no longer needed.
    let _ = std::fs::remove_dir_all(dir.join("clip"));
    // A restart after an update repeats the arguments of the first start.
    let updated = updates::take_restart_mark(&dir);
    // The package of an update that has just been installed. An installer that is still ending keeps
    // its file on Windows; the next start removes it.
    let _ = std::fs::remove_dir_all(updates::dir(&dir));
    // Whole versions of the hosts file left by a process killed in the middle of a save.
    let hosts = dir.join("hosts.mrm");
    for tmp in vault::stale_tmp(&hosts, old_copies::STALE_TMP) {
        let _ = std::fs::remove_file(tmp);
    }
    let state = state::AppState::new(hosts);
    // The saved language choice applies from the start to backend messages too. Without a
    // choice it stays English until the interface reports the system language
    // (`ui_language`).
    if let Some(saved) = state
        .config
        .lock()
        .expect("config")
        .language
        .as_deref()
        .and_then(lang::Lang::from_code)
    {
        lang::set(saved);
    }
    // An ssh:// or rdp:// link from the command line waits for the file to be unlocked.
    // `args_os`: an argument with invalid UTF-8 must not stop the start (std::env::args
    // panics). After an update it is the link of the previous run, already dealt with.
    *state.pending_link.lock().expect("pending") = link_in(
        std::env::args_os()
            .skip(1)
            .filter_map(|a| a.into_string().ok()),
    )
    .filter(|_| !updated);
    let hardware = state.config.lock().expect("config").hardware_acceleration;
    app.manage(state);
    let handle = app.handle().clone();
    tauri::async_runtime::spawn(state::uploads(handle));
    // The main window is created here, not from the configuration, because WebView2 gets
    // its arguments (hardware acceleration off) only when it is created.
    window::create_main(app, hardware)?;
    setup_tray(app.handle());
    idle::spawn(app.handle().clone());
    Ok(())
}

fn main() {
    // Before anything else: on success it starts the program anew.
    #[cfg(target_os = "linux")]
    present::pass_activation_token();
    tauri::Builder::default()
        // Turns off the registration of raw mouse and keyboard input (Raw Input), which the window
        // library does by default on Windows. As long as the process has raw keyboard input
        // registered, the system does not call its own `WH_KEYBOARD_LL` hook while the application
        // window is active, so the key capture of RDP sessions (crate `keygrab`) saw no key at all.
        // The application does not use device events; on the other platforms the setting does
        // nothing.
        .device_event_filter(tauri::DeviceEventFilter::Always)
        // Must be first: another launch passes the link to the running window and exits.
        .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            use tauri::{Emitter, Manager};
            present::show_main(app, present::token_in(&argv));
            // `try_state`: a second instance may report before `setup` registers the state.
            if let (Some(url), Some(state)) = (
                link_in(argv.into_iter().skip(1)),
                app.try_state::<state::AppState>(),
            ) {
                *state.pending_link.lock().expect("pending") = Some(url);
                let _ = app.emit("open-link", ());
            }
        }))
        // System file and folder dialogs. The plugin serves only the `picker::pick_path` command:
        // its own commands are not in `capabilities`, so the program window will not call them. The
        // plugin's script replaces `window.alert` and `window.confirm` with those commands; the
        // interface does not use them.
        .plugin(tauri_plugin_dialog::init())
        // Defense in depth against a dropped file or link (the frontend has its own guard in
        // `dropGuard.ts`): no window navigates away from the application page.
        .plugin(
            tauri::plugin::Builder::<tauri::Wry>::new("navigation")
                .on_navigation(|webview, url| {
                    use tauri::Manager;
                    let config = webview.config();
                    let dev_url = if tauri::is_dev() {
                        config.build.dev_url.as_ref()
                    } else {
                        None
                    };
                    let ok = app_page(url, dev_url);
                    if !ok && let Some(state) = webview.try_state::<state::AppState>() {
                        // Without the address: it could contain a path or a file name.
                        state.log(
                            "Blocked window navigation to an address outside the application.",
                        );
                    }
                    ok
                })
                .build(),
        )
        .setup(|app| setup(app).inspect_err(|e| startup_error(e)))
        .on_window_event(|window, event| {
            use tauri::Manager;
            if window.label() != "main" {
                return;
            }
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                tauri::async_runtime::spawn(commands::request_quit(window.app_handle().clone()));
            }
        })
        .on_page_load(|webview, payload| {
            use tauri::{Manager, webview::PageLoadEvent};
            if webview.label() != "main" || !matches!(payload.event(), PageLoadEvent::Started) {
                return;
            }
            let app = webview.app_handle().clone();
            tauri::async_runtime::spawn(async move {
                // On the first load the state may not exist yet (`setup`): there are no sessions
                // then.
                if let Some(state) = app.try_state::<state::AppState>() {
                    commands::reset_after_reload(&state).await;
                }
            });
        })
        .invoke_handler(tauri::generate_handler![
            commands::vault_state,
            commands::create_vault,
            commands::adopt_vault,
            commands::discard_adopted,
            picker::pick_path,
            commands::unlock,
            commands::lock,
            mfa::unlock_totp,
            mfa::totp_begin,
            mfa::totp_enable,
            mfa::totp_disable,
            hwkey::unlock_key,
            hwkey::unlock_recovery,
            hwkey::key_status,
            hwkey::key_add,
            hwkey::key_remove,
            hwkey::key_remove_cancel,
            hwkey::key_check,
            hwkey::recovery_begin,
            hwkey::recovery_confirm,
            hwkey::recovery_cancel,
            hwkey::recovery_reset_keys,
            commands::change_password,
            commands::get_doc,
            commands::list_trusted_keys,
            commands::remove_trusted_keys,
            commands::save_folder,
            commands::save_host,
            commands::delete_folder,
            commands::delete_host,
            commands::move_host,
            commands::move_folder,
            commands::place_host,
            commands::place_folder,
            commands::set_favorite,
            commands::save_settings,
            commands::save_snippet,
            commands::delete_snippet,
            commands::answer_quit,
            idle::user_activity,
            maintenance::set_backup_count,
            clipboard::read_clipboard_text,
            sessions::connect_ssh,
            ftp_sessions::connect_ftp,
            sessions::ssh_write,
            sessions::ssh_resize,
            sessions::ssh_ack,
            sessions::ssh_close,
            sessions::ssh_forwards,
            sessions::ssh_forward_start,
            attempt::cancel_connect,
            upload::sftp_home,
            upload::upload_start,
            upload::upload_chunk,
            upload::upload_finish,
            upload::upload_cancel,
            remote_files::remote_cwd,
            remote_files::remote_list,
            remote_files::remote_mkdir,
            remote_files::remote_rename,
            remote_files::remote_remove_scan,
            remote_files::scan_cancel,
            remote_files::remote_remove,
            download::download_prepare,
            download::download_start,
            download::download_cancel,
            maintenance::sync_status,
            maintenance::sync_set_folder,
            maintenance::sync_run,
            maintenance::sync_diff,
            sync_merge::sync_merge_plan,
            sync_merge::sync_merge,
            maintenance::list_backups,
            maintenance::restore_backup,
            old_copies::old_copies,
            old_copies::delete_old_copies,
            maintenance::backup_rescue,
            maintenance::rescue_backup,
            maintenance::get_diagnostics,
            maintenance::clear_diagnostics,
            maintenance::get_local_config,
            maintenance::set_log_sessions,
            maintenance::set_rdp_clipboard,
            maintenance::set_hardware_acceleration,
            maintenance::set_check_updates,
            maintenance::set_prerelease_updates,
            maintenance::set_language,
            maintenance::ui_language,
            maintenance::open_releases_page,
            updates::update_method,
            updates::update_download,
            updates::update_cancel,
            updates::update_install,
            maintenance::open_link,
            maintenance::resolve_link,
            maintenance::take_pending_link,
            transfer::export_default_path,
            transfer::export_hosts,
            transfer::import_preview,
            transfer::import_hosts,
            sessions::answer_trust,
            sessions::answer_ssh_prompt,
            rdp_sessions::connect_rdp,
            rdp_sessions::rdp_send,
            rdp_sessions::rdp_ack,
            rdp_sessions::rdp_close,
            vnc_sessions::connect_vnc,
            vnc_sessions::vnc_send,
            vnc_sessions::vnc_ack,
            vnc_sessions::vnc_close,
            rdp_sessions::rdp_clipboard_focus,
            keys::rdp_grab_keys,
        ])
        .build(tauri::generate_context!())
        .unwrap_or_else(|e| {
            startup_error(&e);
            std::process::exit(1)
        })
        .run(|app, event| {
            use tauri::{Manager, RunEvent};
            match event {
                // Cmd+Q and the Quit item of the application menu (macOS) quit through the same
                // question about open sessions as closing the window. `app.exit` after that
                // question comes with a code and passes.
                RunEvent::ExitRequested {
                    code: None, api, ..
                } if app.try_state::<state::AppState>().is_some() => {
                    api.prevent_exit();
                    tauri::async_runtime::spawn(commands::request_quit(app.clone()));
                }
                // macOS gives an ssh:// or rdp:// link as an event (Launch Services), not as an
                // argument: also the first one, which started the program.
                #[cfg(target_os = "macos")]
                RunEvent::Opened { urls } => {
                    use tauri::Emitter;
                    let link = link_in(urls.into_iter().map(String::from));
                    if let (Some(url), Some(state)) = (link, app.try_state::<state::AppState>()) {
                        *state.pending_link.lock().expect("pending") = Some(url);
                        present::show_main(app, None);
                        let _ = app.emit("open-link", ());
                    }
                }
                // A click on the Dock icon when the window is hidden in the tray.
                #[cfg(target_os = "macos")]
                RunEvent::Reopen {
                    has_visible_windows: false,
                    ..
                } => present::show_main(app, None),
                _ => {}
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> tauri::Url {
        tauri::Url::parse(s).unwrap()
    }

    #[test]
    fn app_pages() {
        let dev = url("http://localhost:1420");
        for ok in [
            "tauri://localhost",
            "tauri://localhost/index.html",
            "about:blank",
        ] {
            assert!(app_page(&url(ok), None), "{ok}");
        }
        for windows_only in [
            "http://tauri.localhost/",
            "http://tauri.localhost/assets/x.js",
        ] {
            assert_eq!(
                app_page(&url(windows_only), None),
                cfg!(windows),
                "{windows_only}"
            );
        }
        assert!(app_page(
            &url("http://localhost:1420/mock.html"),
            Some(&dev)
        ));
        for bad in [
            "file:///home/x/report.pdf",
            "https://example.com/",
            "http://localhost:1420/",
            "tauri://example.com/",
            "http://tauri.localhost.example.com/",
            "http://tauri.localhost:8080/",
            "https://tauri.localhost/",
            "tauri://localhost:1/",
            "about:srcdoc",
        ] {
            assert!(!app_page(&url(bad), None), "{bad}");
        }
        assert!(!app_page(&url("http://localhost:8080/"), Some(&dev)));
    }
}
