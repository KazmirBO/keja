//! Bringing the program window to the front: the tray menu, another launch, a clicked `ssh://` link
//! and the question about quitting.
//!
//! On Wayland a program cannot raise its window by itself. The compositor allows it only with an
//! activation token, which it gives to the program the user has just clicked. KWin refuses other
//! requests and highlights the entry on the task bar instead. Another launch gets such a token from
//! the launcher, but the single instance plugin passes only arguments to the running program, so the
//! token travels as one of them (`pass_activation_token`). The tray menu gives no token (the
//! appindicator library does not support it), so there the window may stay behind others.

use tauri::{AppHandle, Manager};

/// Argument with the activation token, added by the program itself.
const TOKEN_ARG: &str = "--activation-token=";
#[cfg(target_os = "linux")]
const TOKEN_ENV: &str = "XDG_ACTIVATION_TOKEN";
/// Tokens are short (KWin: a UUID); anything longer is not one.
const TOKEN_MAX: usize = 256;

fn valid(token: &str) -> bool {
    !token.is_empty() && token.len() <= TOKEN_MAX && token.bytes().all(|b| b.is_ascii_graphic())
}

/// Activation token from the arguments of another launch.
pub fn token_in(args: &[String]) -> Option<&str> {
    args.iter()
        .find_map(|a| a.strip_prefix(TOKEN_ARG))
        .filter(|t| valid(t))
}

/// Starts the program anew with the activation token among the arguments, because the single instance
/// plugin passes on the arguments of the process and nothing else. The token serves once, so other
/// programs seeing it in the process list gain nothing. Returns when there is no token, when it is
/// already an argument, or when the start failed (then only the raising of the window is lost).
#[cfg(target_os = "linux")]
pub fn pass_activation_token() {
    use std::os::unix::process::CommandExt;
    let Some(token) = std::env::var(TOKEN_ENV).ok().filter(|t| valid(t)) else {
        return;
    };
    let mut args = std::env::args_os();
    let name = args.next().unwrap_or_else(|| "keja".into());
    let rest: Vec<_> = args.collect();
    if rest
        .iter()
        .any(|a| a.to_string_lossy().starts_with(TOKEN_ARG))
    {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    // `exec` keeps the process and its environment and returns only on failure.
    let _ = std::process::Command::new(exe)
        .arg0(name)
        .args(rest)
        .arg(format!("{TOKEN_ARG}{token}"))
        .exec();
}

/// Shows the program window and asks the system to raise it, with the activation token when there is
/// one.
pub fn show_main(app: &AppHandle, token: Option<&str>) {
    let Some(w) = app.get_webview_window("main") else {
        return;
    };
    let _ = w.show();
    let _ = w.unminimize();
    #[cfg(target_os = "linux")]
    if let Some(token) = token {
        use gtk::prelude::GtkWindowExt;
        let (token, window) = (token.to_owned(), w.clone());
        // GTK only on the main thread. GDK uses the identifier for the next request to raise the
        // window, so both go together.
        let _ = app.run_on_main_thread(move || {
            if let Ok(gtk) = window.gtk_window() {
                gtk.set_startup_id(&token);
                gtk.present();
            }
        });
        return;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = token;
    let _ = w.set_focus();
}

/// The question about quitting waits in the program window, and the next "Quit" in the tray closes the
/// program without asking. When the system did not raise the window, a notification says so.
#[cfg(target_os = "linux")]
pub async fn notify_quit_question(app: &AppHandle) {
    // Time for the window to get focus.
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    let focused = app
        .get_webview_window("main")
        .is_some_and(|w| w.is_focused().unwrap_or(false));
    if !focused {
        let _ = notify(lang::pick(
            "Sessions are open. Confirm quitting in the program window; choosing Quit again closes them without asking.",
            "Są otwarte sesje. Potwierdź zakończenie w oknie programu; ponowne Zakończ zamknie je bez pytania.",
        ))
        .await;
    }
}

/// Notification of the desktop (org.freedesktop.Notifications).
#[cfg(target_os = "linux")]
async fn notify(text: &str) -> zbus::Result<()> {
    let hints = std::collections::HashMap::<&str, zbus::zvariant::Value>::new();
    zbus::Connection::session()
        .await?
        .call_method(
            Some("org.freedesktop.Notifications"),
            "/org/freedesktop/Notifications",
            Some("org.freedesktop.Notifications"),
            "Notify",
            // Program, replaced notification, icon, title, text, actions, hints, time (system default).
            &(
                "Keja",
                0u32,
                "keja",
                "Keja",
                text,
                Vec::<&str>::new(),
                hints,
                -1i32,
            ),
        )
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn token_comes_from_the_argument_of_another_launch() {
        let a = args(&["keja", "ssh://10.0.0.1", "--activation-token=3f1c-77"]);
        assert_eq!(token_in(&a), Some("3f1c-77"));
        assert_eq!(token_in(&args(&["keja", "ssh://10.0.0.1"])), None);
    }

    #[test]
    fn malformed_token_is_ignored() {
        assert_eq!(token_in(&args(&["keja", "--activation-token="])), None);
        assert_eq!(token_in(&args(&["keja", "--activation-token=a b"])), None);
        let long = format!("--activation-token={}", "a".repeat(TOKEN_MAX + 1));
        assert_eq!(token_in(&args(&["keja", &long])), None);
    }

    /// GNOME looks for the launcher of a window by its identifier (on Wayland the program name,
    /// `keja`), and the packages install `Keja.desktop`: without this line the window has a generic
    /// icon and stands apart from the pinned launcher.
    #[test]
    fn launcher_names_the_window_class() {
        let entry = include_str!("../../../packaging/desktop.hbs");
        assert!(entry.lines().any(|l| l == "StartupWMClass={{exec}}"));
    }
}
