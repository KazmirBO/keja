//! System tray: three icon states (idle, active sessions, locked) and a short menu.

use std::time::Duration;

use tauri::image::Image;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager};

use crate::state::AppState;

const IDLE: &[u8] = include_bytes!("../icons/tray-idle.png");
const ACTIVE: &[u8] = include_bytes!("../icons/tray-active.png");
const LOCKED: &[u8] = include_bytes!("../icons/tray-locked.png");

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Idle,
    Active,
    Locked,
}

fn icon(kind: Kind) -> tauri::Result<Image<'static>> {
    Image::from_bytes(match kind {
        Kind::Idle => IDLE,
        Kind::Active => ACTIVE,
        Kind::Locked => LOCKED,
    })
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

/// Texts of the menu items in the current language: show the window, lock the file, quit.
fn labels() -> [&'static str; 3] {
    [
        lang::pick("Show window", "Pokaż okno"),
        lang::pick("Lock the file", "Zablokuj plik"),
        lang::pick("Quit", "Zakończ"),
    ]
}

fn tooltip(kind: Kind) -> &'static str {
    match kind {
        Kind::Locked => lang::pick("Keja: file locked", "Keja: plik zablokowany"),
        Kind::Active => lang::pick("Keja: active sessions", "Keja: aktywne sesje"),
        Kind::Idle => "Keja",
    }
}

pub fn setup(app: &AppHandle) -> tauri::Result<()> {
    let [show_text, lock_text, quit_text] = labels();
    let show = MenuItem::with_id(app, "show", show_text, true, None::<&str>)?;
    let lock = MenuItem::with_id(app, "lock", lock_text, true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", quit_text, true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &lock, &quit])?;
    let items = [show, lock, quit];
    TrayIconBuilder::with_id("main")
        .icon(icon(Kind::Locked)?)
        .tooltip("Keja")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show" => show_main(app),
            "lock" => {
                let app = app.clone();
                tauri::async_runtime::spawn(async move {
                    let state = app.state::<AppState>();
                    crate::commands::lock_all(&app, &state, "hosts file locked (tray)").await;
                });
            }
            "quit" => {
                let app = app.clone();
                tauri::async_runtime::spawn(crate::commands::request_quit(app));
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main(tray.app_handle());
            }
        })
        .build(app)?;

    // The icon state follows from the lock and the number of sessions; checked every second, the
    // icon changes only on a change. The same loop rewrites the menu texts and the tooltip when the
    // interface language changes.
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut last: Option<Kind> = None;
        let mut shown = lang::current();
        loop {
            let state = handle.state::<AppState>();
            let unlocked = state.inner.lock().await.is_some();
            let sessions = state.sessions.lock().expect("sessions").len()
                + state.rdp.lock().expect("rdp").len();
            let kind = if !unlocked {
                Kind::Locked
            } else if sessions > 0 {
                Kind::Active
            } else {
                Kind::Idle
            };
            let language = lang::current();
            if language != shown {
                for (item, text) in items.iter().zip(labels()) {
                    let _ = item.set_text(text);
                }
            }
            if last != Some(kind) || language != shown {
                if let Some(tray) = handle.tray_by_id("main") {
                    if last != Some(kind)
                        && let Ok(img) = icon(kind)
                    {
                        let _ = tray.set_icon(Some(img));
                    }
                    let _ = tray.set_tooltip(Some(tooltip(kind)));
                }
                last = Some(kind);
                shown = language;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    Ok(())
}
