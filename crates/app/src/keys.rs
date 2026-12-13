//! Capturing system keys (Win, Alt+Tab etc.) by an RDP session.
//!
//! Linux: a keyboard grab through GDK on the main window, only on Wayland, where it inhibits the
//! compositor's shortcuts and is tied to the surface's focus. On X11 the grab stays active after
//! another window is clicked, and GDK does not report the loss of focus then, so text typed in
//! another program (e.g. a password) would go to the remote session; there the command returns
//! `system: false`. Windows: a low-level keyboard hook from the `keygrab` crate. Other platforms
//! cannot do this: the command then succeeds with `system: false`, and the frontend captures the
//! application's shortcuts anyway.
//!
//! The capture belongs to one session and ends together with it (`release_for`), and also on a file
//! lock and an interface reload (`release_all` in `close_all_sessions`), regardless of whether the
//! interface manages to turn it off.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State};
use uuid::Uuid;

use crate::state::AppState;

/// Release of the capture. It does not block: the platform does the actual work in the main thread.
pub type Release = Box<dyn FnOnce() + Send>;

/// The shortcut that releases the capture, as the frontend sends it (set 1 scancodes).
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct ReleaseCombo {
    scancode: u8,
    extended: bool,
    ctrl: bool,
    alt: bool,
    shift: bool,
    meta: bool,
}

impl ReleaseCombo {
    fn into_combo(self) -> keygrab::Combo {
        keygrab::Combo {
            scancode: self.scancode,
            extended: self.extended,
            ctrl: self.ctrl,
            alt: self.alt,
            shift: self.shift,
            meta: self.meta,
        }
    }
}

/// Result of enabling: whether the system keys were taken over.
#[derive(Debug, Serialize)]
pub struct GrabResult {
    pub system: bool,
}

struct Holder {
    session: Uuid,
    /// Number given at `set`: it allows releasing only one's own capture (`release_generation`).
    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    generation: u64,
    release: Release,
}

/// Who captures the keys (at most one session) and how to release that capture.
#[derive(Default)]
pub struct Grabs {
    /// Serializes enabling and disabling (the work in the main thread lasts between the steps).
    gate: tokio::sync::Mutex<()>,
    holder: Mutex<Option<Holder>>,
    /// Capture generation counter (grows with every `set`).
    #[cfg_attr(not(any(target_os = "linux", windows, test)), allow(dead_code))]
    next_generation: AtomicU64,
}

impl Grabs {
    /// Remembers the session's capture; the previous one (if any) is released first. Returns the
    /// generation number of this capture.
    #[cfg_attr(not(any(target_os = "linux", windows, test)), allow(dead_code))]
    pub fn set(&self, session: Uuid, release: Release) -> u64 {
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let old = self.holder.lock().expect("keys").replace(Holder {
            session,
            generation,
            release,
        });
        if let Some(old) = old {
            (old.release)();
        }
        generation
    }

    /// Releases the capture only when it still belongs to this session and has this generation. A
    /// late event of an old forwarding thread will not release a new capture of the same session.
    #[cfg(any(windows, test))]
    pub fn release_generation(&self, session: Uuid, generation: u64) -> bool {
        let mut guard = self.holder.lock().expect("keys");
        if guard
            .as_ref()
            .is_some_and(|h| h.session == session && h.generation == generation)
        {
            let holder = guard.take();
            drop(guard);
            if let Some(h) = holder {
                (h.release)();
            }
            return true;
        }
        false
    }

    /// Releases the capture if it belongs to this session. Returns whether anything was released.
    pub fn release_for(&self, session: Uuid) -> bool {
        let mut guard = self.holder.lock().expect("keys");
        if guard.as_ref().is_some_and(|h| h.session == session) {
            let holder = guard.take();
            drop(guard);
            if let Some(h) = holder {
                (h.release)();
            }
            return true;
        }
        false
    }

    /// Releases the capture regardless of the session. Returns whether anything was released.
    pub fn release_all(&self) -> bool {
        let holder = self.holder.lock().expect("keys").take();
        match holder {
            Some(h) => {
                (h.release)();
                true
            }
            None => false,
        }
    }
}

/// Name of the release reason in the `rdp-keys-released` event.
#[cfg(any(windows, test))]
fn reason_name(reason: keygrab::Released) -> &'static str {
    match reason {
        keygrab::Released::Combo => "combo",
        keygrab::Released::Foreground => "foreground",
        keygrab::Released::HookLost => "hook_lost",
    }
}

/// Forwards the hook's events: keys to `send_key`, and after `Released` calls `on_released` and
/// ends. The loop also ends when the event source ends (hook removed).
#[cfg(any(windows, test))]
fn forward_events(
    events: impl IntoIterator<Item = keygrab::Event>,
    mut send_key: impl FnMut(keygrab::Key),
    on_released: impl FnOnce(keygrab::Released),
) {
    for event in events {
        match event {
            keygrab::Event::Key(key) => send_key(key),
            keygrab::Event::Released(reason) => {
                on_released(reason);
                return;
            }
        }
    }
}

/// Payload of the `rdp-keys-released` event.
#[cfg(windows)]
#[derive(Serialize, Clone)]
struct ReleasedPayload {
    id: Uuid,
    reason: &'static str,
}

/// Linux: a keyboard grab through GDK. The capabilities must be exactly `KEYBOARD`: GDK on Wayland
/// inhibits the compositor's shortcuts only when the capabilities equal this value (any other
/// combination, e.g. with the pointer, gives no error but does not inhibit the shortcuts either).
#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use gtk::gdk::prelude::SeatExt;
    use gtk::gdk::{GrabStatus, SeatCapabilities};
    use gtk::glib::prelude::ObjectExt;
    use gtk::prelude::WidgetExt;
    use tauri::Manager;

    /// GDK window of the main window and the default input seat. Only in the main thread.
    fn seat_and_window(app: &AppHandle) -> Option<(gtk::gdk::Seat, gtk::gdk::Window)> {
        let window = app
            .get_webview_window("main")?
            .gtk_window()
            .ok()?
            .window()?;
        let seat = window.display().default_seat()?;
        Some((seat, window))
    }

    /// Whether the window runs on Wayland. Display type name as in `DisplayExtManual::backend` (gdk
    /// 0.19), but without a panic for an unknown backend.
    fn is_wayland(window: &gtk::gdk::Window) -> bool {
        window.display().type_().name() == "GdkWaylandDisplay"
    }

    fn grab(app: &AppHandle) -> bool {
        let Some((seat, window)) = seat_and_window(app) else {
            return false;
        };
        // X11: the grab would survive a focus change without the window knowing (see the module
        // description).
        if !is_wayland(&window) {
            return false;
        }
        seat.grab(&window, SeatCapabilities::KEYBOARD, true, None, None, None)
            == GrabStatus::Success
    }

    fn ungrab(app: &AppHandle) {
        if let Some((seat, _)) = seat_and_window(app) {
            seat.ungrab();
        }
    }

    /// Grabs the keyboard and registers the release. Returns `true` only for `GrabStatus::Success`.
    pub async fn engage(app: &AppHandle, session: Uuid, _release: Option<keygrab::Combo>) -> bool {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let a = app.clone();
        if app
            .run_on_main_thread(move || {
                let _ = tx.send(grab(&a));
            })
            .is_err()
        {
            return false;
        }
        if !rx.await.unwrap_or(false) {
            return false;
        }
        let a = app.clone();
        let release: Release = Box::new(move || {
            let b = a.clone();
            let _ = a.run_on_main_thread(move || ungrab(&b));
        });
        let _ = tauri::Manager::state::<AppState>(app)
            .keys
            .set(session, release);
        true
    }
}

/// Windows: the `WH_KEYBOARD_LL` hook from the `keygrab` crate, which keeps it in its own thread
/// with a message loop (a hook in the main thread can be removed silently by the system when the
/// interface stutters). The hook works only because `main.rs` turns off the registration of raw
/// keyboard input (`device_event_filter`): with it the system does not call the process's own hook
/// while the window is active. The stages go to the diagnostic log as `RDP: system keys: ...`,
/// without the keys themselves.
#[cfg(windows)]
mod platform {
    use super::*;
    use rdp::ToWorker;
    use tauri::{Emitter, Manager};

    pub async fn engage(app: &AppHandle, session: Uuid, release: Option<keygrab::Combo>) -> bool {
        let state = app.state::<AppState>();
        let Some(client) = state.rdp.lock().expect("rdp").get(&session).cloned() else {
            return false;
        };
        let Some(window) = app
            .get_webview_window("main")
            .and_then(|w| w.hwnd().ok())
            .map(|h| h.0 as isize)
        else {
            state.log("RDP: system keys: main window not found");
            return false;
        };
        // `sink` is called from the hook function: it only puts the event into the queue, without
        // blocking.
        let (events_tx, events_rx) = std::sync::mpsc::channel::<keygrab::Event>();
        let sink: keygrab::Sink = Box::new(move |e| {
            let _ = events_tx.send(e);
        });
        let (tx, rx) = tokio::sync::oneshot::channel();
        if app
            .run_on_main_thread(move || {
                let _ = tx.send(keygrab::start(window, release, sink));
            })
            .is_err()
        {
            return false;
        }
        match rx.await {
            Ok(Ok(())) => state.log("RDP: system keys: hook installed"),
            Ok(Err(e)) => {
                state.log(format!("RDP: system keys: {e}"));
                return false;
            }
            Err(_) => return false,
        }
        let a = app.clone();
        let release_fn: Release = Box::new(move || {
            let b = a.clone();
            let _ = a.run_on_main_thread(move || {
                // The counters tell a hook the system does not call (zero calls) from a hook that
                // lets events through to the system.
                if let Some(s) = keygrab::stop() {
                    b.state::<AppState>().log(format!(
                        "RDP: system keys: hook counters: calls {}, swallowed {}, passed {}, without scancode {}, injected {}",
                        s.calls, s.swallowed, s.passed, s.no_scancode, s.injected
                    ));
                }
            });
        });
        // The release must be registered before the loop forwarding the events starts.
        let generation = state.keys.set(session, release_fn);
        let app = app.clone();
        std::thread::spawn(move || {
            // The number of forwarded events goes to the log: zero at release means a hook that
            // released on the first key.
            let sent = std::cell::Cell::new(0u64);
            let released = std::cell::Cell::new(false);
            forward_events(
                events_rx,
                |k| {
                    sent.set(sent.get() + 1);
                    // Keys from the hook do not reach the window, so we report activity here.
                    app.state::<AppState>().touch_activity();
                    let _ = client.send(&ToWorker::Key {
                        scancode: k.scancode,
                        extended: k.extended,
                        down: k.down,
                    });
                },
                |reason| {
                    released.set(true);
                    app.state::<AppState>().log(format!(
                        "RDP: system keys: the hook released the capture (reason: {}), events passed: {}",
                        reason_name(reason),
                        sent.get()
                    ));
                    // The event only when the capture is still the same one (session and
                    // generation); one released from outside or replaced by a newer one reports no
                    // reason.
                    if app
                        .state::<AppState>()
                        .keys
                        .release_generation(session, generation)
                    {
                        let _ = app.emit(
                            "rdp-keys-released",
                            ReleasedPayload {
                                id: session,
                                reason: reason_name(reason),
                            },
                        );
                    }
                },
            );
            if !released.get() {
                app.state::<AppState>().log(format!(
                    "RDP: system keys: hook removed, events passed: {}",
                    sent.get()
                ));
            }
        });
        true
    }
}

/// Other platforms: no takeover of system keys.
#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    use super::*;

    pub async fn engage(
        _app: &AppHandle,
        _session: Uuid,
        _release: Option<keygrab::Combo>,
    ) -> bool {
        false
    }
}

/// Enables or disables the capture of system keys for an RDP session. Enabling releases the capture
/// of the previous session. `system` says whether the system keys were taken over.
#[tauri::command]
pub async fn rdp_grab_keys(
    app: AppHandle,
    state: State<'_, AppState>,
    id: Uuid,
    on: bool,
    release: Option<ReleaseCombo>,
) -> Result<GrabResult, String> {
    let _gate = state.keys.gate.lock().await;
    if !on {
        state.keys.release_for(id);
        return Ok(GrabResult { system: false });
    }
    if !state.rdp.lock().expect("rdp").contains_key(&id) {
        return Err(lang::pick("The session no longer exists.", "Sesja już nie istnieje.").into());
    }
    // Enabling again (e.g. with a changed shortcut) starts by releasing the previous one.
    state.keys.release_all();
    let system = platform::engage(&app, id, release.map(ReleaseCombo::into_combo)).await;
    // The session may have ended during enabling, and its cleanup could not release what was not
    // registered yet.
    if system && !state.rdp.lock().expect("rdp").contains_key(&id) {
        state.keys.release_for(id);
        return Ok(GrabResult { system: false });
    }
    Ok(GrabResult { system })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn counting() -> (Arc<AtomicUsize>, Release) {
        let n = Arc::new(AtomicUsize::new(0));
        let n2 = n.clone();
        (
            n,
            Box::new(move || {
                n2.fetch_add(1, Ordering::SeqCst);
            }),
        )
    }

    #[test]
    fn grab_belongs_to_one_session_and_is_released_once() {
        let grabs = Grabs::default();
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        assert!(!grabs.release_for(a) && !grabs.release_all());
        let (na, ra) = counting();
        grabs.set(a, ra);
        // Someone else's session does not release.
        assert!(!grabs.release_for(b));
        assert_eq!(na.load(Ordering::SeqCst), 0);
        // Enabling for another session releases the previous one first.
        let (nb, rb) = counting();
        grabs.set(b, rb);
        assert_eq!(na.load(Ordering::SeqCst), 1);
        assert!(grabs.release_for(b));
        assert!(!grabs.release_for(b), "the second time does not release");
        assert_eq!(nb.load(Ordering::SeqCst), 1);
        let (nc, rc) = counting();
        grabs.set(a, rc);
        assert!(grabs.release_all());
        assert!(!grabs.release_all());
        assert_eq!(nc.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn stale_generation_does_not_release_a_newer_grab_of_the_same_session() {
        let grabs = Grabs::default();
        let a = Uuid::new_v4();
        let (n1, r1) = counting();
        let g1 = grabs.set(a, r1);
        // Enabling the same session again releases the old one and gives a new generation.
        let (n2, r2) = counting();
        let g2 = grabs.set(a, r2);
        assert_ne!(g1, g2);
        assert_eq!(n1.load(Ordering::SeqCst), 1);
        // A late release from the old thread does nothing.
        assert!(!grabs.release_generation(a, g1));
        assert_eq!(n2.load(Ordering::SeqCst), 0);
        assert!(!grabs.release_generation(Uuid::new_v4(), g2));
        assert!(grabs.release_generation(a, g2));
        assert!(!grabs.release_generation(a, g2));
        assert_eq!(n2.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn frontend_combo_converts_to_keygrab_combo() {
        let c: ReleaseCombo = serde_json::from_str(
            r#"{"scancode":1,"extended":true,"ctrl":true,"alt":false,"shift":true,"meta":false}"#,
        )
        .unwrap();
        assert_eq!(
            c.into_combo(),
            keygrab::Combo {
                scancode: 1,
                extended: true,
                ctrl: true,
                alt: false,
                shift: true,
                meta: false,
            }
        );
        // `null` from the frontend is no shortcut; a scancode out of range is an error.
        assert!(
            serde_json::from_str::<Option<ReleaseCombo>>("null")
                .unwrap()
                .is_none()
        );
        assert!(
            serde_json::from_str::<ReleaseCombo>(
                r#"{"scancode":300,"extended":false,"ctrl":false,"alt":false,"shift":false,"meta":false}"#
            )
            .is_err()
        );
    }

    #[test]
    fn forwarding_sends_keys_and_stops_at_release() {
        use keygrab::{Event, Key, Released};
        let key = |scancode, down| Key {
            scancode,
            extended: false,
            down,
        };
        let events = vec![
            Event::Key(key(0x1e, true)),
            Event::Key(key(0x1e, false)),
            Event::Released(Released::Combo),
            // After the release nothing is forwarded anymore.
            Event::Key(key(0x30, true)),
        ];
        let mut sent = Vec::new();
        let mut reason = None;
        forward_events(events, |k| sent.push(k), |r| reason = Some(r));
        assert_eq!(sent, vec![key(0x1e, true), key(0x1e, false)]);
        assert_eq!(reason, Some(Released::Combo));
        // The end of the source without `Released` (hook removed from outside) does not call the
        // release.
        let mut called = false;
        forward_events(vec![Event::Key(key(1, true))], |_| {}, |_| called = true);
        assert!(!called);
        assert_eq!(reason_name(Released::Combo), "combo");
        assert_eq!(reason_name(Released::Foreground), "foreground");
        assert_eq!(reason_name(Released::HookLost), "hook_lost");
    }
}
