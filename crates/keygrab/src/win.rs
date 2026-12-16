//! Thin WinAPI layer: installing and removing the `WH_KEYBOARD_LL` hook, the hook function, reading
//! the foreground window. The decisions are made by `logic`. This is the only module of the crate
//! with `unsafe`.
//!
//! The hook lives on its own thread with its own message loop. The system calls the hook function
//! on the thread that installed the hook, and silently removes the hook when the function does not
//! answer within the time limit (`LowLevelHooksTimeout`). On the main thread of the application
//! (the window and WebView2) a single stutter of the interface would be enough for that; the system
//! keys then go back to the system, and the window sends them to the session the ordinary way, so
//! they work on both sides at once. The hook thread does nothing besides receiving messages.
//!
//! The state is in one `static` behind a `Mutex`. The hook function takes it with `try_lock`, and
//! when the lock is taken (only `start` or `stop` holds it, for a moment) it lets the event through
//! to the system, so it never waits for anything. `stop` ends the hook thread and waits for it, and
//! only then removes the state, so after it returns `sink` will not be called any more.
//!
//! WinAPI does not report the removal of a hook by the system, so `Released::HookLost` is not
//! emitted. If it happened despite the separate thread, the keys go back to the application window
//! and the frontend sends them to the session the ordinary way; turning the mode on again (`start`
//! after `stop`) installs the hook anew.

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Mutex, PoisonError, TryLockError};
use std::thread::JoinHandle;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, MAPVK_VK_TO_VSC_EX, MapVirtualKeyW, VK_LCONTROL, VK_LMENU, VK_LSHIFT,
    VK_LWIN, VK_RCONTROL, VK_RMENU, VK_RSHIFT, VK_RWIN,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, GA_ROOT, GetAncestor, GetForegroundWindow, GetMessageW, HC_ACTION,
    KBDLLHOOKSTRUCT, LLKHF_INJECTED, MSG, PM_NOREMOVE, PeekMessageW, PostThreadMessageW,
    SetWindowsHookExW, UnhookWindowsHookEx, WH_KEYBOARD_LL, WM_QUIT, WM_USER,
};

use crate::logic::{Action, FLAG_EXTENDED, Logic, RawKey};
use crate::{Combo, Error, Event, Sink, Stats};

struct Hooked {
    logic: Logic,
    sink: Sink,
    /// Top-level window (the HWND as a number, so that the state is `Send`).
    window: isize,
    stats: Stats,
}

static STATE: Mutex<Option<Hooked>> = Mutex::new(None);
/// Hook handle (HHOOK); separate from `STATE`, so that `CallNextHookEx` does not need the lock.
static HOOK: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
/// Mirror of `Logic::capturing` for `active()`, read without the lock.
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// Hook thread: the identifier for `PostThreadMessageW` and the handle for waiting for its end.
/// This lock orders `start` and `stop`; the hook function does not touch it.
static THREAD: Mutex<Option<(u32, JoinHandle<()>)>> = Mutex::new(None);

pub fn active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

pub fn start(window: isize, release: Option<Combo>, sink: Sink) -> Result<(), Error> {
    let mut thread = THREAD.lock().unwrap_or_else(PoisonError::into_inner);
    if thread.is_some() {
        return Err(Error::AlreadyActive);
    }
    // SAFETY: GetAncestor accepts any HWND value and returns NULL for an invalid handle, it has no
    // requirements on memory.
    let root = unsafe { GetAncestor(window as HWND, GA_ROOT) };
    let window = if root.is_null() {
        window
    } else {
        root as isize
    };
    // The state must exist before the hook is installed, because the hook may fire right after it
    // is installed.
    let mut logic = Logic::new(release);
    mark_held_modifiers(&mut logic);
    *STATE.lock().unwrap_or_else(PoisonError::into_inner) = Some(Hooked {
        logic,
        sink,
        window,
        stats: Stats::default(),
    });
    let (ready_tx, ready_rx) = sync_channel(1);
    let started = match std::thread::Builder::new()
        .name("keygrab".into())
        .spawn(move || hook_thread(ready_tx))
    {
        // The thread reports the result of installing the hook; we wait for it so that an error
        // goes back to the caller.
        Ok(handle) => match ready_rx.recv() {
            Ok(Ok(id)) => Ok((id, handle)),
            Ok(Err(e)) => {
                let _ = handle.join();
                Err(e)
            }
            Err(_) => {
                let _ = handle.join();
                Err(Error::HookFailed(0))
            }
        },
        Err(e) => Err(Error::HookFailed(e.raw_os_error().unwrap_or(0))),
    };
    match started {
        Ok(running) => {
            *thread = Some(running);
            ACTIVE.store(true, Ordering::Release);
            Ok(())
        }
        Err(e) => {
            clear_state();
            Err(e)
        }
    }
}

/// Modifiers that the system sees as pressed at the start of the capture, with their scancodes as
/// `Logic` knows them.
fn mark_held_modifiers(logic: &mut Logic) {
    let modifiers = [
        (VK_LCONTROL, 0x1D, false),
        (VK_RCONTROL, 0x1D, true),
        (VK_LSHIFT, 0x2A, false),
        (VK_RSHIFT, 0x36, false),
        (VK_LMENU, 0x38, false),
        (VK_RMENU, 0x38, true),
        (VK_LWIN, 0x5B, true),
        (VK_RWIN, 0x5C, true),
    ];
    for (vk, sc, ext) in modifiers {
        // SAFETY: GetAsyncKeyState takes a virtual key code by value and has no requirements on
        // memory.
        let state = unsafe { GetAsyncKeyState(i32::from(vk)) };
        // The most significant bit: the key is down now.
        if state < 0 {
            logic.held_by_system(sc, ext);
        }
    }
}

pub fn stop() -> Option<Stats> {
    let mut thread = THREAD.lock().unwrap_or_else(PoisonError::into_inner);
    ACTIVE.store(false, Ordering::Release);
    if let Some((id, handle)) = thread.take() {
        // A thread that has already ended (an error of the message loop) gets no message: its
        // identifier may have passed to another thread.
        // SAFETY: PostThreadMessageW has no requirements on memory; the message queue of the thread
        // exists, because the thread creates it before reporting that it is ready.
        if handle.is_finished() || unsafe { PostThreadMessageW(id, WM_QUIT, 0, 0) } != 0 {
            // The thread removes the hook itself on leaving the loop; the wait ends after at most
            // one hook call in progress.
            let _ = handle.join();
        }
        // The message did not arrive (a full queue): the thread stays, and we remove the hook
        // below.
    }
    unhook();
    drop(thread);
    clear_state()
}

/// Removes the hook if it still exists.
fn unhook() {
    let hook = HOOK.swap(null_mut(), Ordering::AcqRel);
    if !hook.is_null() {
        // SAFETY: `hook` is the handle returned by SetWindowsHookExW and taken out of `HOOK`
        // exactly once (swap), so we do not remove it twice. When the system removed the hook
        // itself, the function returns an error, which we deliberately ignore here (stop is to be
        // idempotent).
        let _ = unsafe { UnhookWindowsHookEx(hook) };
    }
}

/// Removes the state and returns its counters; the receiver is dropped outside the lock. The keys
/// that the hook passed on as pressed first get their releases through `sink`
/// (`Logic::release_keys`): without that a stop from outside (the canvas losing focus, a modal
/// window, another session) left them pressed in the remote session. The hook is already removed,
/// so `sink` is not called here from the hook function.
fn clear_state() -> Option<Stats> {
    let taken = STATE.lock().unwrap_or_else(PoisonError::into_inner).take();
    taken.map(|mut hooked| {
        let Hooked { logic, sink, .. } = &mut hooked;
        // A panic in the receiver must not interrupt the stop.
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let mut emit = |e: Event| sink(e);
            logic.release_keys(&mut emit);
        }));
        hooked.stats
    })
}

/// Hook thread: installs the hook, reports the result through `ready` and receives messages until
/// `WM_QUIT`. The system calls `hook_proc` from inside `GetMessageW`, so the loop does not have to
/// dispatch anything.
fn hook_thread(ready: SyncSender<Result<u32, Error>>) {
    let mut msg = MSG::default();
    // SAFETY: `msg` is a valid, exclusive MSG structure. The call removes nothing from the queue;
    // it makes the system create the message queue of the thread before readiness is reported
    // (without it PostThreadMessageW from `stop` would fail).
    unsafe { PeekMessageW(&mut msg, null_mut(), WM_USER, WM_USER, PM_NOREMOVE) };
    // SAFETY: NULL as the module name means the executable of the process; the function reads no
    // memory of the caller and does not change the reference counts of the module.
    let module = unsafe { GetModuleHandleW(null()) };
    // SAFETY: `hook_proc` has the HOOKPROC signature (`extern "system"`, three arguments, LRESULT)
    // and lives for the whole run of the process; `module` is the handle of the process module, and
    // for a WH_KEYBOARD_LL hook the thread parameter must be 0 (a global hook, called on this
    // thread).
    let hook = unsafe { SetWindowsHookExW(WH_KEYBOARD_LL, Some(hook_proc), module, 0) };
    if hook.is_null() {
        let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let _ = ready.send(Err(Error::HookFailed(code)));
        return;
    }
    HOOK.store(hook, Ordering::Release);
    // SAFETY: a function without arguments and without requirements.
    let id = unsafe { GetCurrentThreadId() };
    if ready.send(Ok(id)).is_ok() {
        // SAFETY: `msg` is a valid, exclusive MSG structure; NULL as the window means all messages
        // of the thread. A result of 0 is WM_QUIT, and -1 an error: both end the loop.
        while unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) } > 0 {}
    }
    unhook();
}

/// Hook function. It must return immediately: no blocking, no allocation, no waiting for a lock.
unsafe extern "system" fn hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // With `code < 0` the system requires passing the event on without processing.
    // SAFETY: for `code == HC_ACTION` the system passes in `lparam` a pointer to a valid
    // KBDLLHOOKSTRUCT structure (the call of `handle` meets its requirement); the condition rejects
    // NULL.
    if code == HC_ACTION as i32 && lparam != 0 && unsafe { handle(lparam) } {
        return 1;
    }
    // SAFETY: the arguments are exactly the ones we got from the system; the hook handle may be
    // NULL (after `stop`), and the documentation says that CallNextHookEx ignores it.
    unsafe { CallNextHookEx(HOOK.load(Ordering::Acquire), code, wparam, lparam) }
}

/// Returns true when the event is to be held back.
///
/// # Safety
/// `lparam` must be a pointer to a valid `KBDLLHOOKSTRUCT` structure that lives for the duration of
/// the call.
unsafe fn handle(lparam: LPARAM) -> bool {
    // SAFETY: the requirement is taken over from the caller (see `# Safety`); we copy the fields
    // out of the structure and do not keep a reference any longer.
    let info = unsafe { &*(lparam as *const KBDLLHOOKSTRUCT) };
    let mut raw = RawKey {
        vk: info.vkCode,
        scancode: info.scanCode,
        flags: info.flags,
    };
    let mut guard = match STATE.try_lock() {
        Ok(g) => g,
        Err(TryLockError::Poisoned(p)) => p.into_inner(),
        // `start` or `stop` is in progress right now: we do not wait.
        Err(TryLockError::WouldBlock) => return false,
    };
    let Some(hooked) = guard.as_mut() else {
        return false;
    };
    if !hooked.logic.capturing() {
        return false;
    }
    hooked.stats.calls += 1;
    if raw.flags & LLKHF_INJECTED != 0 {
        hooked.stats.injected += 1;
    }
    if raw.flags & FLAG_EXTENDED != 0 {
        hooked.stats.extended += 1;
    }
    if raw.scancode == 0 {
        // An event injected with the virtual code alone: we take the scancode from the keyboard
        // layout, otherwise the key would go to the system instead of the session.
        hooked.stats.no_scancode += 1;
        // SAFETY: MapVirtualKeyW accepts any numbers and has no requirements on memory.
        raw = raw.with_mapped_scancode(unsafe { MapVirtualKeyW(raw.vk, MAPVK_VK_TO_VSC_EX) });
    }
    // SAFETY: GetForegroundWindow has no arguments or requirements; we compare the result only as a
    // number (the window may have disappeared, but we do not dereference the handle).
    let foreground = unsafe { GetForegroundWindow() } as isize == hooked.window;
    let Hooked {
        logic, sink, stats, ..
    } = hooked;
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let mut emit = |e: Event| sink(e);
        logic.handle(raw, foreground, &mut emit)
    }));
    let action = match outcome {
        Ok(a) => a,
        Err(_) => {
            // A panic in the receiver must not cross the `extern "system"` boundary.
            logic.disarm();
            Action::Pass
        }
    };
    if !logic.capturing() {
        ACTIVE.store(false, Ordering::Release);
    }
    match action {
        Action::Swallow => stats.swallowed += 1,
        Action::Pass => stats.passed += 1,
    }
    action == Action::Swallow
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::channel;
    use std::time::Duration;

    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, SendInput,
        VK_F13,
    };

    use super::*;
    use crate::Key;

    /// Scancode of the F13 key (set 1): nothing reacts to it on the test machine.
    const F13: u8 = 0x64;

    /// Injects one key event. Returns false when the system did not accept it (a session without an
    /// interactive desktop).
    fn inject(vk: u16, scan: u16, flags: u32) -> bool {
        let input = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: scan,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        // SAFETY: the pointer points to one valid INPUT structure, and the size is its size.
        unsafe { SendInput(1, &input, size_of::<INPUT>() as i32) == 1 }
    }

    /// Prints the result straight to stderr, bypassing the capture of test output: "ok" alone does
    /// not show whether the hook was checked or the test skipped itself.
    fn report(text: &str) {
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), "keygrab: {text}");
    }

    /// The hook on a real system: injected keys are to be held back and reach the receiver, also
    /// those without a scancode (the virtual code alone).
    #[test]
    fn injected_keys_are_swallowed_and_forwarded() {
        let (tx, rx) = channel();
        // The window in the foreground at the moment of the test; without any window there is NULL
        // on both sides of the comparison.
        // SAFETY: a function without arguments and without requirements.
        let window = unsafe { GetForegroundWindow() } as isize;
        start(
            window,
            None,
            Box::new(move |e| {
                let _ = tx.send(e);
            }),
        )
        .expect("keyboard hook");
        if !inject(0, u16::from(F13), KEYEVENTF_SCANCODE) {
            stop();
            report("hook test skipped: the system did not accept the injected key");
            return;
        }
        let wait = Duration::from_secs(5);
        let key = |down| {
            Some(Event::Key(Key {
                scancode: F13,
                extended: false,
                down,
            }))
        };
        assert_eq!(rx.recv_timeout(wait).ok(), key(true));
        assert!(inject(
            0,
            u16::from(F13),
            KEYEVENTF_SCANCODE | KEYEVENTF_KEYUP
        ));
        assert_eq!(rx.recv_timeout(wait).ok(), key(false));
        // The virtual code alone, without a scancode.
        assert!(inject(VK_F13, 0, 0));
        assert_eq!(rx.recv_timeout(wait).ok(), key(true));
        assert!(inject(VK_F13, 0, KEYEVENTF_KEYUP));
        assert_eq!(rx.recv_timeout(wait).ok(), key(false));
        let stats = stop().expect("hook counters");
        assert!(stats.calls >= 4, "{stats:?}");
        assert!(stats.swallowed >= 4, "{stats:?}");
        assert!(stats.injected >= 4, "{stats:?}");
        report(&format!("hook checked on a real system: {stats:?}"));

        // Right Shift: the system marks it as an extended key, and it is to reach the session
        // without that marker. A separate installation of the hook, so that the counters concern
        // only this key.
        let (tx, rx) = channel();
        start(
            window,
            None,
            Box::new(move |e| {
                let _ = tx.send(e);
            }),
        )
        .expect("keyboard hook");
        let shift = |down| {
            Some(Event::Key(Key {
                scancode: 0x36,
                extended: false,
                down,
            }))
        };
        assert!(inject(0, 0x36, KEYEVENTF_SCANCODE));
        assert_eq!(rx.recv_timeout(wait).ok(), shift(true));
        assert!(inject(0, 0x36, KEYEVENTF_SCANCODE | KEYEVENTF_KEYUP));
        assert_eq!(rx.recv_timeout(wait).ok(), shift(false));
        let stats = stop().expect("hook counters");
        report(&format!("right Shift on a real system: {stats:?}"));
    }
}
