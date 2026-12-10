//! Capturing all keys (system ones too: Win, Alt+Tab, Ctrl+Esc) for a remote desktop session, on
//! Windows with a low-level keyboard hook (`WH_KEYBOARD_LL`).
//!
//! This crate is an exception to the workspace ban on `unsafe` (`unsafe_code = "forbid"`):
//! installing the hook and reading the `KBDLLHOOKSTRUCT` structure require WinAPI calls. All the
//! `unsafe` sits in one thin module `win` (Windows only); the decisions are made by the pure,
//! platform-independent module `logic`, covered by tests that run on every platform.

mod logic;
#[cfg(windows)]
mod win;

use std::fmt;

/// Shortcut that releases the capture: a key plus the exact set of modifiers (left and right count
/// the same). Scancodes as in `app/ui/src/lib/scancodes.ts` (set 1, RDP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Combo {
    pub scancode: u8,
    pub extended: bool,
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub meta: bool,
}

/// Key event in the RDP encoding: a set 1 scancode and the extended key marker (E0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Key {
    pub scancode: u8,
    pub extended: bool,
    pub down: bool,
}

/// Reason why the capture stopped holding keys back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Released {
    /// The release shortcut was pressed.
    Combo,
    /// The window stopped being in the foreground.
    Foreground,
    /// Reserved: the hook was removed by the system. It is not emitted today, because WinAPI does
    /// not report the removal of a hook (the keys silently go back to the application window, and
    /// turning the mode on again installs the hook anew).
    HookLost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Key(Key),
    Released(Released),
}

/// Counters of the hook's work for diagnostics. They hold no key content.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Keyboard events that the system passed to the hook function.
    pub calls: u64,
    /// Events held back (they did not reach the system).
    pub swallowed: u64,
    /// Events let through to the system.
    pub passed: u64,
    /// Events without a scancode; the scancode was taken from the keyboard layout.
    pub no_scancode: u64,
    /// Events injected by software (e.g. by a program that shares the keyboard).
    pub injected: u64,
    /// Events that the system marked as an extended key.
    pub extended: u64,
}

/// Receiver of the events. It is called directly from the hook function, on the hook's own thread,
/// and the system silently removes a hook whose call takes too long (about 300 ms by default, 1 s
/// at most). So the implementation MUST be non-blocking: no I/O, no waiting for a lock and no long
/// computations; putting the event into a channel is enough. `stop()` must not be called from it
/// (it waits for the end of the hook thread, that is for itself); `stop()` is called after
/// `Event::Released` is received, from another context.
pub type Sink = Box<dyn Fn(Event) + Send + Sync + 'static>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// This platform does not allow taking over the system keys.
    Unsupported,
    /// The capture is already on.
    AlreadyActive,
    /// The system refused to install the hook (system error code).
    HookFailed(i32),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Unsupported => f.write_str(lang::pick(
                "Capturing system keys works only on Windows",
                "Przechwytywanie klawiszy systemowych działa tylko w Windows",
            )),
            Error::AlreadyActive => f.write_str(lang::pick(
                "Key capture is already on",
                "Przechwytywanie klawiszy jest już włączone",
            )),
            Error::HookFailed(code) => f.write_str(&lang::tr!(
                "Could not install the keyboard hook (system error code: {code})",
                "Nie udało się założyć haka klawiatury (kod błędu systemu: {code})"
            )),
        }
    }
}

impl std::error::Error for Error {}

/// Whether this platform can take over the system keys (Windows only).
pub fn supported() -> bool {
    cfg!(windows)
}

/// Turns the capture on for a window (`window` is the HWND handle as `isize`). It can be called
/// from any thread: the hook gets its own thread with a message loop, and the function returns once
/// the hook is installed. Modifiers pressed before `start` are not known (we track only what the
/// hook itself saw), so the release shortcut will work after they are pressed again.
pub fn start(window: isize, release: Option<Combo>, sink: Sink) -> Result<(), Error> {
    #[cfg(windows)]
    {
        win::start(window, release, sink)
    }
    #[cfg(not(windows))]
    {
        let _ = (window, release, sink);
        Err(Error::Unsupported)
    }
}

/// Turns the capture off; idempotent. Before returning it sends through `sink` the releases of the
/// keys that the hook passed on as pressed (without `Event::Released`); after it returns `sink` is
/// no longer called. Returns the counters of the removed hook (`None` when no hook was installed).
pub fn stop() -> Option<Stats> {
    #[cfg(windows)]
    {
        win::stop()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Whether the capture is active now, that is the hook exists and still holds keys back (after
/// `Event::Released` it returns false until the caller calls `stop()`).
pub fn active() -> bool {
    #[cfg(windows)]
    {
        win::active()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(windows))]
    #[test]
    fn unsupported_platform() {
        assert!(!supported());
        assert!(!active());
        assert_eq!(start(0, None, Box::new(|_| {})), Err(Error::Unsupported));
        stop();
        assert!(!active());
    }

    #[test]
    fn error_messages_name_the_cause() {
        assert!(Error::Unsupported.to_string().contains("Windows"));
        assert!(Error::HookFailed(5).to_string().contains('5'));
    }
}
