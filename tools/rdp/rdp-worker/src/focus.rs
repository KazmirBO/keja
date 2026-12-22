//! Whether the user is looking at the session: the condition for everything the server can do with
//! a security key of this computer.
//!
//! A server that got into the wrong hands could otherwise ask for a key operation while the user
//! works in another program, and the user would touch the key thinking of that program. The
//! application reports the focus of the view (`ToWorker::Focus`); without it a request is refused
//! and the user gets a notification that names the host.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use rdp_proto::FromWorker;

/// This long after the focus was lost requests still count as made in front of the user: the system
/// window of a key operation takes the focus, and the next operation of the same sign-in may come
/// before the focus is back.
const GRACE: Duration = Duration::from_secs(2);
/// After the user cancelled a key operation, further requests are refused for this long, so that
/// the server cannot open the window again and again.
const CANCEL_PAUSE: Duration = Duration::from_secs(5);
/// Shortest gap between two notifications of one kind: the server decides how often it asks.
const NOTICE_GAP: Duration = Duration::from_secs(10);

/// Notifications about the key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Notice {
    /// A request was refused, because the session has no focus.
    Refused,
    /// The key waits for a touch.
    Touch,
}

/// Why a request for the key is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    NoFocus,
    JustCancelled,
}

#[derive(Default)]
struct State {
    host: String,
    focused: bool,
    /// The end of the last moment that counts as focus.
    until: Option<Instant>,
    cancelled: Option<Instant>,
    refused_notice: Option<Instant>,
    touch_notice: Option<Instant>,
}

/// Shared by the thread that reads the commands of the application, the session loop and the
/// threads of the cards.
#[derive(Default)]
pub(crate) struct Focus(Mutex<State>);

impl Focus {
    fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The address of the host, for the notifications.
    pub(crate) fn set_host(&self, host: &str) {
        self.with(|s| host.clone_into(&mut s.host));
    }

    pub(crate) fn set(&self, focused: bool) {
        self.with(|s| {
            if s.focused && !focused {
                s.until = Some(Instant::now() + GRACE);
            }
            s.focused = focused;
        });
    }

    /// Whether the server may use the key now.
    pub(crate) fn check(&self) -> Result<(), Refusal> {
        self.check_at(Instant::now())
    }

    fn check_at(&self, now: Instant) -> Result<(), Refusal> {
        self.with(|s| {
            if s.cancelled.is_some_and(|at| now < at + CANCEL_PAUSE) {
                Err(Refusal::JustCancelled)
            } else if s.focused || s.until.is_some_and(|until| now < until) {
                Ok(())
            } else {
                Err(Refusal::NoFocus)
            }
        })
    }

    /// A key operation ended: its system window closes and gives the focus back.
    pub(crate) fn operation_ended(&self, cancelled: bool) {
        self.with(|s| {
            let now = Instant::now();
            s.until = Some(now + GRACE);
            if cancelled {
                s.cancelled = Some(now);
            }
        });
    }

    pub(crate) fn notify(&self, notice: Notice) {
        let host = self.with(|s| {
            let last = match notice {
                Notice::Refused => &mut s.refused_notice,
                Notice::Touch => &mut s.touch_notice,
            };
            if last.is_some_and(|at| at.elapsed() < NOTICE_GAP) {
                return None;
            }
            *last = Some(Instant::now());
            Some(s.host.clone())
        });
        let Some(host) = host else { return };
        crate::emit(&FromWorker::Notice {
            message: match notice {
                Notice::Refused => lang::tr!(
                    "{host} asked for your security key while its session was not active, so Keja refused. If you started this, click the remote desktop and repeat it.",
                    "{host} prosi o Twój klucz bezpieczeństwa, a jego sesja nie była aktywna, więc Keja odmówiła. Jeśli to Twoja operacja, kliknij zdalny pulpit i ją powtórz."
                ),
                Notice::Touch => lang::tr!(
                    "{host} waits for you to touch the security key. Touch it only if you started this on the remote desktop.",
                    "{host} czeka na dotknięcie klucza bezpieczeństwa. Dotknij go tylko wtedy, gdy ta operacja zaczęła się na zdalnym pulpicie z Twojej inicjatywy."
                ),
            },
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_needs_focus_with_a_short_grace_after_losing_it() {
        let focus = Focus::default();
        assert_eq!(focus.check(), Err(Refusal::NoFocus));
        // Losing a focus that was not there gives no grace.
        focus.set(false);
        assert_eq!(focus.check(), Err(Refusal::NoFocus));
        focus.set(true);
        assert_eq!(focus.check(), Ok(()));
        focus.set(false);
        let now = Instant::now();
        assert_eq!(focus.check_at(now), Ok(()));
        assert_eq!(focus.check_at(now + GRACE), Err(Refusal::NoFocus));
    }

    #[test]
    fn a_cancelled_operation_pauses_further_ones() {
        let focus = Focus::default();
        focus.set(true);
        focus.operation_ended(false);
        assert_eq!(focus.check(), Ok(()));
        focus.operation_ended(true);
        let now = Instant::now();
        assert_eq!(focus.check_at(now), Err(Refusal::JustCancelled));
        assert_eq!(focus.check_at(now + CANCEL_PAUSE), Ok(()));
    }

    #[test]
    fn notifications_of_one_kind_do_not_flood_the_user() {
        crate::EMITTED.with(|e| e.borrow_mut().clear());
        let focus = Focus::default();
        focus.set_host("dc01");
        for _ in 0..3 {
            focus.notify(Notice::Refused);
            focus.notify(Notice::Touch);
        }
        let sent = crate::EMITTED.with(|e| std::mem::take(&mut *e.borrow_mut()));
        assert_eq!(sent.len(), 2);
        assert!(sent.iter().all(|m| matches!(
            m,
            FromWorker::Notice { message } if message.starts_with("dc01 ")
        )));
    }
}
