//! A limit for the log entries that the server can cause as often as it likes. The diagnostic log
//! of the application keeps a fixed number of entries, so without a limit a server could push out
//! everything written before. The count starts anew after `WINDOW`: a session may last for days,
//! and its later key operations have to be visible as well.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(10 * 60);

#[derive(Debug)]
pub(crate) struct LogCap {
    /// What the entries start with.
    prefix: &'static str,
    /// Entries in one window.
    limit: u32,
    /// The start of the window and the number of entries in it.
    state: Mutex<(Option<Instant>, u32)>,
}

impl LogCap {
    pub(crate) const fn new(prefix: &'static str, limit: u32) -> Self {
        Self {
            prefix,
            limit,
            state: Mutex::new((None, 0)),
        }
    }

    pub(crate) fn log(&self, message: impl AsRef<str>) {
        if let Some(entry) = self.entry_at(Instant::now(), message.as_ref()) {
            crate::log(entry);
        }
    }

    /// The entry to write; the first one over the limit only says that more of them are skipped.
    fn entry_at(&self, now: Instant, message: &str) -> Option<String> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (start, count) = &mut *state;
        if start.is_none_or(|at| now.saturating_duration_since(at) >= WINDOW) {
            *start = Some(now);
            *count = 0;
        }
        *count = count.saturating_add(1);
        let prefix = self.prefix;
        if *count <= self.limit {
            Some(format!("{prefix}: {message}"))
        } else if *count == self.limit + 1 {
            Some(format!(
                "{prefix}: too many entries, further ones are skipped for a few minutes"
            ))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_over_the_limit_are_skipped_until_the_next_window() {
        let cap = LogCap::new("cards", 2);
        let now = Instant::now();
        assert_eq!(cap.entry_at(now, "a").as_deref(), Some("cards: a"));
        assert_eq!(cap.entry_at(now, "b").as_deref(), Some("cards: b"));
        assert_eq!(
            cap.entry_at(now, "c").as_deref(),
            Some("cards: too many entries, further ones are skipped for a few minutes")
        );
        assert_eq!(cap.entry_at(now + WINDOW / 2, "d"), None);
        assert_eq!(cap.entry_at(now + WINDOW, "e").as_deref(), Some("cards: e"));
    }
}
