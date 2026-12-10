//! Language of the messages produced by the backend (errors, trust prompts, tray menu).
//!
//! The interface has its own dictionaries (`app/ui/src/lib/i18n`). Everything the backend sends as
//! ready text goes through this crate instead: a message is written once, in both languages, at the
//! place where it is produced, and [`tr!`] or [`pick`] chooses the variant for the current language.
//!
//! The language is one value for the whole process. English is the main language and the default;
//! the application switches it to match the interface. Messages are built at the moment an error is
//! formatted, so a change of language affects errors shown afterwards, not texts already delivered.

use std::cell::Cell;
use std::sync::atomic::{AtomicU8, Ordering};

/// Languages known to the program. English is the main one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Lang {
    #[default]
    En,
    Pl,
}

impl Lang {
    /// Code used in `config.json`, by the interface and on the worker command line.
    pub const fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Pl => "pl",
        }
    }

    /// Language for a code; `None` for anything the program does not know.
    pub fn from_code(code: &str) -> Option<Lang> {
        match code {
            "en" => Some(Lang::En),
            "pl" => Some(Lang::Pl),
            _ => None,
        }
    }
}

static GLOBAL: AtomicU8 = AtomicU8::new(Lang::En as u8);

thread_local! {
    static OVERRIDE: Cell<Option<Lang>> = const { Cell::new(None) };
}

/// Sets the language of the whole process.
pub fn set(lang: Lang) {
    GLOBAL.store(lang as u8, Ordering::Relaxed);
}

/// Language in effect on this thread: the override from [`with`] if there is one, otherwise the
/// language of the process.
pub fn current() -> Lang {
    if let Some(lang) = OVERRIDE.with(Cell::get) {
        return lang;
    }
    if GLOBAL.load(Ordering::Relaxed) == Lang::Pl as u8 {
        Lang::Pl
    } else {
        Lang::En
    }
}

/// Runs `f` with `lang` in effect on the current thread only and restores the previous state
/// afterwards, also on panic. Meant for tests, which run in parallel and must not change the
/// language of the process, and for producing one text in a chosen language.
pub fn with<T>(lang: Lang, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<Lang>);
    impl Drop for Restore {
        fn drop(&mut self) {
            OVERRIDE.with(|cell| cell.set(self.0));
        }
    }
    let _restore = Restore(OVERRIDE.with(|cell| cell.replace(Some(lang))));
    f()
}

/// Chooses between two fixed texts. For messages without parameters and for places that need
/// `&'static str`.
pub fn pick(en: &'static str, pl: &'static str) -> &'static str {
    match current() {
        Lang::En => en,
        Lang::Pl => pl,
    }
}

/// Formats a message in the current language: `tr!("cannot open {}", "nie można otworzyć {}", path)`.
///
/// The English text comes first. Both texts take the same arguments, with the syntax of `format!`
/// (positional, named, or captured from scope), and the compiler rejects a text that leaves an
/// explicit argument unused. Works inside `#[error("{}", tr!(...))]` of `thiserror`, where fields are
/// available as `.0` or by name.
#[macro_export]
macro_rules! tr {
    ($en:literal, $pl:literal $(, $($arg:tt)*)?) => {
        match $crate::current() {
            $crate::Lang::En => ::std::format!($en $(, $($arg)*)?),
            $crate::Lang::Pl => ::std::format!($pl $(, $($arg)*)?),
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn english_is_the_default_and_override_is_local_to_the_thread() {
        assert_eq!(current(), Lang::En);
        assert_eq!(pick("yes", "tak"), "yes");
        let inside = with(Lang::Pl, || {
            // Another thread does not see the override.
            let other = std::thread::spawn(current).join().expect("thread");
            (current(), pick("yes", "tak"), other)
        });
        assert_eq!(inside, (Lang::Pl, "tak", Lang::En));
        assert_eq!(current(), Lang::En);
    }

    #[test]
    fn override_nests_and_is_restored_after_panic() {
        with(Lang::Pl, || {
            assert_eq!(with(Lang::En, current), Lang::En);
            assert_eq!(current(), Lang::Pl);
        });
        let caught = std::panic::catch_unwind(|| with(Lang::Pl, || panic!("boom")));
        assert!(caught.is_err());
        assert_eq!(current(), Lang::En);
    }

    #[test]
    fn tr_formats_positional_named_and_captured_arguments() {
        let host = "db";
        assert_eq!(tr!("no arguments", "bez argumentów"), "no arguments");
        assert_eq!(tr!("{} of {}", "{} z {}", 2, 3), "2 of 3");
        assert_eq!(with(Lang::Pl, || tr!("{} of {}", "{} z {}", 2, 3)), "2 z 3");
        assert_eq!(
            with(Lang::Pl, || tr!(
                "host {host}: {n}",
                "host {host}, {n}",
                n = 7,
            )),
            "host db, 7"
        );
        // The order of arguments may differ between languages.
        assert_eq!(tr!("{1} before {0}", "{0} po {1}", "a", "b"), "b before a");
        assert_eq!(
            with(Lang::Pl, || tr!("{1} before {0}", "{0} po {1}", "a", "b")),
            "a po b"
        );
    }

    #[test]
    fn codes_round_trip() {
        for lang in [Lang::En, Lang::Pl] {
            assert_eq!(Lang::from_code(lang.code()), Some(lang));
        }
        assert_eq!(Lang::from_code("de"), None);
        assert_eq!(Lang::from_code("EN"), None);
        assert_eq!(Lang::default(), Lang::En);
    }
}
