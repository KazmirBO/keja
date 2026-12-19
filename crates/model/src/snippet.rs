//! Command snippets: named pieces of text that the user sends to one or several terminal sessions
//! at once. They live in the hosts file (and travel with it through synchronization), but they are
//! not secrets; like the command after login they must not be logged.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{Document, Id};

/// Longest name of a snippet, in characters.
pub const MAX_NAME: usize = 100;
/// Longest text of a snippet, in bytes.
pub const MAX_TEXT: usize = 64 * 1024;
/// Most snippets in one file.
pub const MAX_SNIPPETS: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snippet {
    pub id: Id,
    pub name: String,
    pub text: String,
    /// Press Enter after the text, so a one-line command runs right away.
    #[serde(default)]
    pub enter: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("{}", lang::tr!("the snippet name cannot be empty", "nazwa fragmentu nie może być pusta"))]
    EmptyName,
    #[error("{}", lang::tr!("the snippet name is longer than {} characters", "nazwa fragmentu jest dłuższa niż {} znaków", MAX_NAME))]
    LongName,
    #[error("{}", lang::tr!("the snippet text cannot be empty", "treść fragmentu nie może być pusta"))]
    EmptyText,
    #[error("{}", lang::tr!("the snippet text is longer than {} KiB", "treść fragmentu jest dłuższa niż {} KiB", MAX_TEXT / 1024))]
    LongText,
    #[error("{}", lang::tr!("the snippet name contains control characters", "nazwa fragmentu zawiera znaki sterujące"))]
    ControlInName,
    #[error("{}", lang::tr!("the snippet text contains a NUL character", "treść fragmentu zawiera znak NUL"))]
    NulInText,
    #[error("{}", lang::tr!("the file already holds {} snippets", "plik ma już {} fragmentów", MAX_SNIPPETS))]
    TooMany,
    #[error("{}", lang::tr!("there is no such snippet", "nie ma takiego fragmentu"))]
    NoSnippet,
}

/// Checks a snippet before it is saved. The text may hold any characters, control ones included
/// (a snippet can send an escape sequence or Ctrl+C), except NUL, which the shells do not take.
pub fn check(name: &str, text: &str) -> Result<(), Error> {
    if name.trim().is_empty() {
        return Err(Error::EmptyName);
    }
    if name.chars().count() > MAX_NAME {
        return Err(Error::LongName);
    }
    if name.chars().any(char::is_control) {
        return Err(Error::ControlInName);
    }
    if text.is_empty() {
        return Err(Error::EmptyText);
    }
    if text.len() > MAX_TEXT {
        return Err(Error::LongText);
    }
    if text.contains('\0') {
        return Err(Error::NulInText);
    }
    Ok(())
}

impl Document {
    /// Adds a snippet (`id` empty) or replaces the one with this identifier; returns its
    /// identifier. The name is trimmed, the text is kept exactly.
    pub fn save_snippet(
        &mut self,
        id: Option<Id>,
        name: &str,
        text: &str,
        enter: bool,
    ) -> Result<Id, Error> {
        check(name, text)?;
        let name = name.trim().to_owned();
        let text = text.to_owned();
        match id {
            Some(id) => {
                let s = self
                    .snippets
                    .iter_mut()
                    .find(|s| s.id == id)
                    .ok_or(Error::NoSnippet)?;
                s.name = name;
                s.text = text;
                s.enter = enter;
                Ok(id)
            }
            None => {
                if self.snippets.len() >= MAX_SNIPPETS {
                    return Err(Error::TooMany);
                }
                let id = Uuid::new_v4();
                self.snippets.push(Snippet {
                    id,
                    name,
                    text,
                    enter,
                });
                Ok(id)
            }
        }
    }

    /// Removes a snippet; a snippet that is no longer there is an error.
    pub fn remove_snippet(&mut self, id: Id) -> Result<(), Error> {
        let before = self.snippets.len();
        self.snippets.retain(|s| s.id != id);
        if self.snippets.len() == before {
            return Err(Error::NoSnippet);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snippets_are_added_changed_and_removed() {
        let mut doc = Document::default();
        let id = doc
            .save_snippet(None, "  uptime ", "uptime\n", true)
            .unwrap();
        assert_eq!(doc.snippets.len(), 1);
        assert_eq!(doc.snippets[0].name, "uptime");
        assert_eq!(doc.snippets[0].text, "uptime\n");
        assert!(doc.snippets[0].enter);

        assert_eq!(
            doc.save_snippet(Some(id), "load", "cat /proc/loadavg", false),
            Ok(id)
        );
        assert_eq!(doc.snippets[0].name, "load");
        assert!(!doc.snippets[0].enter);

        assert_eq!(
            doc.save_snippet(Some(Uuid::new_v4()), "x", "y", false),
            Err(Error::NoSnippet)
        );
        doc.remove_snippet(id).unwrap();
        assert!(doc.snippets.is_empty());
        assert_eq!(doc.remove_snippet(id), Err(Error::NoSnippet));
    }

    #[test]
    fn bad_snippets_are_refused() {
        assert_eq!(check(" ", "ls"), Err(Error::EmptyName));
        assert_eq!(check(&"n".repeat(MAX_NAME + 1), "ls"), Err(Error::LongName));
        assert_eq!(check("a\nb", "ls"), Err(Error::ControlInName));
        assert_eq!(check("ls", ""), Err(Error::EmptyText));
        assert_eq!(check("ls", "a\0b"), Err(Error::NulInText));
        assert_eq!(check("ls", &"x".repeat(MAX_TEXT + 1)), Err(Error::LongText));
        // Control characters in the text are allowed (Ctrl+C, escape sequences).
        assert_eq!(check("stop", "\u{3}"), Ok(()));
        assert_eq!(check(&"n".repeat(MAX_NAME), "ls"), Ok(()));
    }

    #[test]
    fn the_file_has_a_snippet_limit() {
        let mut doc = Document::default();
        for i in 0..MAX_SNIPPETS {
            doc.save_snippet(None, &format!("s{i}"), "ls", false)
                .unwrap();
        }
        assert_eq!(
            doc.save_snippet(None, "one more", "ls", false),
            Err(Error::TooMany)
        );
    }

    #[test]
    fn a_file_without_snippets_looks_as_before() {
        let doc = Document::default();
        let json = serde_json::to_value(&doc).unwrap();
        assert!(json.get("snippets").is_none());
        let back: Document = serde_json::from_value(json).unwrap();
        assert!(back.snippets.is_empty());
    }
}
