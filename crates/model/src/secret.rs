//! Text that must not stay in memory: a password or a private key.

use std::fmt;
use std::ops::Deref;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A text overwritten in memory when it is dropped and hidden in `Debug`. It is written to the file
/// as a plain string. The copies made on the way (reading JSON, the interface) are not covered.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Zeroize for Secret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Secret {}

impl Deref for Secret {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl From<Secret> for Zeroizing<String> {
    fn from(mut secret: Secret) -> Self {
        Zeroizing::new(std::mem::take(&mut secret.0))
    }
}

impl From<String> for Secret {
    fn from(text: String) -> Self {
        Self(text)
    }
}

impl From<&str> for Secret {
    fn from(text: &str) -> Self {
        Self(text.to_owned())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_plain_in_the_file_and_hidden_in_debug() {
        let s = Secret::from("plain");
        assert_eq!(serde_json::to_string(&s).unwrap(), r#""plain""#);
        assert_eq!(serde_json::from_str::<Secret>(r#""plain""#).unwrap(), s);
        assert_eq!(format!("{s:?}"), "***");
        let mut gone = s.clone();
        gone.zeroize();
        assert!(gone.is_empty());
        assert_eq!(&*s, "plain");
    }
}
