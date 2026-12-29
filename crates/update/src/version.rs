//! Version numbers of the releases, in the same order as in `updateCheck.ts`.

use std::cmp::Ordering;
use std::fmt;

/// `1.2.3` or `1.2.3-rc1`. Holds only digits, letters, dots and hyphens, so it is safe in an address
/// and in a file name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    core: [u32; 3],
    pre: Vec<String>,
}

impl Version {
    /// Without a leading `v` and build metadata: the interface removes the first and the releases do
    /// not have the second.
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() > 40 {
            return None;
        }
        let (core, pre) = match text.split_once('-') {
            Some((c, p)) => (c, p.split('.').map(str::to_owned).collect::<Vec<_>>()),
            None => (text, Vec::new()),
        };
        let word =
            |p: &String| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !pre.iter().all(word) {
            return None;
        }
        let mut parts = core.split('.').map(number);
        let core = [parts.next()??, parts.next()??, parts.next()??];
        parts.next().is_none().then_some(Self { core, pre })
    }
}

/// A number written the only way (no sign, no leading zeros), so `Display` gives the same text back.
fn number(text: &str) -> Option<u32> {
    let n: u32 = text.parse().ok()?;
    (n.to_string() == text).then_some(n)
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c] = self.core;
        write!(f, "{a}.{b}.{c}")?;
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre.join("."))?;
        }
        Ok(())
    }
}

/// A part like `rc10` as its text and number.
fn text_number(part: &str) -> Option<(&str, u32)> {
    let text = part.trim_end_matches(|c: char| c.is_ascii_digit());
    if text.is_empty() {
        return None;
    }
    Some((text, part[text.len()..].parse().ok()?))
}

fn compare_parts(a: &str, b: &str) -> Ordering {
    match (a.parse::<u32>(), b.parse::<u32>()) {
        (Ok(x), Ok(y)) => return x.cmp(&y),
        (Ok(_), Err(_)) => return Ordering::Less,
        (Err(_), Ok(_)) => return Ordering::Greater,
        _ => {}
    }
    // The tags have the form `rc10`, not `rc.10`, and as text `rc10` would be older than `rc9`.
    match (text_number(a), text_number(b)) {
        (Some((x, n)), Some((y, m))) if x == y && n != m => n.cmp(&m),
        _ => a.cmp(b),
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.core.cmp(&other.core).then_with(|| {
            // A pre-release is older than the release with the same number.
            match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self
                    .pre
                    .iter()
                    .zip(&other.pre)
                    .map(|(a, b)| compare_parts(a, b))
                    .find(|o| o.is_ne())
                    .unwrap_or_else(|| self.pre.len().cmp(&other.pre.len())),
            }
        })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    #[test]
    fn order_of_the_releases() {
        let sorted = [
            "0.2.1",
            "0.2.2-alpha",
            "0.2.2-rc",
            "0.2.2-rc1",
            "0.2.2-rc2",
            "0.2.2-rc9",
            "0.2.2-rc10",
            "0.2.2-rc10.1",
            "0.2.2",
            "0.2.10",
            "0.10.0",
            "1.0.0",
        ];
        for (i, a) in sorted.iter().enumerate() {
            for (j, b) in sorted.iter().enumerate() {
                assert_eq!(v(a).cmp(&v(b)), i.cmp(&j), "{a} {b}");
            }
        }
    }

    #[test]
    fn only_plain_versions() {
        for text in ["0.2.2", "0.2.2-rc14", "10.0.1-beta.2"] {
            assert_eq!(v(text).to_string(), text);
        }
        for text in [
            "",
            "1.2",
            "1.2.3.4",
            "v1.2.3",
            "01.2.3",
            "+1.2.3",
            "1.2.3-",
            "1.2.3-a/b",
            "1.2.3-..",
            "1.2.3-rc1?x",
            "1.2.3 ",
            "1.2.3-rc1\n",
        ] {
            assert!(Version::parse(text).is_none(), "{text:?}");
        }
    }
}
