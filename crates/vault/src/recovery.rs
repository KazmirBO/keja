//! Recovery code: a random secret written down on paper that opens a file in place of a security
//! key. The master password is still needed.
//!
//! The code has 128 random bits and a 12-bit checksum, written as 28 characters in seven groups.
//! The alphabet is Crockford's base32, which leaves out the letters that look like digits; when
//! reading, those letters are taken for the digits. The checksum tells a typo from a code of
//! another file.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Result, random};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Random bytes in the code.
pub(crate) const SECRET_LEN: usize = 16;
/// Characters of the code without the separators: 128 bits and 12 bits of the checksum.
const CHARS: usize = 28;
/// Characters in one group.
const GROUP: usize = 4;
const CHECK_BITS: u32 = 12;

/// Recovery code. Deliberately without `Debug`, so that it cannot get into a log.
pub struct RecoveryCode(Zeroizing<[u8; SECRET_LEN]>);

fn checksum(secret: &[u8; SECRET_LEN]) -> u16 {
    let mut hash = Sha256::new();
    hash.update(b"mrm-recovery-check-v1");
    hash.update(secret);
    let digest = hash.finalize();
    u16::from_be_bytes([digest[0], digest[1]]) >> (16 - CHECK_BITS)
}

/// Value of one character, with the look-alikes taken for digits.
fn value(c: char) -> Option<u8> {
    let c = match c.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        c => c,
    };
    ALPHABET
        .iter()
        .position(|&a| char::from(a) == c)
        .map(|i| i as u8)
}

fn is_separator(c: char) -> bool {
    c == '-' || c.is_whitespace()
}

impl RecoveryCode {
    /// New random code.
    pub fn generate() -> Result<Self> {
        Ok(Self(Zeroizing::new(random::<SECRET_LEN>()?)))
    }

    /// Reads a typed code: the case, spaces and hyphens do not matter. `None` for an incomplete
    /// code or one with a typo.
    pub fn parse(text: &str) -> Option<Self> {
        let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
        // Bits not yet written to `secret`; at most 7 stay after every step.
        let mut pending = Zeroizing::new(0u32);
        let (mut bits, mut written, mut chars) = (0u32, 0, 0);
        for c in text.chars().filter(|c| !is_separator(*c)) {
            if chars == CHARS {
                return None;
            }
            chars += 1;
            *pending = (*pending << 5) | u32::from(value(c)?);
            bits += 5;
            if written < SECRET_LEN && bits >= 8 {
                bits -= 8;
                secret[written] = (*pending >> bits) as u8;
                *pending &= (1 << bits) - 1;
                written += 1;
            }
        }
        // After the last byte of the secret only the checksum is left.
        (chars == CHARS && *pending == u32::from(checksum(&secret))).then_some(Self(secret))
    }

    /// The code as it is shown: seven groups of four characters joined with hyphens.
    pub fn text(&self) -> Zeroizing<String> {
        // The capacity is known in advance, so that no copy is left behind by a reallocation.
        let mut out = Zeroizing::new(String::with_capacity(CHARS + CHARS / GROUP));
        let value = Zeroizing::new(u128::from_be_bytes(*self.0));
        let check = u32::from(checksum(&self.0));
        for i in 0..CHARS {
            if i > 0 && i % GROUP == 0 {
                out.push('-');
            }
            // Bits from the front: 128 of the secret, then the checksum. The 26th character has the
            // last 3 bits of the secret and the first 2 of the checksum.
            let end = 5 * (i as u32 + 1);
            let digit = if end <= 128 {
                (*value >> (128 - end)) as u32
            } else {
                let tail = ((*value & 0b111) as u32) << CHECK_BITS | check;
                tail >> (128 + CHECK_BITS - end)
            };
            out.push(char::from(ALPHABET[(digit & 31) as usize]));
        }
        out
    }

    /// Whether `typed` is the last group of the code: a proof that it was written down.
    pub fn ends_with(&self, typed: &str) -> bool {
        let text = self.text();
        let tail = &text[text.len() - GROUP..];
        let typed: Vec<Option<u8>> = typed
            .chars()
            .filter(|c| !is_separator(*c))
            .map(value)
            .collect();
        typed.len() == GROUP && tail.chars().map(value).eq(typed)
    }

    pub(crate) fn secret(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_and_parse_are_inverse() {
        for secret in [[0u8; SECRET_LEN], [0xff; SECRET_LEN]] {
            let code = RecoveryCode(Zeroizing::new(secret));
            assert!(RecoveryCode::parse(&code.text()).unwrap().0 == code.0);
        }
        for _ in 0..200 {
            let code = RecoveryCode::generate().unwrap();
            let text = code.text();
            assert_eq!(text.len(), 34);
            assert!(text.split('-').all(|g| g.len() == GROUP), "seven groups");
            assert!(RecoveryCode::parse(&text).unwrap().0 == code.0);
        }
    }

    /// The written codes must stay readable in later versions.
    #[test]
    fn code_format_does_not_change() {
        let code = RecoveryCode(Zeroizing::new(*b"0123456789abcdef"));
        assert_eq!(*code.text(), "60RK-4CSM-6MV3-EE1S-C5H6-6S35-CSE2");
    }

    #[test]
    fn typed_code_is_read_leniently_but_typos_are_caught() {
        let code = RecoveryCode(Zeroizing::new([0; SECRET_LEN]));
        let text = code.text();
        let typed = text.to_lowercase().replace('-', " ").replace('0', "o");
        assert!(RecoveryCode::parse(&typed).unwrap().0 == code.0);
        assert!(RecoveryCode::parse(&format!("{}0", *text)).is_none());
        assert!(RecoveryCode::parse(&text[..text.len() - 1]).is_none());
        assert!(RecoveryCode::parse("").is_none());
        assert!(RecoveryCode::parse(&text.replacen('0', "U", 1)).is_none());
        assert!(RecoveryCode::parse(&text.replacen('0', "\u{17c}", 1)).is_none());
        // One wrong character, everywhere in the code.
        for (i, c) in text.char_indices().filter(|(_, c)| *c != '-') {
            let mut other = text.to_string();
            other.replace_range(i..=i, if c == '7' { "8" } else { "7" });
            assert!(RecoveryCode::parse(&other).is_none(), "position {i}");
        }
    }

    #[test]
    fn last_group_confirms_the_code() {
        let code = RecoveryCode::generate().unwrap();
        let text = code.text();
        let last = &text[text.len() - 4..];
        assert!(code.ends_with(last) && code.ends_with(&format!(" {} ", last.to_lowercase())));
        assert!(!code.ends_with(&last[1..]) && !code.ends_with(""));
        assert!(!code.ends_with(&text));
        assert!(!code.ends_with("UUUU"));
    }
}
