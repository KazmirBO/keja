//! Keys of the tests with a server in the same process.

use russh::keys::PrivateKey;
use russh::keys::ssh_key::{LineEnding, private::Ed25519Keypair};

/// An Ed25519 key made from its name, the same in every run. No `ssh-keygen` is needed, so these
/// tests are never skipped and also run on Windows.
pub fn key(name: &str) -> PrivateKey {
    let mut seed = [7; 32];
    for (s, b) in seed.iter_mut().zip(name.bytes()) {
        *s = b;
    }
    PrivateKey::from(Ed25519Keypair::from_seed(&seed))
}

/// The same key as OpenSSH text without a passphrase, the form in which the program stores keys.
#[allow(dead_code, reason = "not every test file has client keys")]
pub fn key_text(name: &str) -> String {
    key(name).to_openssh(LineEnding::LF).unwrap().to_string()
}
