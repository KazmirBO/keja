//! Import of hosts from other programs: an OpenSSH client configuration (`ssh_config`), a
//! connections file of mRemoteNG (`confCons.xml`) and Remote Desktop files (`.rdp`).
//!
//! Every reader builds an import package (`transfer::Package`), the same as the CSV list, so the
//! preview, the choice of data categories and the merging by identifiers stay common. The
//! identifiers are computed from what identifies an entry in its source (the alias of an
//! `ssh_config` host, the identifier of an mRemoteNG node, the address of an `.rdp` file), so
//! importing a refreshed file again updates the same hosts instead of duplicating them.
//!
//! The files come from outside: entries that the program cannot keep (another protocol, a pattern,
//! a name or an address with control characters) are skipped and counted, not refused with the
//! whole file, and only field values the host form would accept are taken.

use crate::transfer::{self, Package, Parts};
use crate::{Fields, Folder, Host, Id, Protocol};

pub mod mremoteng;
pub mod rdp_file;
pub mod ssh_config;

/// Largest file accepted (in bytes), the same as for the other import files.
pub const MAX_FILE: usize = 4 * 1024 * 1024;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("{}", lang::tr!("the file is too large", "plik jest za duży"))]
    TooLarge,
    #[error("{}", lang::tr!("the file is not text (expected UTF-8 or UTF-16)", "plik nie jest tekstem (oczekiwano UTF-8 albo UTF-16)"))]
    NotText,
    #[error("{}", lang::tr!("the file contains no host that can be imported", "plik nie zawiera żadnego hosta, który da się zaimportować"))]
    NoHosts,
    /// An `ssh_config` whose hosts are all in other files.
    #[error("{}", lang::tr!("the file has no hosts of its own, only references to other files (Include); import those files", "plik nie ma własnych hostów, tylko odwołania do innych plików (Include); zaimportuj tamte pliki"))]
    OnlyIncludes,
    #[error("{}", lang::tr!("the file contains too many hosts and folders", "plik zawiera za dużo hostów i katalogów"))]
    TooMany,
    #[error("{}", lang::tr!("this is not an mRemoteNG connections file", "to nie jest plik połączeń mRemoteNG"))]
    NotMremoteng,
    #[error("{}", lang::tr!("the mRemoteNG file has damaged XML", "plik mRemoteNG ma uszkodzony XML"))]
    BadXml,
    #[error("{}", lang::tr!("folders in the file are nested deeper than {} levels", "katalogi w pliku są zagnieżdżone głębiej niż {} poziomy", transfer::MAX_DEPTH))]
    TooDeep,
    /// The mRemoteNG file is protected with a master password other than the given one (an empty
    /// one means the default of mRemoteNG).
    #[error("{}", lang::tr!("the file is protected with an mRemoteNG master password; enter it", "plik jest chroniony hasłem głównym mRemoteNG; wpisz je"))]
    NeedsPassword,
    #[error("{}", lang::tr!("the file asks for too much work to decrypt its passwords; lower the number of key derivation iterations in mRemoteNG and save it again", "odszyfrowanie haseł z pliku wymaga za dużo pracy; zmniejsz w mRemoteNG liczbę iteracji wyprowadzania klucza i zapisz plik ponownie"))]
    TooMuchWork,
    #[error("{}", lang::tr!("the mRemoteNG master password is wrong", "hasło główne mRemoteNG jest nieprawidłowe"))]
    WrongPassword,
    /// Full file encryption with a cipher other than AES-GCM or the old AES-CBC.
    #[error("{}", lang::tr!("the file is encrypted with a cipher the program does not support (only AES); in mRemoteNG set the encryption to AES and GCM and save the file again", "plik jest zaszyfrowany szyfrem, którego program nie obsługuje (tylko AES); w mRemoteNG ustaw szyfrowanie AES i GCM i zapisz plik ponownie"))]
    UnsupportedCipher,
}

/// Result of reading a foreign file: the package and what of the file did not come over.
pub struct Converted {
    pub package: Package,
    /// Entries the program cannot keep: another protocol, a host pattern, an empty or invalid name
    /// or address, a reference to another file.
    pub skipped: usize,
    /// Hosts of an `ssh_config` that the file reaches through a bastion or a command the package
    /// does not have in full; without the user's correction they connect directly.
    pub jumps_lost: usize,
    /// Hosts of an mRemoteNG file that have no password there but will get the one of their folder,
    /// because an empty value is an inherited one in this program.
    pub password_from_folder: usize,
}

/// Text of the file: UTF-8 or UTF-16 with a byte order mark (Remote Desktop and some editors on
/// Windows save UTF-16 LE). The byte order mark is removed.
pub(crate) fn decode(data: &[u8]) -> Result<String, Error> {
    if data.len() > MAX_FILE {
        return Err(Error::TooLarge);
    }
    let utf16 = |le: bool| {
        let (pairs, _) = data[2..].as_chunks::<2>();
        let units = pairs.iter().map(|&c| {
            if le {
                u16::from_le_bytes(c)
            } else {
                u16::from_be_bytes(c)
            }
        });
        char::decode_utf16(units)
            .collect::<Result<String, _>>()
            .map_err(|_| Error::NotText)
    };
    let text = match data {
        [0xff, 0xfe, ..] => utf16(true)?,
        [0xfe, 0xff, ..] => utf16(false)?,
        _ => {
            let s = std::str::from_utf8(data).map_err(|_| Error::NotText)?;
            s.strip_prefix('\u{feff}').unwrap_or(s).to_owned()
        }
    };
    if text.contains('\0') {
        return Err(Error::NotText);
    }
    Ok(text)
}

/// Name or address the package check accepts (`transfer::check`), trimmed; `None` when it would
/// refuse it.
pub(crate) fn clean_name(s: &str) -> Option<String> {
    let s = s.trim();
    transfer::good_name(s).then(|| s.to_owned())
}

/// Text field taken only when it is not blank and has no control characters.
pub(crate) fn clean_text(s: &str) -> Option<String> {
    let s = s.trim();
    (!s.is_empty() && s.len() <= transfer::MAX_NAME && !s.chars().any(char::is_control))
        .then(|| s.to_owned())
}

/// Path of a private key that the host form accepts: absolute or from the home directory, without
/// the tokens of `ssh_config` (`%d`, `%u`...), which the program does not expand, and not on a
/// network share.
pub(crate) fn clean_key_path(s: &str) -> Option<String> {
    let p = clean_text(s)?;
    let b = p.as_bytes();
    let drive =
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/');
    let absolute = p.starts_with("~/") || p.starts_with("~\\") || p.starts_with('/') || drive;
    let rest = p
        .strip_prefix("~/")
        .or_else(|| p.strip_prefix("~\\"))
        .unwrap_or(&p);
    let network = matches!(rest.as_bytes(), [b'/' | b'\\', b'/' | b'\\', ..]);
    (absolute && !network && !p.contains('%')).then_some(p)
}

/// Port from text: 1 to 65535.
pub(crate) fn port(s: &str) -> Option<u16> {
    s.trim().parse::<u16>().ok().filter(|p| *p != 0)
}

/// Builds a host with empty fields.
pub(crate) fn host(id: Id, name: String, address: String, protocol: Protocol) -> Host {
    Host {
        id,
        name,
        address,
        protocol,
        folder: None,
        favorite: false,
        notes: String::new(),
        fields: Fields::default(),
        position: None,
        forwards: Vec::new(),
        unknown: Default::default(),
    }
}

/// Builds a folder with empty fields.
pub(crate) fn folder(id: Id, name: String, parent: Option<Id>) -> Folder {
    Folder {
        id,
        name,
        parent,
        fields: Fields::default(),
        position: None,
        unknown: Default::default(),
    }
}

/// Finishes a package: the categories present follow from the fields that are set, a single
/// top-level folder is the root folder, and the limits are checked.
pub(crate) fn finish(
    folders: Vec<Folder>,
    hosts: Vec<Host>,
    skipped: usize,
) -> Result<Converted, Error> {
    if hosts.is_empty() {
        return Err(Error::NoHosts);
    }
    if folders.len() + hosts.len() > transfer::MAX_ITEMS {
        return Err(Error::TooMany);
    }
    let mut parts = Parts::default();
    for f in folders
        .iter()
        .map(|f| &f.fields)
        .chain(hosts.iter().map(|h| &h.fields))
    {
        parts.usernames |= f.username.is_some() || f.domain.is_some();
        parts.passwords |= f.password.is_some();
        parts.key_paths |= f.ssh_key_path.is_some();
        parts.route |= f.jump_host.is_some() || f.ssh_legacy.is_some();
    }
    // Always: a missing port means the default one, also when no host in the file has another.
    parts.options = true;
    parts.notes = hosts.iter().any(|h| !h.notes.is_empty());
    let mut tops = folders.iter().filter(|f| f.parent.is_none());
    let root = match (tops.next(), tops.next()) {
        (Some(only), None) => Some(only.id),
        _ => None,
    };
    let package = Package {
        format: transfer::FORMAT,
        parts,
        root,
        overlay: true,
        no_structure: false,
        folders,
        hosts,
        trusted_keys: Vec::new(),
    };
    match transfer::check(&package) {
        Ok(()) => {}
        Err(transfer::Error::TooDeep) => return Err(Error::TooDeep),
        Err(transfer::Error::TooLarge) => return Err(Error::TooMany),
        // The readers skip what the check would refuse, so another refusal is a bug in a reader;
        // the import refuses the file rather than take a package the check does not accept.
        Err(_) => return Err(Error::NoHosts),
    }
    Ok(Converted {
        package,
        skipped,
        jumps_lost: 0,
        password_from_folder: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_utf8_and_utf16_with_bom() {
        assert_eq!(decode("abc".as_bytes()).unwrap(), "abc");
        assert_eq!(decode("\u{feff}zażółć".as_bytes()).unwrap(), "zażółć");
        let le: Vec<u8> = [0xff, 0xfe]
            .into_iter()
            .chain("a:b".encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        assert_eq!(decode(&le).unwrap(), "a:b");
        let be: Vec<u8> = [0xfe, 0xff]
            .into_iter()
            .chain("x".encode_utf16().flat_map(u16::to_be_bytes))
            .collect();
        assert_eq!(decode(&be).unwrap(), "x");
        assert_eq!(decode(&[0xc3, 0x28]), Err(Error::NotText));
        assert_eq!(decode(b"a\0b"), Err(Error::NotText));
        assert_eq!(decode(&vec![b'a'; MAX_FILE + 1]), Err(Error::TooLarge));
    }

    #[test]
    fn key_paths_like_the_host_form() {
        assert_eq!(
            clean_key_path("~/.ssh/id_ed25519").as_deref(),
            Some("~/.ssh/id_ed25519")
        );
        assert_eq!(
            clean_key_path("/home/a/.ssh/id").as_deref(),
            Some("/home/a/.ssh/id")
        );
        assert_eq!(
            clean_key_path("C:\\Users\\a\\.ssh\\id").as_deref(),
            Some("C:\\Users\\a\\.ssh\\id")
        );
        for bad in [
            "id_rsa",
            ".ssh/id",
            "~/.ssh/id_%u",
            "\\\\server\\k\\id",
            "~///server/id",
            "",
        ] {
            assert_eq!(clean_key_path(bad), None, "{bad}");
        }
    }
}
