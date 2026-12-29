//! A host from a Remote Desktop file (`.rdp`, lines `name:type:value`).
//!
//! Taken: `full address` (with a port, also `[IPv6]:port`), `server port`, `username` (a
//! `DOMAIN\user` form is split into the domain and the user), `domain` and `use multimon`. The
//! saved password (`password 51:b:`) is encrypted with the Windows account of its author (DPAPI) and
//! cannot be read, and the gateway settings have no counterpart, so they are skipped. The host is
//! named after the file.

use super::{Converted, Error, clean_name, clean_text, finish, host, port};
use crate::Protocol;
use crate::csv::stable_id;

/// Host and port of `full address`: `host`, `host:port`, `[v6]` or `[v6]:port`; an IPv6 address
/// without brackets has no port.
fn split_address(value: &str) -> (&str, Option<u16>) {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('[') {
        let (h, tail) = rest.split_once(']').unwrap_or((rest, ""));
        return (h, tail.strip_prefix(':').and_then(port));
    }
    match value.split_once(':') {
        Some((h, p)) if !p.contains(':') => (h, port(p)),
        _ => (value, None),
    }
}

/// Name of the host from the file name: without the directory and the `.rdp` extension.
fn name_from_file(file_name: &str) -> Option<String> {
    let base = file_name.rsplit(['/', '\\']).next().unwrap_or(file_name);
    let stem = base
        .len()
        .checked_sub(4)
        .filter(|&i| base.is_char_boundary(i) && base[i..].eq_ignore_ascii_case(".rdp"))
        .map_or(base, |i| &base[..i]);
    clean_name(stem)
}

/// Builds an import package with one RDP host from an `.rdp` file.
pub fn package(data: &[u8], file_name: Option<&str>) -> Result<Converted, Error> {
    let text = super::decode(data)?;
    let mut address = None;
    let mut server_port = None;
    let mut username = None;
    let mut domain = None;
    let mut multimon = None;
    for line in text.lines() {
        let mut it = line.splitn(3, ':');
        let (Some(key), Some(_kind), Some(value)) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "full address" => address = Some(value.to_owned()),
            "server port" => server_port = port(value),
            "username" => username = clean_text(value),
            "domain" => domain = clean_text(value),
            "use multimon" => multimon = Some(value.trim() == "1"),
            _ => {}
        }
    }
    let Some(raw) = address else {
        return Err(Error::NoHosts);
    };
    let (h, p) = split_address(&raw);
    let Some(addr) = clean_name(h) else {
        return Err(Error::NoHosts);
    };
    let port = p.or(server_port).filter(|p| *p != 3389);
    if let Some(u) = username.take() {
        match u.split_once('\\') {
            Some((d, user)) if !d.is_empty() && !user.is_empty() => {
                domain = domain.or_else(|| clean_text(d));
                username = clean_text(user);
            }
            _ => username = Some(u),
        }
    }
    let key = format!("{}:{}", addr.to_lowercase(), port.unwrap_or(3389));
    let name = file_name
        .and_then(name_from_file)
        .unwrap_or_else(|| addr.clone());
    let mut host = host(stable_id("rdp-file-host", &key), name, addr, Protocol::Rdp);
    host.fields.port = port;
    host.fields.username = username;
    host.fields.domain = domain;
    host.fields.rdp_multimon = multimon.filter(|m| *m);
    let mut c = finish(Vec::new(), vec![host], 0)?;
    // The file knows nothing about folders.
    c.package.no_structure = true;
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(text: &str) -> Vec<u8> {
        [0xff, 0xfe]
            .into_iter()
            .chain(text.encode_utf16().flat_map(u16::to_le_bytes))
            .collect()
    }

    #[test]
    fn reads_a_file_saved_by_remote_desktop() {
        let text = "screen mode id:i:2\r\nuse multimon:i:1\r\nfull address:s:srv-dc01.example.com:3390\r\nusername:s:EXAMPLE\\jan\r\npassword 51:b:01000000D08C9DDF\r\ngatewayhostname:s:gw.example.com\r\n";
        let c = package(
            &utf16(text),
            Some("C:\\Users\\jan\\Desktop\\Domain controller.rdp"),
        )
        .unwrap();
        let h = &c.package.hosts[0];
        assert_eq!(h.name, "Domain controller");
        assert_eq!(h.address, "srv-dc01.example.com");
        assert_eq!(h.protocol, Protocol::Rdp);
        assert_eq!(h.fields.port, Some(3390));
        assert_eq!(h.fields.username.as_deref(), Some("jan"));
        assert_eq!(h.fields.domain.as_deref(), Some("EXAMPLE"));
        assert_eq!(h.fields.rdp_multimon, Some(true));
        assert_eq!(h.fields.password, None);
        assert!(c.package.folders.is_empty());
        let p = c.package.parts;
        assert!(p.usernames && p.options && !p.passwords);
    }

    #[test]
    fn addresses_ports_and_names() {
        assert_eq!(split_address("host"), ("host", None));
        assert_eq!(split_address("host:3390"), ("host", Some(3390)));
        assert_eq!(split_address("[fe80::1]:3390"), ("fe80::1", Some(3390)));
        assert_eq!(split_address("fe80::1"), ("fe80::1", None));
        let c = package(
            b"full address:s:10.0.0.5\nserver port:i:3389\nusername:s:admin@example.com\n",
            None,
        )
        .unwrap();
        let h = &c.package.hosts[0];
        assert_eq!((h.name.as_str(), h.fields.port), ("10.0.0.5", None));
        assert_eq!(h.fields.username.as_deref(), Some("admin@example.com"));
        assert_eq!(h.fields.domain, None);
        assert_eq!(name_from_file("/tmp/x.RDP").as_deref(), Some("x"));
        assert_eq!(name_from_file("plain").as_deref(), Some("plain"));
        // The same address and port give the same host, another port another one.
        let a = package(b"full address:s:Srv\n", Some("a.rdp")).unwrap();
        let b = package(b"full address:s:srv:3389\n", Some("b.rdp")).unwrap();
        let other = package(b"full address:s:srv:3390\n", None).unwrap();
        assert_eq!(a.package.hosts[0].id, b.package.hosts[0].id);
        assert_ne!(a.package.hosts[0].id, other.package.hosts[0].id);
    }

    #[test]
    fn a_file_without_an_address_has_no_host() {
        assert_eq!(package(b"username:s:a\n", None).err(), Some(Error::NoHosts));
        assert_eq!(
            package(b"full address:s:\n", None).err(),
            Some(Error::NoHosts)
        );
    }
}
