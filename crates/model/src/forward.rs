//! Port forwards saved with an SSH host: local (`ssh -L`), remote (`ssh -R`) and dynamic (`ssh -D`,
//! a SOCKS5 proxy). They belong to one host and are not inherited from folders, because a listening
//! port can be taken only once on a computer. The session starts the enabled ones after login.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Most forwards of one host (the same limit as `ssh::MAX_FORWARDS`).
pub const MAX_FORWARDS: usize = 16;
/// Longest address of a forward.
pub const MAX_ADDRESS: usize = 255;
/// Listening address used when the form leaves it empty: only this computer (or, for a remote
/// forward, only the server itself) can reach the port.
pub const DEFAULT_BIND: &str = "127.0.0.1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardKind {
    /// A port on this computer leads to `host:host_port` reached from the server.
    Local,
    /// A port on the server leads to `host:host_port` reached from this computer.
    Remote,
    /// A SOCKS5 proxy on this computer; its connections go out from the server.
    Dynamic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forward {
    pub kind: ForwardKind,
    /// Listening address: an IP address or `localhost` on this computer for local and dynamic
    /// forwards, the address the server listens on for a remote one.
    #[serde(default = "default_bind")]
    pub bind: String,
    pub port: u16,
    /// Target of a local or remote forward; empty for a dynamic one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub host_port: u16,
    /// A switched off forward stays saved, but the session does not start it.
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn default_bind() -> String {
    DEFAULT_BIND.to_owned()
}

fn is_zero(p: &u16) -> bool {
    *p == 0
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("{}", lang::tr!("port forwards: at most {} per host", "przekierowania portów: najwyżej {} na host", MAX_FORWARDS))]
    TooMany,
    #[error("{}", lang::tr!("port forward {}: the port must be between 1 and 65535", "przekierowanie {}: port musi być z zakresu 1-65535", .0))]
    NoPort(usize),
    #[error("{}", lang::tr!("port forward {}: the listening address on this computer must be an IP address or localhost", "przekierowanie {}: adres nasłuchu na tym komputerze musi być adresem IP albo localhost", .0))]
    LocalBind(usize),
    #[error("{}", lang::tr!("port forward {}: the address is too long or contains spaces or control characters", "przekierowanie {}: adres jest za długi albo zawiera spacje lub znaki sterujące", .0))]
    BadAddress(usize),
    #[error("{}", lang::tr!("port forward {}: the target address and port are required", "przekierowanie {}: adres i port celu są wymagane", .0))]
    NoTarget(usize),
    #[error("{}", lang::tr!("port forward {}: the same address and port are already used by forward {}", "przekierowanie {}: ten sam adres i port ma już przekierowanie {}", .0, .1))]
    Duplicate(usize, usize),
}

/// Whether `bind` is an acceptable listening address on this computer (an IP address, also in
/// brackets, or `localhost`); a name would be resolved to an address nobody can see.
pub fn local_bind_ok(bind: &str) -> bool {
    let b = bind.trim();
    b.eq_ignore_ascii_case("localhost")
        || b.trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok()
}

/// Whether a listening address is reachable only from its own computer.
pub fn is_loopback_bind(bind: &str) -> bool {
    let b = bind.trim();
    b.is_empty()
        || b.eq_ignore_ascii_case("localhost")
        || b.trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

fn address_ok(a: &str) -> bool {
    !a.is_empty()
        && a.len() <= MAX_ADDRESS
        && !a.starts_with('-')
        && !a.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Brings the forwards to the saved form: addresses trimmed, an empty listening address replaced
/// with `DEFAULT_BIND`, the target without the brackets of an IPv6 address, the target of a dynamic
/// forward cleared.
pub fn normalize(forwards: &mut [Forward]) {
    for f in forwards {
        f.bind = f.bind.trim().to_owned();
        if f.bind.is_empty() {
            f.bind = default_bind();
        }
        f.host = crate::bare_address(f.host.trim()).to_owned();
        if f.kind == ForwardKind::Dynamic {
            f.host.clear();
            f.host_port = 0;
        }
    }
}

/// Checks the normalized forwards of one host. Numbers in errors count from 1, as in the form.
/// Two enabled forwards cannot listen on the same address and port on the same side.
pub fn check(forwards: &[Forward]) -> Result<(), Error> {
    if forwards.len() > MAX_FORWARDS {
        return Err(Error::TooMany);
    }
    for (i, f) in forwards.iter().enumerate() {
        let n = i + 1;
        if f.port == 0 {
            return Err(Error::NoPort(n));
        }
        if !address_ok(&f.bind) {
            return Err(Error::BadAddress(n));
        }
        if f.kind != ForwardKind::Remote && !local_bind_ok(&f.bind) {
            return Err(Error::LocalBind(n));
        }
        if f.kind != ForwardKind::Dynamic {
            if f.host.is_empty() || f.host_port == 0 {
                return Err(Error::NoTarget(n));
            }
            if !address_ok(&f.host) {
                return Err(Error::BadAddress(n));
            }
        }
        let remote = f.kind == ForwardKind::Remote;
        if let Some(j) = forwards[..i].iter().position(|g| {
            g.enabled
                && f.enabled
                && (g.kind == ForwardKind::Remote) == remote
                && g.port == f.port
                && g.bind.eq_ignore_ascii_case(&f.bind)
        }) {
            return Err(Error::Duplicate(n, j + 1));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local(port: u16) -> Forward {
        Forward {
            kind: ForwardKind::Local,
            bind: DEFAULT_BIND.into(),
            port,
            host: "db.internal".into(),
            host_port: 5432,
            enabled: true,
        }
    }

    #[test]
    fn good_forwards_pass() {
        let mut list = vec![
            local(15432),
            Forward {
                kind: ForwardKind::Remote,
                bind: "".into(),
                port: 15432,
                host: "[::1]".into(),
                host_port: 3000,
                enabled: true,
            },
            Forward {
                kind: ForwardKind::Dynamic,
                bind: " localhost ".into(),
                port: 1080,
                host: "left over".into(),
                host_port: 9,
                enabled: true,
            },
        ];
        normalize(&mut list);
        assert_eq!(list[1].bind, DEFAULT_BIND);
        assert_eq!(list[1].host, "::1");
        assert_eq!(list[2].bind, "localhost");
        assert_eq!((list[2].host.as_str(), list[2].host_port), ("", 0));
        // The same port on the two sides is not a clash.
        assert_eq!(check(&list), Ok(()));
    }

    #[test]
    fn wrong_forwards_are_refused() {
        let mut f = local(0);
        assert_eq!(check(&[f.clone()]), Err(Error::NoPort(1)));
        f.port = 8080;
        f.bind = "example.com".into();
        assert_eq!(check(&[f.clone()]), Err(Error::LocalBind(1)));
        f.bind = "[::1]".into();
        assert_eq!(check(&[f.clone()]), Ok(()));
        f.host = "db internal".into();
        assert_eq!(check(&[f.clone()]), Err(Error::BadAddress(1)));
        f.host = "-oProxyCommand".into();
        assert_eq!(check(&[f.clone()]), Err(Error::BadAddress(1)));
        f.host = String::new();
        assert_eq!(check(&[f.clone()]), Err(Error::NoTarget(1)));
        assert_eq!(check(&[local(1), local(1)]), Err(Error::Duplicate(2, 1)));
        let mut off = local(1);
        off.enabled = false;
        assert_eq!(check(&[local(1), off]), Ok(()));
        let many: Vec<_> = (1..=MAX_FORWARDS as u16 + 1).map(local).collect();
        assert_eq!(check(&many), Err(Error::TooMany));
    }

    #[test]
    fn saved_form_is_short_and_defaults_fill_in() {
        let d = Forward {
            kind: ForwardKind::Dynamic,
            bind: DEFAULT_BIND.into(),
            port: 1080,
            host: String::new(),
            host_port: 0,
            enabled: true,
        };
        let json = serde_json::to_string(&d).unwrap();
        assert_eq!(
            json,
            r#"{"kind":"dynamic","bind":"127.0.0.1","port":1080,"enabled":true}"#
        );
        let back: Forward = serde_json::from_str(r#"{"kind":"dynamic","port":1080}"#).unwrap();
        assert_eq!(back, d);
    }
}
