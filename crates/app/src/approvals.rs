//! What the hosts file may do to this computer only after its user agreed here. The file may be
//! shared, so another person can add a port forward that opens this computer or its network to
//! others, or point a key path at a foreign network share. Whoever knows the master password knows
//! the passwords in the file, but not what stands behind this computer.
//!
//! The approvals stay in the local configuration, outside the synchronized file, as hashes: the
//! configuration is not encrypted and must not show addresses. What the user enters here is approved
//! by the saving itself.

use model::Id;
use model::forward::{Forward, ForwardKind, is_loopback_bind};

use crate::dto::is_network_path;
use crate::state::AppState;

fn key(parts: &[&str]) -> String {
    sync::hash_bytes(parts.join("\0").as_bytes())
}

fn forward_key(host: Id, f: &Forward) -> String {
    let kind = match f.kind {
        ForwardKind::Local => "L",
        ForwardKind::Remote => "R",
        ForwardKind::Dynamic => "D",
    };
    let (port, host_port) = (f.port.to_string(), f.host_port.to_string());
    let host = host.to_string();
    key(&["forward", &host, kind, &f.bind, &port, &f.host, &host_port])
}

fn key_path_key(path: &str) -> String {
    key(&["key path", path])
}

/// Whether the forward lets others in: to this computer and its network (a remote one), or to the
/// network of the server through this computer (one that listens beyond the loopback).
fn opens_to_others(f: &Forward) -> bool {
    f.kind == ForwardKind::Remote || !is_loopback_bind(&f.bind)
}

/// Whether the forward has to wait for the user of this computer.
pub(crate) fn forward_waits(state: &AppState, host: Id, f: &Forward) -> bool {
    opens_to_others(f) && !approved(state, &forward_key(host, f))
}

fn approved(state: &AppState, key: &str) -> bool {
    let config = state.config.lock().expect("config");
    config.approved.contains(key)
}

fn approve(state: &AppState, keys: Vec<String>) {
    {
        let mut config = state.config.lock().expect("config");
        let before = config.approved.len();
        config.approved.extend(keys);
        if config.approved.len() == before {
            return;
        }
    }
    // A failed save is in the log; the approval still holds until the end of the program.
    let _ = state.save_config();
}

/// Remembers the forwards the user agreed to; the harmless ones need no entry.
pub(crate) fn approve_forwards<'a>(
    state: &AppState,
    host: Id,
    forwards: impl IntoIterator<Item = &'a Forward>,
) {
    let keys = forwards
        .into_iter()
        .filter(|f| opens_to_others(f))
        .map(|f| forward_key(host, f))
        .collect();
    approve(state, keys);
}

/// Remembers a key path saved in the program on this computer.
pub(crate) fn approve_key_path(state: &AppState, path: Option<&str>) {
    if let Some(p) = path.filter(|p| cfg!(windows) && is_network_path(p)) {
        approve(state, vec![key_path_key(p)]);
    }
}

/// Whether the key file must not be touched: on Windows merely opening a path on a network share
/// logs in to its server with the account of the user (NTLM).
pub(crate) fn key_path_waits(state: &AppState, path: &str) -> bool {
    cfg!(windows) && is_network_path(path) && !approved(state, &key_path_key(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forward(kind: ForwardKind, bind: &str) -> Forward {
        Forward {
            kind,
            bind: bind.into(),
            port: 8080,
            host: "db".into(),
            host_port: 5432,
            enabled: true,
        }
    }

    #[test]
    fn only_forwards_that_open_the_computer_wait() {
        let dir = std::env::temp_dir().join(format!("keja-approve-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = AppState::new(dir.join("hosts.mrm"));
        let host = Id::new_v4();
        for bind in ["127.0.0.1", "localhost", "[::1]"] {
            let f = forward(ForwardKind::Local, bind);
            assert!(!forward_waits(&state, host, &f), "{bind}");
        }
        let open = forward(ForwardKind::Dynamic, "0.0.0.0");
        let remote = forward(ForwardKind::Remote, "127.0.0.1");
        assert!(forward_waits(&state, host, &open) && forward_waits(&state, host, &remote));
        approve_forwards(&state, host, [&remote]);
        assert!(!forward_waits(&state, host, &remote));
        assert!(forward_waits(&state, host, &open));
        // Another target, port or host is another forward.
        let other = Forward {
            host: "192.168.1.1".into(),
            ..remote.clone()
        };
        assert!(forward_waits(&state, host, &other));
        assert!(forward_waits(&state, Id::new_v4(), &remote));
        // The approval outlives the program, without the addresses.
        let again = AppState::new(dir.join("hosts.mrm"));
        assert!(!forward_waits(&again, host, &remote));
        let saved = std::fs::read_to_string(dir.join("config.json")).unwrap();
        assert!(!saved.contains("5432"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
