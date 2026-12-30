//! The TCP connection to a server whose name may have several addresses. The addresses are tried in
//! turn, and one that does not answer (e.g. IPv6 without a working route) must not take the time
//! meant for the next one.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::TcpStream;

/// Longest wait for one address when another one follows.
const PER_ADDRESS: Duration = Duration::from_secs(10);
/// Longest wait for all addresses before the last one: less than `CONNECT_TIMEOUT`, so that the last
/// one gets its turn too.
const BEFORE_LAST: Duration = Duration::from_secs(20);

/// Why there is no TCP connection.
#[derive(Debug, thiserror::Error)]
pub enum DialError {
    /// The name has no address.
    #[error("{0}")]
    Lookup(io::Error),
    /// No address accepted the connection (see `clearer`).
    #[error("{0}")]
    Connect(io::Error),
}

/// Connects to `host:port`. The last address waits as long as the caller lets it, so the caller must
/// have a limit of its own.
pub async fn connect_tcp(host: &str, port: u16) -> Result<TcpStream, DialError> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(DialError::Lookup)?
        .collect();
    first_to_answer(&addrs, wait_for(addrs.len()), TcpStream::connect).await
}

/// How long one of `addresses` may stay silent when another one follows.
fn wait_for(addresses: usize) -> Duration {
    let earlier = u32::try_from(addresses.saturating_sub(1)).unwrap_or(u32::MAX);
    PER_ADDRESS.min(BEFORE_LAST / earlier.max(1))
}

async fn first_to_answer<T, F, Fut>(
    addrs: &[SocketAddr],
    wait: Duration,
    connect: F,
) -> Result<T, DialError>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    let Some((last, earlier)) = addrs.split_last() else {
        return Err(DialError::Lookup(io::ErrorKind::NotFound.into()));
    };
    let mut why: Option<io::Error> = None;
    for addr in earlier {
        let error = match tokio::time::timeout(wait, connect(*addr)).await {
            Ok(Ok(got)) => return Ok(got),
            Ok(Err(e)) => e,
            Err(_) => io::ErrorKind::TimedOut.into(),
        };
        why = Some(clearer(why, error));
    }
    connect(*last)
        .await
        .map_err(|e| DialError::Connect(clearer(why, e)))
}

/// The error that says more about the server. On a computer without IPv6 its IPv6 address fails at
/// once with "no route", which must not hide a refusal or a silence of the IPv4 one; a refusal says
/// more than a silence. Between equal ones the later address counts.
fn clearer(earlier: Option<io::Error>, later: io::Error) -> io::Error {
    let weight = |e: &io::Error| match e.kind() {
        _ if no_route(e) => 0,
        io::ErrorKind::AddrNotAvailable => 0,
        io::ErrorKind::TimedOut => 1,
        _ => 2,
    };
    match earlier {
        Some(e) if weight(&e) > weight(&later) => e,
        _ => later,
    }
}

/// Whether nothing leads to the address. About a computer of the local network that is turned off
/// macOS often says "Host is down" (EHOSTDOWN, 64) instead of "No route to host", and the standard
/// library has no kind for it.
pub(crate) fn no_route(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::NetworkDown
    ) || (cfg!(target_os = "macos") && e.raw_os_error() == Some(64))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(n: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], n))
    }

    /// Address 1 never answers, 2 refuses, 3 has no route, the others answer with their own number.
    async fn fake(a: SocketAddr) -> io::Result<u16> {
        match a.port() {
            1 => std::future::pending().await,
            2 => Err(io::ErrorKind::ConnectionRefused.into()),
            3 => Err(io::ErrorKind::NetworkUnreachable.into()),
            n => Ok(n),
        }
    }

    #[test]
    fn a_computer_turned_off_has_no_route_on_macos_too() {
        assert!(no_route(&io::ErrorKind::HostUnreachable.into()));
        assert!(!no_route(&io::ErrorKind::ConnectionRefused.into()));
        let down = io::Error::from_raw_os_error(64);
        assert_eq!(no_route(&down), cfg!(target_os = "macos"));
    }

    const WAIT: Duration = Duration::from_millis(50);

    #[tokio::test]
    async fn a_silent_address_leaves_time_for_the_next_one() {
        let got = first_to_answer(&[addr(1), addr(2), addr(7)], WAIT, fake).await;
        assert_eq!(got.unwrap(), 7);
        // Also when there are many of them.
        assert_eq!(wait_for(1), PER_ADDRESS);
        assert_eq!(wait_for(2), PER_ADDRESS);
        assert_eq!(wait_for(9) * 8, BEFORE_LAST);
    }

    #[tokio::test]
    async fn the_error_that_says_more_is_reported() {
        use io::ErrorKind as Kind;
        for (ports, kind) in [
            (&[1, 2][..], Kind::ConnectionRefused),
            (&[2, 1, 2], Kind::ConnectionRefused),
            // IPv4 first, then IPv6 on a computer without it.
            (&[2, 3], Kind::ConnectionRefused),
            (&[1, 3], Kind::TimedOut),
            (&[3, 3], Kind::NetworkUnreachable),
        ] {
            let addrs: Vec<_> = ports.iter().map(|p| addr(*p)).collect();
            let got = first_to_answer(&addrs, WAIT, fake).await;
            assert!(
                matches!(&got, Err(DialError::Connect(e)) if e.kind() == kind),
                "{ports:?}: {got:?}"
            );
        }
        let none = first_to_answer(&[], WAIT, fake).await;
        assert!(matches!(none, Err(DialError::Lookup(_))), "{none:?}");
    }
}
