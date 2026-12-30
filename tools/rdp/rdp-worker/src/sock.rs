//! Socket of an RDP session under TLS: polling without a read time limit.
//!
//! The session loop checks the network every `POLL`. Earlier a read time limit (`SO_RCVTIMEO`) of 5
//! ms did this, but according to the Winsock documentation after this limit is up the connection is
//! "in an indeterminate state and should be closed". With about 200 such events per second a
//! session ended after some tens of minutes with the rustls error "cannot decrypt peer's message"
//! (a corrupted TLS record); earlier code 997 on read was seen too. In polling mode the socket is
//! non-blocking: a read without data returns `WouldBlock` right away and takes nothing. rustls and
//! IronRDP assume a write that takes everything, so what the system does not accept waits in a
//! buffer here and goes out with the next writes and reads. Only a full buffer makes a write wait,
//! up to `write_timeout` without any progress.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// Pause between write attempts when the send buffer is full.
const WRITE_RETRY: Duration = Duration::from_millis(1);
/// `push` runs in every pass of the session loop, so a longer pause means that the computer slept (on
/// Windows its clock goes on then) or the process was stopped.
const SLEPT: Duration = Duration::from_secs(5);
/// The most data waiting for the system in polling mode.
const MAX_PENDING: usize = 1024 * 1024;

/// The server sent nothing within the time limit of a blocking read. Without it the error would be
/// the one of the system: "Resource temporarily unavailable" outside Windows.
#[derive(Debug)]
pub(crate) struct NoAnswer(Duration);

impl std::fmt::Display for NoAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let seconds = self.0.as_secs();
        f.write_str(&lang::tr!(
            "the server did not answer within {seconds} s",
            "serwer nie odpowiedział w ciągu {seconds} s"
        ))
    }
}

impl std::error::Error for NoAnswer {}

/// The connection ended while the session was writing or reading. The error of the system says
/// "Broken pipe" or "Connection reset by peer", which does not tell the user what happened.
#[derive(Debug)]
pub(crate) struct Broken;

impl std::fmt::Display for Broken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(lang::pick(
            "the connection was broken (the server closed it or the network failed)",
            "połączenie zostało przerwane (serwer je zamknął albo zawiodła sieć)",
        ))
    }
}

impl std::error::Error for Broken {}

/// Only the text changes, the kind stays. `TimedOut` and the codes of a silent server on Windows
/// have a message of their own in the session loop.
fn broken(e: io::Error) -> io::Error {
    match e.kind() {
        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset => {
            io::Error::new(e.kind(), Broken)
        }
        _ => e,
    }
}

#[derive(Debug)]
pub(crate) struct Sock {
    tcp: TcpStream,
    nonblocking: bool,
    write_timeout: Duration,
    /// Written data the system has not accepted yet, from `sent` on.
    pending: Vec<u8>,
    sent: usize,
    /// Moment of the last progress of `pending`.
    progress: Instant,
    /// Moment of the last refusal of the system to take more.
    refused: Instant,
}

impl Sock {
    pub(crate) fn new(tcp: TcpStream, write_timeout: Duration) -> Self {
        Self {
            tcp,
            nonblocking: false,
            write_timeout,
            pending: Vec::new(),
            sent: 0,
            progress: Instant::now(),
            refused: Instant::now(),
        }
    }

    /// Bytes waiting for the system.
    pub(crate) fn pending(&self) -> usize {
        self.pending.len() - self.sent
    }

    /// Hands waiting data to the system, as much as it accepts now. An error of a connection that
    /// takes nothing for `write_timeout` is not of the kind `TimedOut`, which means that the system
    /// gave the connection up.
    pub(crate) fn push(&mut self) -> io::Result<()> {
        self.push_at(Instant::now())
    }

    fn push_at(&mut self, now: Instant) -> io::Result<()> {
        while self.sent < self.pending.len() {
            match self.tcp.write(&self.pending[self.sent..]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    self.sent += n;
                    self.progress = now;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if now.duration_since(self.refused.max(self.progress)) > SLEPT {
                        // The network has had no time to take anything yet.
                        self.progress = now;
                    }
                    self.refused = now;
                    if now.duration_since(self.progress) >= self.write_timeout {
                        return Err(io::Error::other(lang::pick(
                            "writing to the server timed out",
                            "zapis do serwera przekroczył limit czasu",
                        )));
                    }
                    return Ok(());
                }
                Err(e) => return Err(broken(e)),
            }
        }
        self.pending.clear();
        self.sent = 0;
        Ok(())
    }

    /// Polling mode: a read without data returns `WouldBlock` right away.
    pub(crate) fn set_polling(&mut self) -> io::Result<()> {
        self.tcp.set_nonblocking(true)?;
        self.nonblocking = true;
        Ok(())
    }

    /// A blocking read with a time limit (connecting and reactivation, where the limit ends the
    /// stage with an error).
    pub(crate) fn set_blocking(&mut self, read_timeout: Duration) -> io::Result<()> {
        self.tcp.set_nonblocking(false)?;
        self.nonblocking = false;
        // The write time limit of the socket applies here (`tune_socket`).
        self.tcp.write_all(&self.pending[self.sent..])?;
        self.pending.clear();
        self.sent = 0;
        self.tcp.set_read_timeout(Some(read_timeout))
    }
}

impl Read for Sock {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.nonblocking {
            self.push()?;
            return self.tcp.read(buf).map_err(broken);
        }
        // On Linux a read with a time limit ends early with `Interrupted` when the computer goes to
        // sleep or the process is stopped for a moment. Not every reader above tries again: IronRDP
        // and the system TLS library would end the connection.
        let got = loop {
            match self.tcp.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                got => break got,
            }
        };
        got.map_err(|e| match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => match self.tcp.read_timeout() {
                Ok(Some(limit)) => io::Error::new(io::ErrorKind::TimedOut, NoAnswer(limit)),
                _ => e,
            },
            _ => e,
        })
    }
}

impl Write for Sock {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.nonblocking {
            // The same `Interrupted` as in `read`: rustls and the system TLS library do not repeat
            // such a write.
            return loop {
                match self.tcp.write(buf) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    done => break done,
                }
            };
        }
        loop {
            self.push()?;
            let room = MAX_PENDING - self.pending();
            if room > 0 {
                if self.pending.is_empty() {
                    self.progress = Instant::now();
                }
                let n = buf.len().min(room);
                self.pending.drain(..self.sent);
                self.sent = 0;
                self.pending.extend_from_slice(&buf[..n]);
                self.push()?;
                return Ok(n);
            }
            std::thread::sleep(WRITE_RETRY);
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn pair() -> (Sock, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (Sock::new(client, Duration::from_secs(5)), server)
    }

    #[test]
    fn polling_read_without_data_is_would_block_and_loses_nothing() {
        let (mut sock, mut server) = pair();
        sock.set_polling().unwrap();
        let mut buf = [0u8; 16];
        let started = Instant::now();
        let err = sock.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        // Below the write time limit of the pair (5 s), which a blocking socket would wait for.
        assert!(started.elapsed() < Duration::from_secs(4));
        server.write_all(b"abc").unwrap();
        let mut got = Vec::new();
        while got.len() < 3 {
            match sock.read(&mut buf) {
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(e) => panic!("{e}"),
            }
        }
        assert_eq!(got, b"abc");
    }

    #[test]
    fn polling_write_waits_for_a_full_send_buffer_instead_of_failing() {
        let (mut sock, mut server) = pair();
        sock.set_polling().unwrap();
        let total = 32 * 1024 * 1024;
        let reader = std::thread::spawn(move || {
            // The receiver starts reading with a delay, so that the send buffer fills up.
            std::thread::sleep(Duration::from_millis(200));
            let mut n = 0usize;
            let mut buf = vec![0u8; 64 * 1024];
            while n < total {
                n += server.read(&mut buf).unwrap();
            }
            n
        });
        sock.write_all(&vec![7u8; total]).unwrap();
        // The end of the data still waits in the buffer.
        while sock.pending() > 0 {
            sock.push().unwrap();
        }
        assert_eq!(reader.join().unwrap(), total);
    }

    #[test]
    fn a_write_does_not_wait_for_a_slow_receiver_and_order_is_kept() {
        let (mut sock, mut server) = pair();
        sock.set_polling().unwrap();
        // Fill the system buffers first.
        let mut total = 0usize;
        while sock.pending() == 0 {
            sock.write_all(&[1u8; 64 * 1024]).unwrap();
            total += 64 * 1024;
        }
        let started = Instant::now();
        sock.write_all(b"key").unwrap();
        assert!(started.elapsed() < Duration::from_secs(4));
        let reader = std::thread::spawn(move || {
            let mut got = vec![0u8; total + 3];
            server.read_exact(&mut got).unwrap();
            got
        });
        // Back to blocking mode: the rest goes out before anything else.
        sock.set_blocking(Duration::from_millis(50)).unwrap();
        assert_eq!(sock.pending(), 0);
        let got = reader.join().unwrap();
        assert!(got[..total].iter().all(|&b| b == 1));
        assert_eq!(&got[total..], b"key");
    }

    #[test]
    fn a_receiver_that_takes_nothing_ends_the_connection() {
        let (mut sock, _server) = pair();
        sock.write_timeout = Duration::from_millis(100);
        sock.set_polling().unwrap();
        let started = Instant::now();
        let err = loop {
            assert!(started.elapsed() < Duration::from_secs(30));
            // The system may still take the rest a moment after its buffers looked full, and with
            // nothing waiting there is no timeout.
            if sock.pending() == 0 {
                sock.write_all(&[1u8; 64 * 1024]).unwrap();
                continue;
            }
            match sock.read(&mut [0u8; 4]) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                other => break other.unwrap_err(),
            }
        };
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }

    #[test]
    fn the_write_limit_does_not_count_a_sleep() {
        let (mut sock, _server) = pair();
        sock.set_polling().unwrap();
        // Until the system takes nothing more: at first it still moves data to the receiver.
        let mut full = Instant::now();
        while full.elapsed() < Duration::from_millis(300) {
            sock.push().unwrap();
            if sock.pending() == 0 {
                sock.write_all(&[1u8; 64 * 1024]).unwrap();
                full = Instant::now();
            }
        }
        // An hour later the server is still there, only the network needs a moment to come back.
        let woken = Instant::now() + Duration::from_secs(3600);
        sock.push_at(woken).unwrap();
        // The limit itself still works afterwards (the system may take a little more first).
        let mut at = woken;
        let err = loop {
            at += Duration::from_secs(2);
            if let Err(e) = sock.push_at(at) {
                break e;
            }
            assert!(at < woken + Duration::from_secs(600));
        };
        assert_eq!(err.to_string(), "writing to the server timed out");
    }

    #[test]
    fn a_connection_the_server_dropped_is_described_without_the_error_of_the_system() {
        let (mut sock, server) = pair();
        sock.set_polling().unwrap();
        drop(server);
        let started = Instant::now();
        let err = loop {
            assert!(started.elapsed() < Duration::from_secs(30));
            if let Err(e) = sock.write(b"key") {
                break e;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        // Windows may also report an aborted connection, which the session loop describes.
        if cfg!(windows) && err.kind() == io::ErrorKind::ConnectionAborted {
            return;
        }
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            ),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            "the connection was broken (the server closed it or the network failed)"
        );
    }

    #[test]
    fn blocking_mode_restores_read_timeout() {
        let (mut sock, _server) = pair();
        sock.set_polling().unwrap();
        sock.set_blocking(Duration::from_millis(50)).unwrap();
        let mut buf = [0u8; 4];
        let started = Instant::now();
        let err = sock.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.get_ref().is_some_and(|e| e.is::<NoAnswer>()));
        assert!(started.elapsed() >= Duration::from_millis(40));
    }
}
