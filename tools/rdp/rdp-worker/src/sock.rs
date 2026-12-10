//! Socket of an RDP session under TLS: polling without a read time limit.
//!
//! The session loop checks the network every `POLL`. Earlier a read time limit (`SO_RCVTIMEO`) of 5
//! ms did this, but according to the Winsock documentation after this limit is up the connection is
//! "in an indeterminate state and should be closed". With about 200 such events per second a
//! session ended after some tens of minutes with the rustls error "cannot decrypt peer's message"
//! (a corrupted TLS record); earlier code 997 on read was seen too. In polling mode the socket is
//! non-blocking: a read without data returns `WouldBlock` right away and takes nothing. A write
//! then waits by itself, up to `write_timeout`, because rustls and IronRDP assume a blocking write.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// Pause between write attempts when the send buffer is full.
const WRITE_RETRY: Duration = Duration::from_millis(1);

#[derive(Debug)]
pub(crate) struct Sock {
    tcp: TcpStream,
    nonblocking: bool,
    write_timeout: Duration,
}

impl Sock {
    pub(crate) fn new(tcp: TcpStream, write_timeout: Duration) -> Self {
        Self {
            tcp,
            nonblocking: false,
            write_timeout,
        }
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
        self.tcp.set_read_timeout(Some(read_timeout))
    }
}

impl Read for Sock {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tcp.read(buf)
    }
}

impl Write for Sock {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.nonblocking {
            return self.tcp.write(buf);
        }
        let deadline = Instant::now() + self.write_timeout;
        loop {
            match self.tcp.write(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            lang::pick(
                                "writing to the server timed out",
                                "zapis do serwera przekroczył limit czasu",
                            ),
                        ));
                    }
                    std::thread::sleep(WRITE_RETRY);
                }
                other => return other,
            }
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
        assert!(started.elapsed() < Duration::from_secs(1));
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
        assert_eq!(reader.join().unwrap(), total);
    }

    #[test]
    fn blocking_mode_restores_read_timeout() {
        let (mut sock, _server) = pair();
        sock.set_polling().unwrap();
        sock.set_blocking(Duration::from_millis(50)).unwrap();
        let mut buf = [0u8; 4];
        let started = Instant::now();
        let err = sock.read(&mut buf).unwrap_err();
        assert!(matches!(
            err.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ));
        assert!(started.elapsed() >= Duration::from_millis(40));
    }
}
