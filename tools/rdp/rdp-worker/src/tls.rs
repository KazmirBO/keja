//! Two TLS ways of the RDP client: rustls and the system library.
//!
//! The ordinary way is rustls. In TLS 1.2 it knows only the ECDHE exchange with the AES-GCM and
//! ChaCha20-Poly1305 ciphers, and Windows Server 2012 R2 and older have for an RSA certificate only
//! ECDHE with AES-CBC or the RSA and DHE exchange. Such a server has no cipher suite in common with
//! rustls and breaks the connection during the handshake (error 10054 on Windows). Then the process
//! connects a second time and does the TLS handshake with the system library, like Microsoft's
//! client: Schannel on Windows, OpenSSL on the other systems. The TLS versions and ciphers of this
//! way are set by the system configuration, the process lowers nothing in it.
//!
//! The trust rule is the same on both ways: we do not judge the certificate chain (RDP servers
//! usually have self-signed certificates), trust is decided by the fingerprint confirmed by the
//! user, and the TLS handshake itself proves that the server has the private key of the certificate
//! presented.

use std::io::{self, Read, Write};

use tokio_rustls::rustls;

use crate::sock::Sock;

pub(crate) type RustlsStream = rustls::StreamOwned<rustls::ClientConnection, Sock>;

/// TLS connection of an RDP session.
pub(crate) enum Tls {
    Rustls(Box<RustlsStream>),
    System(Box<system::Stream>),
    /// Without TLS, for tests with a stand-in server.
    #[cfg(test)]
    Plain(Sock),
}

impl Tls {
    /// The socket under TLS (switching between polling and a read with a time limit).
    pub(crate) fn sock_mut(&mut self) -> &mut Sock {
        match self {
            Tls::Rustls(s) => &mut s.sock,
            Tls::System(s) => s.sock_mut(),
            #[cfg(test)]
            Tls::Plain(s) => s,
        }
    }
}

impl Tls {
    /// The TLS version and the cipher suite of a finished rustls handshake (the system library
    /// describes its own in `SystemTls::summary`).
    pub(crate) fn summary(&self) -> String {
        match self {
            Tls::Rustls(s) => {
                let version = s.conn.protocol_version().and_then(|v| v.as_str());
                let suite = s.conn.negotiated_cipher_suite();
                format!(
                    "{}, {}",
                    version.unwrap_or("unknown version"),
                    suite
                        .and_then(|c| c.suite().as_str())
                        .unwrap_or("unknown cipher")
                )
            }
            _ => String::new(),
        }
    }
}

impl Read for Tls {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Tls::Rustls(s) => s.read(buf),
            Tls::System(s) => s.read(buf),
            #[cfg(test)]
            Tls::Plain(s) => s.read(buf),
        }
    }
}

impl Write for Tls {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Tls::Rustls(s) => s.write(buf),
            Tls::System(s) => s.write(buf),
            #[cfg(test)]
            Tls::Plain(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Tls::Rustls(s) => s.flush(),
            Tls::System(s) => s.flush(),
            #[cfg(test)]
            Tls::Plain(s) => s.flush(),
        }
    }
}

/// Whether a failed rustls handshake looks like a server without a common TLS version or cipher
/// suite. Only then does it make sense to try the system library: a certificate error or a
/// handshake signature error stays an error, because a second attempt cannot "fix" it.
pub(crate) fn wants_system_tls(e: &io::Error) -> bool {
    if let Some(r) = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        return matches!(
            r,
            rustls::Error::AlertReceived(
                rustls::AlertDescription::HandshakeFailure
                    | rustls::AlertDescription::ProtocolVersion
                    | rustls::AlertDescription::InsufficientSecurity
            ) | rustls::Error::PeerIncompatible(_)
        );
    }
    // Schannel without a common cipher suite sends no alert, it just closes or breaks the
    // connection.
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
    )
}

/// Result of a handshake with the system library.
pub(crate) struct SystemTls {
    pub(crate) stream: system::Stream,
    /// Server certificate (DER).
    pub(crate) cert: Vec<u8>,
    /// Description for the log: the library, the TLS version and the cipher, if the library gives
    /// them.
    pub(crate) summary: String,
}

/// Does the TLS handshake with the system library. `host` serves only as the server name (SNI).
pub(crate) fn connect_system(sock: Sock, host: &str) -> anyhow::Result<SystemTls> {
    system::connect(sock, host)
}

/// Name of the system library for messages.
pub(crate) const SYSTEM_NAME: &str = system::NAME;

/// An IP address is not a server name: only a DNS name may be sent in SNI.
fn is_dns_name(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_err()
}

#[cfg(not(windows))]
pub(crate) mod system {
    use std::io::{self, Read, Write};

    use anyhow::{Context as _, anyhow};
    use openssl::ssl::{
        HandshakeError, SslConnector, SslMethod, SslOptions, SslSessionCacheMode, SslStream,
        SslVerifyMode,
    };

    use super::SystemTls;
    use crate::sock::Sock;

    pub(crate) const NAME: &str = "OpenSSL";

    pub(crate) struct Stream(SslStream<Sock>);

    impl Stream {
        pub(super) fn sock_mut(&mut self) -> &mut Sock {
            self.0.get_mut()
        }
    }

    impl Read for Stream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for Stream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    pub(super) fn connect(sock: Sock, host: &str) -> anyhow::Result<SystemTls> {
        let mut builder = SslConnector::builder(SslMethod::tls_client()).context(lang::pick(
            "OpenSSL: configuration",
            "OpenSSL: konfiguracja",
        ))?;
        // We do not judge the chain (see the module description). OpenSSL always checks the
        // signature of the key exchange and the Finished message, regardless of this setting.
        builder.set_verify(SslVerifyMode::NONE);
        // CredSSP does not support TLS session resumption.
        builder.set_session_cache_mode(SslSessionCacheMode::OFF);
        builder.set_options(SslOptions::NO_TICKET);
        let mut config = builder.build().configure().context(lang::pick(
            "OpenSSL: connection configuration",
            "OpenSSL: konfiguracja połączenia",
        ))?;
        config.set_verify_hostname(false);
        config.set_use_server_name_indication(super::is_dns_name(host));
        let stream = config.connect(host, sock).map_err(|e| match e {
            HandshakeError::SetupFailure(e) => anyhow!("OpenSSL: {e}"),
            HandshakeError::Failure(mid) => anyhow!("{}", mid.error()),
            HandshakeError::WouldBlock(_) => {
                anyhow!(
                    "{}",
                    lang::tr!(
                        "the server did not answer during the TLS handshake",
                        "serwer nie odpowiedział w czasie uzgadniania TLS"
                    )
                )
            }
        })?;
        let cert = stream
            .ssl()
            .peer_certificate()
            .context(lang::pick(
                "no server certificate",
                "brak certyfikatu serwera",
            ))?
            .to_der()
            .context(lang::pick(
                "OpenSSL: writing the server certificate",
                "OpenSSL: zapis certyfikatu serwera",
            ))?;
        let cipher = stream
            .ssl()
            .current_cipher()
            .map_or("unknown cipher", |c| c.name());
        let summary = format!("OpenSSL, {}, {cipher}", stream.ssl().version_str());
        Ok(SystemTls {
            stream: Stream(stream),
            cert,
            summary,
        })
    }
}

#[cfg(windows)]
pub(crate) mod system {
    use std::io::{self, Read, Write};

    use anyhow::{Context as _, anyhow};
    use schannel::schannel_cred::{Direction, SchannelCred};
    use schannel::tls_stream::{Builder, HandshakeError, TlsStream};

    use super::SystemTls;
    use crate::sock::Sock;

    pub(crate) const NAME: &str = "Schannel";

    pub(crate) struct Stream(TlsStream<Sock>);

    impl Stream {
        pub(super) fn sock_mut(&mut self) -> &mut Sock {
            self.0.get_mut()
        }
    }

    impl Read for Stream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for Stream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    pub(super) fn connect(sock: Sock, host: &str) -> anyhow::Result<SystemTls> {
        let cred = SchannelCred::builder()
            .acquire(Direction::Outbound)
            .context(lang::pick(
                "Schannel: client credentials",
                "Schannel: poświadczenia klienta",
            ))?;
        let mut builder = Builder::new();
        builder
            .domain(host)
            .use_sni(super::is_dns_name(host))
            .accept_invalid_hostnames(true)
            // We do not judge the chain (see the module description): the result of the system's
            // evaluation is ignored, and the handshake itself proves possession of the
            // certificate's private key anyway.
            .verify_callback(|_| Ok(()));
        let stream = builder.connect(cred, sock).map_err(|e| match e {
            HandshakeError::Failure(e) => anyhow!("{e}"),
            HandshakeError::Interrupted(_) => {
                anyhow!(
                    "{}",
                    lang::tr!(
                        "the server did not answer during the TLS handshake",
                        "serwer nie odpowiedział w czasie uzgadniania TLS"
                    )
                )
            }
        })?;
        let cert = stream
            .peer_certificate()
            .context(lang::pick(
                "no server certificate",
                "brak certyfikatu serwera",
            ))?
            .to_der()
            .to_vec();
        Ok(SystemTls {
            stream: Stream(stream),
            cert,
            summary: "Schannel".to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rustls_io(e: rustls::Error) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, e)
    }

    #[test]
    fn missing_common_version_or_cipher_asks_for_system_tls() {
        for kind in [
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::UnexpectedEof,
        ] {
            assert!(wants_system_tls(&io::Error::from(kind)), "{kind:?}");
        }
        for alert in [
            rustls::AlertDescription::HandshakeFailure,
            rustls::AlertDescription::ProtocolVersion,
            rustls::AlertDescription::InsufficientSecurity,
        ] {
            assert!(
                wants_system_tls(&rustls_io(rustls::Error::AlertReceived(alert))),
                "{alert:?}"
            );
        }
        assert!(wants_system_tls(&rustls_io(
            rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::ServerDoesNotSupportTls12Or13
            )
        )));
    }

    #[test]
    fn certificate_and_other_errors_do_not_ask_for_system_tls() {
        assert!(!wants_system_tls(&rustls_io(
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature)
        )));
        assert!(!wants_system_tls(&rustls_io(rustls::Error::AlertReceived(
            rustls::AlertDescription::AccessDenied
        ))));
        assert!(!wants_system_tls(&rustls_io(rustls::Error::DecryptError)));
        assert!(!wants_system_tls(&io::Error::from(io::ErrorKind::TimedOut)));
        assert!(!wants_system_tls(&io::Error::from(
            io::ErrorKind::WouldBlock
        )));
    }

    #[test]
    fn ip_address_is_not_sent_as_server_name() {
        assert!(is_dns_name("server.example"));
        assert!(!is_dns_name("192.0.2.10"));
        assert!(!is_dns_name("2001:db8::1"));
    }

    /// A TLS server like Windows Server 2012 R2 with an RSA certificate: TLS 1.2 at most and only
    /// suites that rustls does not know (ECDHE with AES-CBC and the RSA exchange with AES-GCM).
    #[cfg(not(windows))]
    mod legacy {
        use std::net::{SocketAddr, TcpListener, TcpStream};
        use std::sync::Arc;
        use std::thread::JoinHandle;
        use std::time::{Duration, Instant};

        use openssl::asn1::Asn1Time;
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;
        use openssl::ssl::{Ssl, SslContext, SslMethod, SslVersion};
        use openssl::x509::{X509, X509NameBuilder};

        use super::super::*;

        const LEGACY_CIPHERS: &str = "ECDHE-RSA-AES256-SHA384:AES256-GCM-SHA384";

        /// Starts a server that accepts `connections` connections; after a successful handshake it
        /// waits for "ping!" and answers "pong!". Returns the address, the certificate (DER) and
        /// the server thread.
        fn server(connections: usize) -> (SocketAddr, Vec<u8>, JoinHandle<()>) {
            let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_text("CN", "old-server").unwrap();
            let name = name.build();
            let mut cert = X509::builder().unwrap();
            cert.set_version(2).unwrap();
            cert.set_subject_name(&name).unwrap();
            cert.set_issuer_name(&name).unwrap();
            cert.set_pubkey(&key).unwrap();
            cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
                .unwrap();
            cert.sign(&key, MessageDigest::sha256()).unwrap();
            let cert = cert.build();
            let der = cert.to_der().unwrap();

            let mut ctx = SslContext::builder(SslMethod::tls_server()).unwrap();
            ctx.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
            ctx.set_cipher_list(LEGACY_CIPHERS).unwrap();
            ctx.set_certificate(&cert).unwrap();
            ctx.set_private_key(&key).unwrap();
            let ctx = ctx.build();

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let thread = std::thread::spawn(move || {
                for _ in 0..connections {
                    let (stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let Ok(mut tls) = Ssl::new(&ctx).unwrap().accept(stream) else {
                        continue;
                    };
                    let mut ping = [0u8; 5];
                    if tls.read_exact(&mut ping).is_ok() && &ping == b"ping!" {
                        // An answer with a delay, so that the client manages to see the lack of
                        // data.
                        std::thread::sleep(Duration::from_millis(100));
                        let _ = tls.write_all(b"pong!");
                    }
                }
            });
            (addr, der, thread)
        }

        fn client_stream(addr: SocketAddr) -> TcpStream {
            let stream = TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
        }

        #[test]
        fn rustls_fails_in_a_way_that_asks_for_system_tls() {
            let (addr, _, thread) = server(1);
            let client = rustls::ClientConnection::new(
                Arc::new(crate::tls_client_config()),
                "localhost".try_into().unwrap(),
            )
            .unwrap();
            let mut tls = rustls::StreamOwned::new(client, client_stream(addr));
            let err = tls.flush().unwrap_err();
            assert!(wants_system_tls(&err), "{err:?}");
            drop(tls);
            thread.join().unwrap();
        }

        #[test]
        fn system_tls_connects_and_works_in_polling_mode() {
            let (addr, der, thread) = server(1);
            let sock = Sock::new(client_stream(addr), Duration::from_secs(5));
            let system = connect_system(sock, "localhost").unwrap();
            assert_eq!(system.cert, der);
            assert!(system.summary.contains("TLSv1.2"), "{}", system.summary);
            let mut tls = Tls::System(Box::new(system.stream));

            // Polling mode of the session: a read without data is `WouldBlock`, not a connection
            // error.
            tls.sock_mut().set_polling().unwrap();
            let mut buf = [0u8; 16];
            let err = tls.read(&mut buf).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

            tls.write_all(b"ping!").unwrap();
            tls.flush().unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut got = Vec::new();
            while got.len() < 5 {
                match tls.read(&mut buf) {
                    Ok(0) => panic!("the server closed the connection"),
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "no response from the server");
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(e) => panic!("{e}"),
                }
            }
            assert_eq!(got, b"pong!");
            drop(tls);
            thread.join().unwrap();
        }
    }
}
