//! Dwie drogi TLS klienta RDP: rustls i biblioteka systemowa.
//!
//! Zwykłą drogą jest rustls. W TLS 1.2 zna on tylko wymianę ECDHE z szyframi AES-GCM
//! i ChaCha20-Poly1305, a Windows Server 2012 R2 i starsze mają dla certyfikatu RSA wyłącznie
//! ECDHE z AES-CBC albo wymianę RSA i DHE. Taki serwer nie ma z rustls wspólnego zestawu szyfrów
//! i zrywa połączenie w trakcie uzgadniania (na Windows błąd 10054). Wtedy proces łączy się drugi
//! raz i uzgadnia TLS biblioteką systemową, tak jak klient Microsoftu: Schannel na Windows,
//! OpenSSL na pozostałych systemach. Wersje TLS i szyfry tej drogi wyznacza konfiguracja systemu,
//! proces niczego w niej nie obniża.
//!
//! Zasada zaufania jest na obu drogach ta sama: łańcucha certyfikatu nie oceniamy (serwery RDP mają
//! zwykle certyfikaty samopodpisane), o zaufaniu decyduje odcisk potwierdzony przez użytkownika,
//! a samo uzgadnianie TLS dowodzi, że serwer ma klucz prywatny z przedstawionego certyfikatu.

use std::io::{self, Read, Write};

use tokio_rustls::rustls;

use crate::sock::Sock;

pub(crate) type RustlsStream = rustls::StreamOwned<rustls::ClientConnection, Sock>;

/// Połączenie TLS sesji RDP.
pub(crate) enum Tls {
    Rustls(Box<RustlsStream>),
    System(Box<system::Stream>),
}

impl Tls {
    /// Gniazdo pod TLS (przełączanie między odpytywaniem a odczytem z limitem czasu).
    pub(crate) fn sock_mut(&mut self) -> &mut Sock {
        match self {
            Tls::Rustls(s) => &mut s.sock,
            Tls::System(s) => s.sock_mut(),
        }
    }
}

impl Read for Tls {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Tls::Rustls(s) => s.read(buf),
            Tls::System(s) => s.read(buf),
        }
    }
}

impl Write for Tls {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Tls::Rustls(s) => s.write(buf),
            Tls::System(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Tls::Rustls(s) => s.flush(),
            Tls::System(s) => s.flush(),
        }
    }
}

/// Czy nieudane uzgadnianie rustls wygląda na serwer bez wspólnej wersji TLS albo zestawu szyfrów.
/// Tylko wtedy jest sens próbować biblioteki systemowej: błąd certyfikatu albo podpisu uzgadniania
/// zostaje błędem, bo druga próba nie może go "naprawić".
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
    // Schannel bez wspólnego zestawu szyfrów nie wysyła alertu, tylko zamyka albo zrywa połączenie.
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
    )
}

/// Wynik uzgadniania biblioteką systemową.
pub(crate) struct SystemTls {
    pub(crate) stream: system::Stream,
    /// Certyfikat serwera (DER).
    pub(crate) cert: Vec<u8>,
    /// Opis do dziennika: biblioteka, wersja TLS i szyfr, jeśli biblioteka je podaje.
    pub(crate) summary: String,
}

/// Uzgadnia TLS biblioteką systemową. `host` służy tylko jako nazwa serwera (SNI).
pub(crate) fn connect_system(sock: Sock, host: &str) -> anyhow::Result<SystemTls> {
    system::connect(sock, host)
}

/// Nazwa biblioteki systemowej do komunikatów.
pub(crate) const SYSTEM_NAME: &str = system::NAME;

/// Adres IP nie jest nazwą serwera: w SNI wolno wysłać tylko nazwę DNS.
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
        // Łańcucha nie oceniamy (patrz opis modułu). Podpis wymiany kluczy i komunikat Finished
        // OpenSSL sprawdza zawsze, niezależnie od tego ustawienia.
        builder.set_verify(SslVerifyMode::NONE);
        // CredSSP nie wspiera wznawiania sesji TLS.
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
            // Łańcucha nie oceniamy (patrz opis modułu): wynik oceny systemu jest pomijany, a samo
            // uzgadnianie i tak dowodzi posiadania klucza prywatnego z certyfikatu.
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
        assert!(is_dns_name("serwer.example"));
        assert!(!is_dns_name("192.0.2.10"));
        assert!(!is_dns_name("2001:db8::1"));
    }

    /// Serwer TLS jak Windows Server 2012 R2 z certyfikatem RSA: najwyżej TLS 1.2 i tylko zestawy,
    /// których rustls nie zna (ECDHE z AES-CBC oraz wymiana RSA z AES-GCM).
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

        /// Uruchamia serwer, który przyjmuje `connections` połączeń; po udanym uzgodnieniu czeka
        /// na "ping!" i odpowiada "pong!". Zwraca adres, certyfikat (DER) i wątek serwera.
        fn server(connections: usize) -> (SocketAddr, Vec<u8>, JoinHandle<()>) {
            let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_text("CN", "stary-serwer").unwrap();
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
                        // Odpowiedź z opóźnieniem, żeby klient zdążył zobaczyć brak danych.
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

            // Tryb odpytywania sesji: odczyt bez danych to `WouldBlock`, a nie błąd połączenia.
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
                    Ok(0) => panic!("serwer zamknął połączenie"),
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "brak odpowiedzi serwera");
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
