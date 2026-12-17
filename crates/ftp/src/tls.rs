//! TLS for explicit FTPS. The certificate is not checked against certificate authorities: like
//! RDP, the user trusts the SHA-256 fingerprint of the server certificate on first use and the
//! program remembers it. The verifier checks the handshake signatures (the server must hold the
//! private key of the certificate), records the fingerprint of the first connection, and once it is
//! pinned accepts only the same certificate, on every later control and data connection.

use std::sync::{Arc, Mutex};

use sha2::{Digest as _, Sha256};
use suppaftp::tokio_rustls::rustls;
use suppaftp::tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use suppaftp::tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use suppaftp::tokio_rustls::rustls::{DigitallySignedStruct, SignatureScheme};

/// The certificate state shared by all connections of a session.
#[derive(Debug, Default)]
struct State {
    /// Digest of the accepted certificate; after it is set, any other certificate is refused.
    pinned: Option<[u8; 32]>,
    /// Digest of the last certificate seen (before pinning, the one to ask the user about).
    seen: Option<[u8; 32]>,
}

#[derive(Debug)]
pub(crate) struct Pinned {
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
    state: Mutex<State>,
}

impl Pinned {
    /// Takes the digest of the certificate of the last handshake (the first connection).
    pub(crate) fn take_seen(&self) -> Option<[u8; 32]> {
        self.state.lock().expect("certificate state").seen.take()
    }

    /// From now on only the certificate with this digest is accepted.
    pub(crate) fn pin(&self, digest: [u8; 32]) {
        self.state.lock().expect("certificate state").pinned = Some(digest);
    }
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let digest: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        let mut state = self.state.lock().expect("certificate state");
        if state.pinned.is_some_and(|p| p != digest) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        state.seen = Some(digest);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// TLS configuration of a session and its verifier (every control connection gets its own copy
/// with its own store of TLS sessions, see `secure` in `lib.rs`).
pub(crate) fn config() -> (Arc<rustls::ClientConfig>, Arc<Pinned>) {
    // The provider is chosen explicitly: with more than one in the build, rustls has no default
    // one. aws-lc-rs is the one russh already uses.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(Pinned {
        algorithms: provider.signature_verification_algorithms,
        state: Mutex::new(State::default()),
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("default TLS versions are supported by the provider")
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    (Arc::new(config), verifier)
}

/// Fingerprint in the form used for RDP certificates: upper-case hex bytes joined by `:`.
pub(crate) fn fingerprint(digest: &[u8; 32]) -> String {
    digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_look_like_the_rdp_ones() {
        let mut d = [0u8; 32];
        d[0] = 0xab;
        d[31] = 0x01;
        let f = fingerprint(&d);
        assert!(f.starts_with("AB:00:"));
        assert!(f.ends_with(":01"));
        assert_eq!(f.len(), 32 * 3 - 1);
    }

    #[test]
    fn a_pinned_certificate_refuses_others() {
        let (_, v) = config();
        let a = CertificateDer::from(vec![1u8, 2, 3]);
        let b = CertificateDer::from(vec![4u8, 5, 6]);
        let name = ServerName::try_from("example.org").unwrap();
        let now = UnixTime::now();
        assert!(v.verify_server_cert(&a, &[], &name, &[], now).is_ok());
        let seen = v.take_seen().unwrap();
        v.pin(seen);
        assert!(v.verify_server_cert(&a, &[], &name, &[], now).is_ok());
        assert!(v.verify_server_cert(&b, &[], &name, &[], now).is_err());
    }
}
