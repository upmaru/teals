//! Shared pieces of the fuzz targets: a server session with a test identity,
//! an in-memory rustls client, and the checks every `feed` result must pass.

#![forbid(unsafe_code)]

use std::sync::Arc;

use teals_core::config::{Verify, build};
use teals_core::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use teals_core::rustls::crypto::aws_lc_rs::{self, kx_group};
use teals_core::rustls::crypto::{CryptoProvider, verify_tls13_signature};
use teals_core::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use teals_core::rustls::{
    self, ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme,
};
use teals_core::session::{EncryptError, Failed, Fed, MAX_INPUT, ReadState, Reason, Session};

const CERT: &[u8] = include_bytes!("../../../../../test/fixtures/identity/ec-p256/cert.pem");
const KEY: &[u8] = include_bytes!("../../../../../test/fixtures/identity/ec-p256/key.pem");

/// A server session that asks for no client certificate and offers ALPN.
pub fn server() -> Session {
    let config = build(CERT, KEY, Verify::None, None, vec![b"http/1.1".to_vec()]).unwrap();
    Session::new(Arc::new(config)).unwrap()
}

/// A TLS 1.3 client that trusts any server and offers both groups.
pub fn client(prefer_hybrid: bool) -> ClientConnection {
    let mut groups = vec![kx_group::X25519MLKEM768, kx_group::X25519];
    if !prefer_hybrid {
        groups.swap(0, 1);
    }
    let provider = Arc::new(CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    });
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyServer(provider)))
        .with_no_client_auth();
    let name = ServerName::try_from("localhost").unwrap();
    let mut client = ClientConnection::new(Arc::new(config), name).unwrap();
    client.set_buffer_limit(None);
    client
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn session_can_negotiate_both_groups() {
        for (prefer_hybrid, expected) in [
            (false, NamedGroup::X25519),
            (true, NamedGroup::X25519MLKEM768),
        ] {
            let mut client = client(prefer_hybrid);
            let mut driver = Driver::new(server());
            while client.is_handshaking() || driver.session.is_handshaking() {
                let mut out = Vec::new();
                while client.wants_write() {
                    client.write_tls(&mut out).unwrap();
                }
                let response = driver.feed(&out, out.len());
                let mut response = response.as_slice();
                while !response.is_empty() {
                    client.read_tls(&mut response).unwrap();
                    client.process_new_packets().unwrap();
                }
            }
            assert_eq!(
                client
                    .negotiated_key_exchange_group()
                    .map(|group| group.name()),
                Some(expected)
            );
        }
    }
}

#[derive(Debug)]
struct AnyServer(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyServer {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Drives a session the way the NIF does, at most `MAX_INPUT` bytes per call,
/// and checks every result against what came before.
pub struct Driver {
    pub session: Session,
    pub plaintext: Vec<u8>,
    read_closed: bool,
    write_closed: bool,
    failed: bool,
}

impl Driver {
    pub fn new(session: Session) -> Self {
        Driver {
            session,
            plaintext: Vec::new(),
            read_closed: false,
            write_closed: false,
            failed: false,
        }
    }

    /// Feeds `input` in pieces of `split` bytes (1 to `MAX_INPUT`) and returns
    /// the ciphertext the session produced.
    pub fn feed(&mut self, input: &[u8], split: usize) -> Vec<u8> {
        let split = split.clamp(1, MAX_INPUT);
        let mut out = Vec::new();
        for chunk in input.chunks(split) {
            let result = self.session.feed(chunk);
            out.extend(self.check(result));
        }
        out
    }

    fn check(&mut self, result: Result<Fed, Failed>) -> Vec<u8> {
        match result {
            Ok(fed) => {
                assert!(!self.failed, "a failed session fed again");
                if self.read_closed {
                    assert_eq!(fed, Fed::default(), "input after close_notify");
                }
                if self.write_closed {
                    assert!(fed.ciphertext.is_empty(), "output after close_notify");
                }
                self.read_closed = self.session.state() == ReadState::ReadClosed;
                self.plaintext.extend_from_slice(&fed.plaintext);
                fed.ciphertext
            }
            Err(failed) => {
                // Only feed fails a session, and only before the peer's
                // close_notify: input after it is ignored, never refused.
                assert!(!self.read_closed, "input after close_notify refused");
                if self.failed {
                    assert_eq!(failed.reason, Reason::Closed);
                }
                if self.failed || self.write_closed {
                    assert!(failed.ciphertext.is_empty(), "output after close_notify");
                }
                if self.failed {
                    assert!(failed.plaintext.is_empty(), "plaintext after failure");
                }
                self.failed = true;
                self.plaintext.extend_from_slice(&failed.plaintext);
                failed.ciphertext
            }
        }
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let plaintext = &plaintext[..plaintext.len().min(MAX_INPUT)];
        match self.session.encrypt(plaintext) {
            Ok(out) => {
                assert!(!self.failed && !self.write_closed);
                out
            }
            Err(EncryptError::Closed) => {
                assert!(self.failed);
                Vec::new()
            }
            Err(EncryptError::WriteClosed) => {
                assert!(self.write_closed && !self.failed);
                Vec::new()
            }
            Err(EncryptError::Handshaking) => {
                assert!(self.session.is_handshaking());
                Vec::new()
            }
        }
    }

    pub fn close_write(&mut self) -> Vec<u8> {
        let out = self.session.close_write();
        if self.failed || self.write_closed {
            assert!(out.is_empty(), "close_notify sent twice or after failure");
        }
        if !self.failed {
            self.write_closed = true;
        }
        out
    }
}
