//! One TLS 1.3 server connection: a rustls `ServerConnection` driven without
//! I/O. The caller reads the socket, passes ciphertext to `feed` and writes
//! what comes back; it passes plaintext to `encrypt` and writes the result.

use std::io::{ErrorKind, Read, Write};
use std::sync::Arc;

use rustls::{ServerConfig, ServerConnection};

/// The most ciphertext or plaintext the NIF passes in one call, which bounds
/// the work of a call on a normal scheduler.
pub const MAX_INPUT: usize = 64 * 1024;

/// Where the read side stands after a `feed`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ReadState {
    Handshaking,
    Open,
    /// The peer sent `close_notify`. Our write side is unaffected.
    ReadClosed,
}

/// What `feed` produced: plaintext for the owner and ciphertext to send.
#[derive(Debug, Default, PartialEq)]
pub struct Fed {
    pub plaintext: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// A failure that ends the connection. `plaintext` holds the data of the
/// records before the one that failed, from this call; `ciphertext` holds the
/// alert to send, if rustls produced one.
#[derive(Debug, PartialEq)]
pub struct Failed {
    pub reason: Reason,
    pub plaintext: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Reason {
    /// rustls refused the input or the connection; the message is rustls's.
    Tls(String),
    /// The connection failed earlier.
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum EncryptError {
    Handshaking,
    /// We already sent `close_notify`.
    WriteClosed,
    /// The connection failed earlier.
    Closed,
}

pub struct Session {
    tls: ServerConnection,
    read_closed: bool,
    write_closed: bool,
    failed: bool,
}

impl Session {
    pub fn new(config: Arc<ServerConfig>) -> Result<Self, rustls::Error> {
        let mut tls = ServerConnection::new(config)?;
        // Every call drains what it produces and inputs are capped, so rustls
        // needs no limit of its own; with one, `write` could take a part.
        tls.set_buffer_limit(None);
        Ok(Session {
            tls,
            read_closed: false,
            write_closed: false,
            failed: false,
        })
    }

    pub fn is_handshaking(&self) -> bool {
        self.tls.is_handshaking()
    }

    pub fn state(&self) -> ReadState {
        if self.read_closed {
            ReadState::ReadClosed
        } else if self.tls.is_handshaking() {
            ReadState::Handshaking
        } else {
            ReadState::Open
        }
    }

    /// Processes ciphertext from the peer. Input after the peer's
    /// `close_notify` is discarded. On failure, the data of the records before
    /// the one that failed is returned with the alert.
    pub fn feed(&mut self, mut input: &[u8]) -> Result<Fed, Failed> {
        if self.failed {
            return Err(self.fail(Reason::Closed, Fed::default()));
        }
        let mut fed = Fed::default();
        while !input.is_empty() && !self.read_closed {
            match self.tls.read_tls(&mut input) {
                // rustls reads nothing only after `close_notify`, which ends
                // the loop first; never drop input silently.
                Ok(0) => return Err(self.fail_tls("input not consumed".into(), fed)),
                Ok(_) => {}
                Err(e) => return Err(self.fail_tls(e.to_string(), fed)),
            }
            match self.tls.process_new_packets() {
                Ok(io) => self.read_closed |= io.peer_has_closed(),
                Err(e) => {
                    // rustls keeps what it decrypted before the bad record.
                    let _ = self.read_plaintext(&mut fed.plaintext);
                    return Err(self.fail_tls(e.to_string(), fed));
                }
            }
            if let Err(e) = self.read_plaintext(&mut fed.plaintext) {
                return Err(self.fail_tls(e, fed));
            }
            self.drain(&mut fed.ciphertext);
        }
        Ok(fed)
    }

    fn read_plaintext(&mut self, out: &mut Vec<u8>) -> Result<(), String> {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match self.tls.reader().read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(e) => return Err(e.to_string()),
            }
        }
    }

    /// Encrypts application data. Allowed after the peer's `close_notify`,
    /// refused during the handshake and after our own.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, EncryptError> {
        if self.failed {
            return Err(EncryptError::Closed);
        }
        if self.write_closed {
            return Err(EncryptError::WriteClosed);
        }
        if self.tls.is_handshaking() {
            return Err(EncryptError::Handshaking);
        }
        // Without a buffer limit, rustls takes the whole slice.
        self.tls
            .writer()
            .write_all(plaintext)
            .map_err(|_| EncryptError::Closed)?;
        let mut out = Vec::with_capacity(plaintext.len() + 256);
        self.drain(&mut out);
        Ok(out)
    }

    /// Queues `close_notify` once and returns the ciphertext to send; later
    /// calls return nothing. Reading continues.
    pub fn close_write(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.write_closed && !self.failed {
            self.tls.send_close_notify();
            self.drain(&mut out);
            self.write_closed = true;
        }
        out
    }

    /// The client's leaf certificate in DER, once the handshake accepted one.
    pub fn peer_certificate(&self) -> Option<&[u8]> {
        if self.tls.is_handshaking() {
            return None;
        }
        self.tls
            .peer_certificates()
            .and_then(|chain| chain.first())
            .map(|leaf| leaf.as_ref())
    }

    /// The protocol ALPN selected, if any.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.tls.alpn_protocol()
    }

    /// Moves what rustls queued into `out`. Nothing may follow our
    /// `close_notify`, so after it the queue is emptied and discarded: a
    /// handshake message or alert produced by later input never reaches the
    /// peer.
    fn drain(&mut self, out: &mut Vec<u8>) {
        let mut discarded = Vec::new();
        let out = if self.write_closed {
            &mut discarded
        } else {
            out
        };
        while self.tls.wants_write() {
            // Writing to a Vec cannot fail or take nothing; stop if it does.
            match self.tls.write_tls(out) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }

    fn fail_tls(&mut self, message: String, mut fed: Fed) -> Failed {
        // rustls queues the alert for a failure it detected.
        self.drain(&mut fed.ciphertext);
        self.fail(Reason::Tls(message), fed)
    }

    fn fail(&mut self, reason: Reason, fed: Fed) -> Failed {
        self.failed = true;
        Failed {
            reason,
            plaintext: fed.plaintext,
            ciphertext: fed.ciphertext,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Verify, build};
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::client::{ClientSessionMemoryCache, ClientSessionStore, Resumption};
    use rustls::crypto::aws_lc_rs::{self, kx_group};
    use rustls::crypto::{
        ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup, verify_tls13_signature,
    };
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use rustls::{
        AlertDescription, ClientConfig, ClientConnection, DigitallySignedStruct, HandshakeKind,
        NamedGroup, SignatureScheme,
    };

    macro_rules! fixture {
        ($path:literal) => {
            include_bytes!(concat!("../../../../test/fixtures/", $path))
        };
    }

    const CERT: &[u8] = fixture!("identity/ec-p256/cert.pem");
    const KEY: &[u8] = fixture!("identity/ec-p256/key.pem");
    const CLIENT_CERT: &[u8] = fixture!("identity/rsa2048/cert.pem");
    const CLIENT_KEY: &[u8] = fixture!("identity/rsa2048/key.pem");

    /// The client trusts any server: these tests are about the server.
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

    fn server(verify: Verify, cacerts: Option<&[u8]>, alpn: &[&[u8]]) -> Session {
        let alpn = alpn.iter().map(|p| p.to_vec()).collect();
        Session::new(Arc::new(build(CERT, KEY, verify, cacerts, alpn).unwrap())).unwrap()
    }

    fn client(with_cert: bool, alpn: &[&[u8]]) -> ClientConnection {
        new_client(client_config(
            with_cert,
            alpn,
            &[kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
        ))
    }

    fn client_config(
        with_cert: bool,
        alpn: &[&[u8]],
        groups: &[&'static dyn SupportedKxGroup],
    ) -> ClientConfig {
        let provider = Arc::new(CryptoProvider {
            kx_groups: groups.to_vec(),
            ..aws_lc_rs::default_provider()
        });
        let builder = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyServer(provider)));
        let mut config = if with_cert {
            let chain = CertificateDer::pem_slice_iter(CLIENT_CERT)
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            let key = PrivateKeyDer::from_pem_slice(CLIENT_KEY).unwrap();
            builder.with_client_auth_cert(chain, key).unwrap()
        } else {
            builder.with_no_client_auth()
        };
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        config
    }

    fn new_client(config: ClientConfig) -> ClientConnection {
        let name = ServerName::try_from("localhost").unwrap();
        let mut client = ClientConnection::new(Arc::new(config), name).unwrap();
        client.set_buffer_limit(None);
        client
    }

    fn outgoing(client: &mut ClientConnection) -> Vec<u8> {
        let mut out = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut out).unwrap();
        }
        out
    }

    /// Gives ciphertext to the client and returns the plaintext it read and
    /// whether it saw `close_notify`.
    fn incoming(client: &mut ClientConnection, mut bytes: &[u8]) -> (Vec<u8>, bool) {
        let (mut plain, mut closed) = (Vec::new(), false);
        while !bytes.is_empty() {
            client.read_tls(&mut bytes).unwrap();
            client.process_new_packets().unwrap();
            match client.reader().read_to_end(&mut plain) {
                Ok(_) => closed = true,
                Err(e) => assert_eq!(e.kind(), ErrorKind::WouldBlock),
            }
        }
        (plain, closed)
    }

    fn handshake(client: &mut ClientConnection, server: &mut Session) {
        while client.is_handshaking() || server.is_handshaking() {
            let fed = server.feed(&outgoing(client)).unwrap();
            assert_drained(server);
            assert!(fed.plaintext.is_empty());
            incoming(client, &fed.ciphertext);
        }
        assert_eq!(server.state(), ReadState::Open);
    }

    /// Asserts that a call left no ciphertext or plaintext inside rustls for a
    /// later call to release.
    fn assert_drained(server: &mut Session) {
        assert!(!server.tls.wants_write(), "ciphertext left in rustls");
        let mut byte = [0u8; 1];
        match server.tls.reader().read(&mut byte) {
            Ok(0) => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            other => panic!("plaintext left in rustls: {other:?}"),
        }
    }

    #[test]
    fn handshake_alpn_and_data_both_ways() {
        let mut server = server(Verify::None, None, &[b"http/1.1"]);
        let mut client = client(false, &[b"h2", b"http/1.1"]);
        assert_eq!(server.encrypt(b"early"), Err(EncryptError::Handshaking));
        handshake(&mut client, &mut server);
        assert_eq!(server.alpn_protocol(), Some(&b"http/1.1"[..]));
        assert_eq!(server.peer_certificate(), None);

        client.writer().write_all(b"ping").unwrap();
        let fed = server.feed(&outgoing(&mut client)).unwrap();
        assert_eq!(fed.plaintext, b"ping");
        let reply = server.encrypt(&vec![7u8; MAX_INPUT]).unwrap();
        assert_eq!(incoming(&mut client, &reply), (vec![7u8; MAX_INPUT], false));
    }

    #[test]
    fn no_alpn_without_a_common_protocol_offer() {
        let mut server = server(Verify::None, None, &[b"http/1.1"]);
        let mut client = client(false, &[]);
        handshake(&mut client, &mut server);
        assert_eq!(server.alpn_protocol(), None);
    }

    #[test]
    fn client_preference_picks_the_group_without_a_retry() {
        let cases: &[&[&dyn SupportedKxGroup]] = &[
            &[kx_group::X25519MLKEM768, kx_group::X25519],
            &[kx_group::X25519, kx_group::X25519MLKEM768],
            &[kx_group::X25519MLKEM768],
            &[kx_group::X25519],
            &[kx_group::SECP256R1],
            &[kx_group::SECP384R1],
        ];
        for groups in cases {
            let mut client = new_client(client_config(false, &[], groups));
            let mut server = server(Verify::None, None, &[]);
            handshake(&mut client, &mut server);
            assert_key_exchange(&server, groups[0].name(), HandshakeKind::Full);
        }
    }

    #[test]
    fn hybrid_half_close_allows_the_server_to_reply() {
        let mut client = new_client(client_config(false, &[], &[kx_group::X25519MLKEM768]));
        let mut server = server(Verify::None, None, &[]);
        handshake(&mut client, &mut server);
        client.writer().write_all(b"ping").unwrap();
        client.send_close_notify();
        let fed = server.feed(&outgoing(&mut client)).unwrap();
        assert_eq!(fed.plaintext, b"ping");
        assert_eq!(server.state(), ReadState::ReadClosed);
        let reply = server.encrypt(b"pong").unwrap();
        assert_eq!(incoming(&mut client, &reply), (b"pong".to_vec(), false));
    }

    #[test]
    fn a_missing_preferred_hybrid_share_causes_one_retry() {
        let mut config = client_config(false, &[], &[kx_group::X25519MLKEM768, kx_group::X25519]);
        // Rustls keeps the supported_groups order and uses the hint to choose
        // which key share to send on the first flight.
        let store = Arc::new(ClientSessionMemoryCache::new(1));
        store.set_kx_hint(
            ServerName::try_from("localhost").unwrap(),
            NamedGroup::X25519,
        );
        config.resumption = Resumption::store(store);
        let mut client = new_client(config);
        let mut server = server(Verify::None, None, &[]);
        handshake(&mut client, &mut server);
        assert_key_exchange(
            &server,
            NamedGroup::X25519MLKEM768,
            HandshakeKind::FullWithHelloRetryRequest,
        );
    }

    #[test]
    fn no_common_group_fails_the_handshake() {
        let mut client = new_client(client_config(false, &[], &[kx_group::SECP256R1MLKEM768]));
        let mut server = server(Verify::None, None, &[]);
        assert_handshake_failure(&mut client, &mut server, AlertDescription::HandshakeFailure);
    }

    fn assert_key_exchange(server: &Session, expected: NamedGroup, kind: HandshakeKind) {
        assert_eq!(
            server
                .tls
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(expected)
        );
        assert_eq!(server.tls.handshake_kind(), Some(kind));
    }

    #[derive(Clone, Copy, Debug)]
    enum InvalidHybridShare {
        Truncated,
        Oversized,
        InvalidKey,
        Unselected,
    }

    // Rustls serializes these test shares into its own transcript, so it can
    // complete the X25519 handshake when the invalid share goes unused.
    impl SupportedKxGroup for InvalidHybridShare {
        fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
            let hybrid = kx_group::X25519MLKEM768.start()?;
            let mut invalid_share = hybrid.pub_key().to_vec();
            match self {
                Self::Truncated => {
                    invalid_share.pop();
                }
                Self::Oversized => invalid_share.push(0),
                Self::InvalidKey | Self::Unselected => {
                    // Corrupt the ML-KEM-768 key and preserve the X25519 share.
                    invalid_share[..1184].fill(0xff);
                }
            }
            let primary = match self {
                Self::Unselected => kx_group::X25519.start()?,
                _ => hybrid,
            };
            Ok(Box::new(ClientKeyShare {
                primary,
                invalid_share,
                case: *self,
            }))
        }

        fn name(&self) -> NamedGroup {
            match self {
                Self::Unselected => NamedGroup::X25519,
                _ => NamedGroup::X25519MLKEM768,
            }
        }
    }

    struct ClientKeyShare {
        primary: Box<dyn ActiveKeyExchange>,
        invalid_share: Vec<u8>,
        case: InvalidHybridShare,
    }

    impl ActiveKeyExchange for ClientKeyShare {
        fn complete(self: Box<Self>, peer_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
            self.primary.complete(peer_key)
        }

        fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
            match self.case {
                InvalidHybridShare::Unselected => {
                    Some((NamedGroup::X25519MLKEM768, &self.invalid_share))
                }
                _ => None,
            }
        }

        fn pub_key(&self) -> &[u8] {
            match self.case {
                InvalidHybridShare::Unselected => self.primary.pub_key(),
                _ => &self.invalid_share,
            }
        }

        fn group(&self) -> NamedGroup {
            self.primary.group()
        }
    }

    #[test]
    fn malformed_selected_hybrid_share_fails_with_illegal_parameter() {
        let groups: &[&'static dyn SupportedKxGroup] = &[
            &InvalidHybridShare::Truncated,
            &InvalidHybridShare::Oversized,
            &InvalidHybridShare::InvalidKey,
        ];
        for group in groups {
            let mut client = new_client(client_config(false, &[], &[*group]));
            let mut server = server(Verify::None, None, &[]);
            assert_handshake_failure(&mut client, &mut server, AlertDescription::IllegalParameter);
        }
    }

    #[test]
    fn an_invalid_unselected_share_does_not_prevent_x25519() {
        let mut client = new_client(client_config(
            false,
            &[],
            &[&InvalidHybridShare::Unselected, kx_group::X25519MLKEM768],
        ));
        let mut server = server(Verify::None, None, &[]);
        handshake(&mut client, &mut server);
        assert_key_exchange(&server, NamedGroup::X25519, HandshakeKind::Full);
    }

    fn assert_handshake_failure(
        client: &mut ClientConnection,
        server: &mut Session,
        alert: AlertDescription,
    ) {
        let failed = server.feed(&outgoing(client)).unwrap_err();
        assert!(matches!(failed.reason, Reason::Tls(_)), "{failed:?}");
        client.read_tls(&mut failed.ciphertext.as_slice()).unwrap();
        assert_eq!(
            client.process_new_packets().unwrap_err(),
            rustls::Error::AlertReceived(alert)
        );
        assert_eq!(server.feed(b"x").unwrap_err().reason, Reason::Closed);
        assert_eq!(server.encrypt(b"x"), Err(EncryptError::Closed));
        assert!(server.close_write().is_empty());
    }

    #[test]
    fn peer_close_notify_ends_only_reading() {
        let mut server = server(Verify::None, None, &[]);
        let mut client = client(false, &[]);
        handshake(&mut client, &mut server);

        // Data and close_notify in one read, then bytes after it.
        client.writer().write_all(b"last words").unwrap();
        client.send_close_notify();
        let mut input = outgoing(&mut client);
        input.extend_from_slice(b"trailing garbage after close_notify");
        let fed = server.feed(&input).unwrap();
        assert_eq!(fed.plaintext, b"last words");
        assert!(fed.ciphertext.is_empty(), "no close_notify in reply");
        assert_eq!(server.state(), ReadState::ReadClosed);

        // Later input is discarded without spinning.
        assert_eq!(server.feed(b"more garbage").unwrap(), Fed::default());
        assert_eq!(server.state(), ReadState::ReadClosed);

        // Writing still works and reaches the client.
        let reply = server.encrypt(b"reply after EOF").unwrap();
        assert_eq!(
            incoming(&mut client, &reply),
            (b"reply after EOF".to_vec(), false)
        );
    }

    #[test]
    fn close_write_ends_only_writing() {
        let mut server = server(Verify::None, None, &[]);
        let mut client = client(false, &[]);
        handshake(&mut client, &mut server);

        let data = server.encrypt(b"bye").unwrap();
        let notify = server.close_write();
        assert!(!notify.is_empty());
        assert!(server.close_write().is_empty(), "close_notify is sent once");
        assert_eq!(server.encrypt(b"late"), Err(EncryptError::WriteClosed));
        let (plain, closed) = incoming(&mut client, &[data, notify].concat());
        assert_eq!((plain.as_slice(), closed), (&b"bye"[..], true));

        // Reading continues after our close_notify.
        client.writer().write_all(b"still sending").unwrap();
        assert_eq!(
            server.feed(&outgoing(&mut client)).unwrap().plaintext,
            b"still sending"
        );
        assert_eq!(server.state(), ReadState::Open);
    }

    #[test]
    fn request_mode_returns_the_client_leaf() {
        let mut server = server(Verify::Request, None, &[]);
        let mut client = client(true, &[]);
        handshake(&mut client, &mut server);
        let leaf = CertificateDer::from_pem_slice(CLIENT_CERT).unwrap();
        assert_eq!(server.peer_certificate(), Some(leaf.as_ref()));

        let mut server = self::server(Verify::Request, None, &[]);
        let mut client = self::client(false, &[]);
        handshake(&mut client, &mut server);
        assert_eq!(server.peer_certificate(), None);
    }

    /// The CA names (DER) and signature schemes of a certificate request.
    type Asked = (Vec<Vec<u8>>, Vec<u16>);

    /// Records the server's certificate request, and sends no certificate.
    #[derive(Debug, Default)]
    struct CertificateRequest(std::sync::Mutex<Option<Asked>>);

    impl rustls::client::ResolvesClientCert for CertificateRequest {
        fn resolve(
            &self,
            names: &[&[u8]],
            schemes: &[SignatureScheme],
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            let names = names.iter().map(|n| n.to_vec()).collect();
            let schemes = schemes.iter().map(|&s| u16::from(s)).collect();
            *self.0.lock().unwrap() = Some((names, schemes));
            None
        }

        fn has_certs(&self) -> bool {
            true
        }
    }

    /// The CA names and signature schemes the server asks a client for, if
    /// it asks.
    fn certificate_request(verify: Verify, cacerts: Option<&[u8]>) -> Option<Asked> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let request = Arc::new(CertificateRequest::default());
        let config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyServer(provider)))
            .with_client_cert_resolver(request.clone());
        let name = ServerName::try_from("localhost").unwrap();
        let mut client = ClientConnection::new(Arc::new(config), name).unwrap();
        let mut server = server(verify, cacerts, &[]);
        let fed = server.feed(&outgoing(&mut client)).unwrap();
        incoming(&mut client, &fed.ciphertext);
        assert!(!client.is_handshaking());
        request.0.lock().unwrap().take()
    }

    #[test]
    fn certificate_request_by_mode() {
        let ca = fixture!("ca/cert.pem");
        assert_eq!(certificate_request(Verify::None, None), None);

        let (names, schemes) = certificate_request(Verify::Request, None).unwrap();
        assert!(names.is_empty(), "{names:?}");
        // The key types the spec supports have a scheme; P-521, Ed448 and
        // RSA-PSS keys (rsa_pss_pss_*) do not.
        for scheme in [
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
        ] {
            assert!(
                schemes.contains(&u16::from(scheme)),
                "{scheme:?} in {schemes:x?}"
            );
        }
        for scheme in [0x0603, 0x0808, 0x0809, 0x080a, 0x080b] {
            assert!(!schemes.contains(&scheme), "{scheme:#06x} in {schemes:x?}");
        }

        for verify in [Verify::Optional, Verify::Required] {
            let (names, request_schemes) = certificate_request(verify, Some(ca)).unwrap();
            assert_eq!(names.len(), 1, "{verify:?}");
            let ca_name = b"teals test CA";
            assert!(
                names[0].windows(ca_name.len()).any(|w| w == ca_name),
                "{verify:?}"
            );
            assert_eq!(request_schemes, schemes, "{verify:?}");
        }
    }

    #[test]
    fn handshake_failure_returns_the_alert_and_ends_the_connection() {
        let ca = fixture!("ca/cert.pem");
        let mut server = server(Verify::Required, Some(ca), &[]);
        let mut client = client(false, &[]);
        let fed = server.feed(&outgoing(&mut client)).unwrap();
        incoming(&mut client, &fed.ciphertext);
        let failed = server.feed(&outgoing(&mut client)).unwrap_err();
        assert!(matches!(failed.reason, Reason::Tls(_)), "{failed:?}");
        assert!(!failed.ciphertext.is_empty(), "an alert to send");
        assert_eq!(server.feed(b"x").unwrap_err().reason, Reason::Closed);
        assert_eq!(server.encrypt(b"x"), Err(EncryptError::Closed));
        assert!(server.close_write().is_empty());
    }

    #[test]
    fn corrupted_record_fails_with_an_alert() {
        let mut server = server(Verify::None, None, &[]);
        let mut client = client(false, &[]);
        handshake(&mut client, &mut server);
        client.writer().write_all(b"payload").unwrap();
        let mut record = outgoing(&mut client);
        let last = record.len() - 1;
        record[last] ^= 0x01;
        let failed = server.feed(&record).unwrap_err();
        assert!(matches!(failed.reason, Reason::Tls(_)), "{failed:?}");
        assert!(failed.plaintext.is_empty());
        assert!(!failed.ciphertext.is_empty());
    }

    // The records before a bad one in the same input are delivered with the
    // failure, as at the end of a truncated stream.
    #[test]
    fn records_before_a_corrupted_one_are_returned_with_the_failure() {
        for split in [1, 7, MAX_INPUT] {
            let mut server = server(Verify::None, None, &[]);
            let mut client = client(false, &[]);
            handshake(&mut client, &mut server);
            let mut input = Vec::new();
            for word in [&b"one"[..], b"two", b"three"] {
                client.writer().write_all(word).unwrap();
                input.extend(outgoing(&mut client));
            }
            client.writer().write_all(b"bad").unwrap();
            let mut bad = outgoing(&mut client);
            let last = bad.len() - 1;
            bad[last] ^= 0x01;
            input.extend(bad);

            let mut plain = Vec::new();
            let mut failed = None;
            for chunk in input.chunks(split) {
                match server.feed(chunk) {
                    Ok(fed) => plain.extend(fed.plaintext),
                    Err(f) => {
                        failed = Some(f);
                        break;
                    }
                }
            }
            let failed = failed.expect("the bad record fails");
            assert!(matches!(failed.reason, Reason::Tls(_)), "{failed:?}");
            assert!(!failed.ciphertext.is_empty(), "an alert to send");
            plain.extend(failed.plaintext);
            assert_eq!(plain, b"onetwothree", "split {split}");
            assert_drained(&mut server);
        }
    }

    #[test]
    fn a_full_input_is_decrypted_in_one_call() {
        let mut server = server(Verify::None, None, &[]);
        let mut client = client(false, &[]);
        handshake(&mut client, &mut server);
        let data: Vec<u8> = (0..4 * MAX_INPUT).map(|i| i as u8).collect();
        client.writer().write_all(&data).unwrap();
        let input = outgoing(&mut client);
        let mut plain = Vec::new();
        for chunk in input.chunks(MAX_INPUT) {
            plain.extend(server.feed(chunk).unwrap().plaintext);
        }
        assert_eq!(plain, data);

        // Nothing is left inside rustls for a later call to release.
        client.writer().write_all(&data[..MAX_INPUT / 2]).unwrap();
        let input = outgoing(&mut client);
        assert!(input.len() <= MAX_INPUT);
        assert_eq!(
            server.feed(&input).unwrap().plaintext,
            &data[..MAX_INPUT / 2]
        );
    }

    // Regression: once the peer's close_notify is processed, rustls reads no
    // more input. Each later call must return at once with nothing, never loop
    // on input rustls will not take, whatever the input and however the
    // close_notify was split.
    #[test]
    fn input_after_peer_close_notify_is_discarded_without_spinning() {
        let mut server = server(Verify::None, None, &[]);
        let mut client = client(false, &[]);
        handshake(&mut client, &mut server);

        client.writer().write_all(b"before").unwrap();
        let before = outgoing(&mut client);
        client.send_close_notify();
        let notify = outgoing(&mut client);
        // A well-framed application data record that does not decrypt.
        let after = [&[0x17, 0x03, 0x03, 0x00, 0x20][..], &[0xab; 0x20]].concat();

        let mut plain = server.feed(&before).unwrap().plaintext;
        for byte in &notify {
            let fed = server.feed(&[*byte]).unwrap();
            assert!(fed.ciphertext.is_empty(), "no close_notify in reply");
            plain.extend(fed.plaintext);
            assert_drained(&mut server);
        }
        assert_eq!(plain, b"before");
        assert_eq!(server.state(), ReadState::ReadClosed);

        let garbage = vec![0x17u8; MAX_INPUT];
        for input in [&after[..], &garbage[..]].iter().cycle().take(1000) {
            assert_eq!(server.feed(input).unwrap(), Fed::default());
            assert_drained(&mut server);
        }
        assert_eq!(server.state(), ReadState::ReadClosed);
        assert!(server.encrypt(b"reply").is_ok());
    }

    // Regression: after our close_notify nothing more may reach the peer, even
    // when its input makes rustls queue a message (a KeyUpdate reply, an alert,
    // the end of a handshake).
    #[test]
    fn nothing_is_written_after_our_close_notify() {
        let mut server = server(Verify::None, None, &[]);
        let mut client = client(false, &[]);
        handshake(&mut client, &mut server);
        let notify = server.close_write();
        assert_eq!(incoming(&mut client, &notify), (Vec::new(), true));

        // The peer keeps writing and asks for a key update.
        client.writer().write_all(b"one").unwrap();
        client.refresh_traffic_keys().unwrap();
        client.writer().write_all(b"two").unwrap();
        let fed = server.feed(&outgoing(&mut client)).unwrap();
        assert_eq!(fed.plaintext, b"onetwo");
        assert!(fed.ciphertext.is_empty(), "no KeyUpdate after close_notify");
        assert_drained(&mut server);

        client.send_close_notify();
        assert_eq!(server.feed(&outgoing(&mut client)).unwrap(), Fed::default());
        assert_eq!(server.state(), ReadState::ReadClosed);
        assert_eq!(server.encrypt(b"x"), Err(EncryptError::WriteClosed));
        assert!(server.close_write().is_empty());
        assert_drained(&mut server);
    }

    #[test]
    fn a_failure_after_our_close_notify_sends_no_alert() {
        let mut server = server(Verify::None, None, &[]);
        let mut client = client(false, &[]);
        handshake(&mut client, &mut server);
        assert!(!server.close_write().is_empty());

        client.writer().write_all(b"payload").unwrap();
        let mut record = outgoing(&mut client);
        let last = record.len() - 1;
        record[last] ^= 0x01;
        let failed = server.feed(&record).unwrap_err();
        assert!(matches!(failed.reason, Reason::Tls(_)), "{failed:?}");
        assert!(failed.ciphertext.is_empty(), "no alert after close_notify");
        assert_drained(&mut server);
    }

    #[test]
    fn close_write_during_the_handshake_is_the_last_write() {
        let mut server = server(Verify::None, None, &[]);
        let mut client = client(false, &[]);
        let fed = server.feed(&outgoing(&mut client)).unwrap();
        incoming(&mut client, &fed.ciphertext);
        assert!(!server.close_write().is_empty());

        // The client's Finished would complete the handshake and could make
        // rustls send session tickets.
        let ciphertext = match server.feed(&outgoing(&mut client)) {
            Ok(fed) => fed.ciphertext,
            Err(failed) => failed.ciphertext,
        };
        assert!(ciphertext.is_empty(), "nothing after close_notify");
        assert_drained(&mut server);
    }

    // A KeyUpdate request while our write side is open: rustls holds the
    // reply until our next record, which carries it, and the client follows.
    #[test]
    fn key_update_reply_goes_out_with_the_next_record() {
        let mut server = server(Verify::None, None, &[]);
        let mut client = client(false, &[]);
        handshake(&mut client, &mut server);

        client.refresh_traffic_keys().unwrap();
        client.writer().write_all(b"rekeyed").unwrap();
        let fed = server.feed(&outgoing(&mut client)).unwrap();
        assert_eq!(fed.plaintext, b"rekeyed");
        assert_drained(&mut server);

        let reply = server.encrypt(b"reply").unwrap();
        assert_drained(&mut server);
        assert_eq!(incoming(&mut client, &reply), (b"reply".to_vec(), false));
        client.writer().write_all(b"again").unwrap();
        assert_eq!(
            server.feed(&outgoing(&mut client)).unwrap().plaintext,
            b"again"
        );
    }

    // The peer asks for a key update, then sends close_notify: after read EOF
    // our reply carries the update, and the peer, half-closed, reads it.
    #[test]
    fn key_update_before_the_peer_close_notify_is_answered_after_it() {
        let mut server = server(Verify::None, None, &[]);
        let mut client = client(false, &[]);
        handshake(&mut client, &mut server);

        client.refresh_traffic_keys().unwrap();
        client.writer().write_all(b"request").unwrap();
        client.send_close_notify();
        let fed = server.feed(&outgoing(&mut client)).unwrap();
        assert_eq!(fed.plaintext, b"request");
        assert!(fed.ciphertext.is_empty(), "the answer waits for a record");
        assert_eq!(server.state(), ReadState::ReadClosed);
        assert_drained(&mut server);

        let mut reply = server.encrypt(b"reply").unwrap();
        reply.extend(server.close_write());
        assert_drained(&mut server);
        assert_eq!(incoming(&mut client, &reply), (b"reply".to_vec(), true));
    }

    // The peer's key update request is still unanswered when we send
    // close_notify: the peer reads a clean close_notify.
    #[test]
    fn close_notify_after_an_unanswered_key_update() {
        let mut server = server(Verify::None, None, &[]);
        let mut client = client(false, &[]);
        handshake(&mut client, &mut server);

        client.refresh_traffic_keys().unwrap();
        client.writer().write_all(b"rekeyed").unwrap();
        assert_eq!(
            server.feed(&outgoing(&mut client)).unwrap().plaintext,
            b"rekeyed"
        );
        let notify = server.close_write();
        assert_drained(&mut server);
        assert_eq!(incoming(&mut client, &notify), (Vec::new(), true));

        // The peer goes on with its new keys.
        client.writer().write_all(b"more").unwrap();
        let fed = server.feed(&outgoing(&mut client)).unwrap();
        assert_eq!(fed.plaintext, b"more");
        assert!(fed.ciphertext.is_empty(), "nothing after close_notify");
    }

    #[test]
    fn input_split_at_every_byte() {
        let mut server = server(Verify::None, None, &[]);
        let mut client = client(false, &[]);
        handshake(&mut client, &mut server);
        client.writer().write_all(b"split").unwrap();
        let mut plain = Vec::new();
        for byte in outgoing(&mut client) {
            plain.extend(server.feed(&[byte]).unwrap().plaintext);
        }
        assert_eq!(plain, b"split");
    }
}
