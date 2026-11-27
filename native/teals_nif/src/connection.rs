//! One TLS 1.3 server connection: a rustls `ServerConnection` driven without
//! I/O. Elixir reads the socket, passes ciphertext to `feed` and writes what
//! comes back; it passes plaintext to `encrypt` and writes the result.
//!
//! Each call takes at most `MAX_INPUT` bytes, so its work is bounded. Input
//! that completes the handshake runs on a dirty CPU scheduler
//! (`feed_handshake`); `feed` refuses to run while the handshake is in
//! progress.

use std::io::{ErrorKind, Read, Write};
use std::sync::{Arc, Mutex, MutexGuard};

use rustler::{Binary, Encoder, Env, NewBinary, Resource, ResourceArc, Term};
use rustls::{ServerConfig, ServerConnection};

use crate::config::Config;

/// The most ciphertext `feed` or plaintext `encrypt` takes in one call.
pub const MAX_INPUT: usize = 64 * 1024;

mod atoms {
    rustler::atoms! {
        ok, error, tls, handshaking, open, read_closed, write_closed, closed,
    }
}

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

/// A failure that ends the connection. `ciphertext` holds the alert to send,
/// if rustls produced one.
#[derive(Debug, PartialEq)]
pub struct Failed {
    pub reason: Reason,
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
    /// `close_notify` is discarded.
    pub fn feed(&mut self, mut input: &[u8]) -> Result<Fed, Failed> {
        if self.failed {
            return Err(self.fail(Reason::Closed, Vec::new()));
        }
        let mut fed = Fed::default();
        while !input.is_empty() && !self.read_closed {
            match self.tls.read_tls(&mut input) {
                // rustls reads nothing only after `close_notify`, which ends
                // the loop first; never drop input silently.
                Ok(0) => {
                    return Err(self.fail_tls("input not consumed".into(), fed.ciphertext));
                }
                Ok(_) => {}
                Err(e) => return Err(self.fail_tls(e.to_string(), fed.ciphertext)),
            }
            match self.tls.process_new_packets() {
                Ok(io) => self.read_closed |= io.peer_has_closed(),
                Err(e) => return Err(self.fail_tls(e.to_string(), fed.ciphertext)),
            }
            if let Err(e) = self.read_plaintext(&mut fed.plaintext) {
                return Err(self.fail_tls(e, fed.ciphertext));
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
            self.write_closed = true;
            self.tls.send_close_notify();
            self.drain(&mut out);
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

    fn drain(&mut self, out: &mut Vec<u8>) {
        while self.tls.wants_write() {
            // Writing to a Vec cannot fail.
            if self.tls.write_tls(out).is_err() {
                break;
            }
        }
    }

    fn fail_tls(&mut self, message: String, mut ciphertext: Vec<u8>) -> Failed {
        // rustls queues the alert for a failure it detected.
        self.drain(&mut ciphertext);
        self.fail(Reason::Tls(message), ciphertext)
    }

    fn fail(&mut self, reason: Reason, ciphertext: Vec<u8>) -> Failed {
        self.failed = true;
        Failed { reason, ciphertext }
    }
}

pub struct Connection(Mutex<Session>);

#[rustler::resource_impl]
impl Resource for Connection {}

impl Connection {
    fn lock(&self) -> Result<MutexGuard<'_, Session>, rustler::Error> {
        // A panic while the lock was held leaves the session unusable.
        self.0
            .lock()
            .map_err(|_| rustler::Error::RaiseAtom("poisoned"))
    }
}

fn binary<'a>(env: Env<'a>, bytes: &[u8]) -> Binary<'a> {
    NewBinary::from_slice(env, bytes).into()
}

fn bounded(input: &Binary) -> Result<(), rustler::Error> {
    if input.len() > MAX_INPUT {
        Err(rustler::Error::BadArg)
    } else {
        Ok(())
    }
}

impl Encoder for ReadState {
    fn encode<'a>(&self, env: Env<'a>) -> Term<'a> {
        match self {
            ReadState::Handshaking => atoms::handshaking().encode(env),
            ReadState::Open => atoms::open().encode(env),
            ReadState::ReadClosed => atoms::read_closed().encode(env),
        }
    }
}

impl Encoder for Reason {
    fn encode<'a>(&self, env: Env<'a>) -> Term<'a> {
        match self {
            Reason::Tls(message) => (atoms::tls(), message).encode(env),
            Reason::Closed => atoms::closed().encode(env),
        }
    }
}

impl Encoder for EncryptError {
    fn encode<'a>(&self, env: Env<'a>) -> Term<'a> {
        match self {
            EncryptError::Handshaking => atoms::handshaking().encode(env),
            EncryptError::WriteClosed => atoms::write_closed().encode(env),
            EncryptError::Closed => atoms::closed().encode(env),
        }
    }
}

#[rustler::nif]
fn connection_new(env: Env, config: ResourceArc<Config>) -> Term {
    match Session::new(config.inner.clone()) {
        Ok(session) => (
            atoms::ok(),
            ResourceArc::new(Connection(Mutex::new(session))),
        )
            .encode(env),
        Err(e) => (atoms::error(), Reason::Tls(e.to_string())).encode(env),
    }
}

fn feed_term<'a>(
    env: Env<'a>,
    conn: &Connection,
    input: &Binary,
    dirty: bool,
) -> Result<Term<'a>, rustler::Error> {
    bounded(input)?;
    let mut session = conn.lock()?;
    if !dirty && session.is_handshaking() {
        return Err(rustler::Error::BadArg);
    }
    Ok(match session.feed(input) {
        Ok(fed) => (
            atoms::ok(),
            binary(env, &fed.plaintext),
            binary(env, &fed.ciphertext),
            session.state(),
        )
            .encode(env),
        Err(failed) => (
            atoms::error(),
            failed.reason,
            binary(env, &failed.ciphertext),
        )
            .encode(env),
    })
}

/// `feed` for the handshake, on a dirty CPU scheduler: signatures and
/// certificate checks can take milliseconds.
#[rustler::nif(schedule = "DirtyCpu")]
fn feed_handshake<'a>(
    env: Env<'a>,
    conn: ResourceArc<Connection>,
    input: Binary,
) -> Result<Term<'a>, rustler::Error> {
    feed_term(env, &conn, &input, true)
}

/// Returns `{:ok, plaintext, ciphertext, state}` or
/// `{:error, reason, ciphertext}`; raises `badarg` during the handshake or for
/// input over 64 KiB.
#[rustler::nif]
fn feed<'a>(
    env: Env<'a>,
    conn: ResourceArc<Connection>,
    input: Binary,
) -> Result<Term<'a>, rustler::Error> {
    if conn.lock()?.is_handshaking() {
        return Err(rustler::Error::BadArg);
    }
    feed_term(env, &conn, &input, true)
}

/// Returns `{:ok, ciphertext}` or `{:error, :handshaking | :write_closed |
/// :closed}`; raises `badarg` for input over 64 KiB.
#[rustler::nif]
fn encrypt<'a>(
    env: Env<'a>,
    conn: ResourceArc<Connection>,
    plaintext: Binary,
) -> Result<Term<'a>, rustler::Error> {
    bounded(&plaintext)?;
    let mut session = conn.lock()?;
    Ok(match session.encrypt(&plaintext) {
        Ok(out) => (atoms::ok(), binary(env, &out)).encode(env),
        Err(e) => (atoms::error(), e).encode(env),
    })
}

/// Returns the ciphertext carrying `close_notify`, empty after the first call.
#[rustler::nif]
fn close_write<'a>(
    env: Env<'a>,
    conn: ResourceArc<Connection>,
) -> Result<Binary<'a>, rustler::Error> {
    let out = conn.lock()?.close_write();
    Ok(binary(env, &out))
}

#[rustler::nif]
fn peer_certificate<'a>(
    env: Env<'a>,
    conn: ResourceArc<Connection>,
) -> Result<Option<Binary<'a>>, rustler::Error> {
    let session = conn.lock()?;
    Ok(session.peer_certificate().map(|der| binary(env, der)))
}

#[rustler::nif]
fn alpn_protocol<'a>(
    env: Env<'a>,
    conn: ResourceArc<Connection>,
) -> Result<Option<Binary<'a>>, rustler::Error> {
    let session = conn.lock()?;
    Ok(session.alpn_protocol().map(|p| binary(env, p)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Verify, build};
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{CryptoProvider, verify_tls13_signature};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};

    macro_rules! fixture {
        ($path:literal) => {
            include_bytes!(concat!("../../../test/fixtures/", $path))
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
        let provider = Arc::new(rustls::crypto::ring::default_provider());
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
            assert!(fed.plaintext.is_empty());
            incoming(client, &fed.ciphertext);
        }
        assert_eq!(server.state(), ReadState::Open);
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
        assert!(!failed.ciphertext.is_empty());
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
