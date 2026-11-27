//! The server configuration handle: a rustls `ServerConfig` built once and
//! shared by every connection. Key material never leaves it.

use std::sync::Arc;

use rustler::{Atom, Binary, Encoder, Env, Resource, ResourceArc, Term};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{CryptoProvider, verify_tls13_signature_with_raw_key};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    DigitallySignedStruct, DistinguishedName, Error, InconsistentKeys, RootCertStore, ServerConfig,
    SignatureScheme,
};

use crate::der;

mod atoms {
    rustler::atoms! {
        ok, error, none, request, optional, required, tls,
        no_certificate, invalid_certificate, invalid_key, key_mismatch, unsupported_key,
        no_cacerts, invalid_cacerts, unexpected_cacerts, invalid_verify,
    }
}

pub struct Config {
    #[allow(dead_code)] // read by the connection NIFs of later tasks
    pub(crate) inner: Arc<ServerConfig>,
}

#[rustler::resource_impl]
impl Resource for Config {}

#[derive(Debug, PartialEq)]
enum ConfigError {
    NoCertificate,
    InvalidCertificate,
    InvalidKey,
    KeyMismatch,
    UnsupportedKey(String),
    NoCacerts,
    InvalidCacerts,
    UnexpectedCacerts,
    InvalidVerify,
    Tls(String),
}

impl Encoder for ConfigError {
    fn encode<'a>(&self, env: Env<'a>) -> Term<'a> {
        match self {
            ConfigError::NoCertificate => atoms::no_certificate().encode(env),
            ConfigError::InvalidCertificate => atoms::invalid_certificate().encode(env),
            ConfigError::InvalidKey => atoms::invalid_key().encode(env),
            ConfigError::KeyMismatch => atoms::key_mismatch().encode(env),
            ConfigError::UnsupportedKey(key) => (atoms::unsupported_key(), key).encode(env),
            ConfigError::NoCacerts => atoms::no_cacerts().encode(env),
            ConfigError::InvalidCacerts => atoms::invalid_cacerts().encode(env),
            ConfigError::UnexpectedCacerts => atoms::unexpected_cacerts().encode(env),
            ConfigError::InvalidVerify => atoms::invalid_verify().encode(env),
            ConfigError::Tls(message) => (atoms::tls(), message).encode(env),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Verify {
    None,
    Request,
    Optional,
    Required,
}

/// Builds a configuration. `cacerts` is required for `:optional` and
/// `:required` and refused otherwise; `alpn` lists protocols in preference
/// order.
#[rustler::nif(schedule = "DirtyCpu")]
fn config_new<'a>(
    env: Env<'a>,
    cert_pem: Binary,
    key_pem: Binary,
    verify: Atom,
    cacerts_pem: Option<Binary>,
    alpn: Vec<Binary>,
) -> Term<'a> {
    let verify = if verify == atoms::none() {
        Verify::None
    } else if verify == atoms::request() {
        Verify::Request
    } else if verify == atoms::optional() {
        Verify::Optional
    } else if verify == atoms::required() {
        Verify::Required
    } else {
        return (atoms::error(), ConfigError::InvalidVerify).encode(env);
    };
    let alpn = alpn.iter().map(|p| p.as_slice().to_vec()).collect();
    match build(&cert_pem, &key_pem, verify, cacerts_pem.as_deref(), alpn) {
        Ok(config) => (
            atoms::ok(),
            ResourceArc::new(Config {
                inner: Arc::new(config),
            }),
        )
            .encode(env),
        Err(reason) => (atoms::error(), reason).encode(env),
    }
}

fn build(
    cert_pem: &[u8],
    key_pem: &[u8],
    verify: Verify,
    cacerts_pem: Option<&[u8]>,
    alpn: Vec<Vec<u8>>,
) -> Result<ServerConfig, ConfigError> {
    let chain = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ConfigError::InvalidCertificate)?;
    let leaf = chain.first().ok_or(ConfigError::NoCertificate)?;
    let kind = der::spki(leaf)
        .and_then(der::key_kind)
        .ok_or(ConfigError::InvalidCertificate)?;
    if !kind.server_supported() {
        return Err(ConfigError::UnsupportedKey(kind.describe()));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|_| ConfigError::InvalidKey)?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| ConfigError::Tls(e.to_string()))?;

    let builder = match (verify, cacerts_pem) {
        (Verify::None, None) => builder.with_no_client_auth(),
        (Verify::Request, None) => builder.with_client_cert_verifier(Arc::new(AnyCertificate {
            provider: provider.clone(),
        })),
        (Verify::None | Verify::Request, Some(_)) => return Err(ConfigError::UnexpectedCacerts),
        (Verify::Optional | Verify::Required, None) => return Err(ConfigError::NoCacerts),
        (Verify::Optional | Verify::Required, Some(pem)) => {
            let mut roots = RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(pem) {
                let cert = cert.map_err(|_| ConfigError::InvalidCacerts)?;
                roots.add(cert).map_err(|_| ConfigError::InvalidCacerts)?;
            }
            if roots.is_empty() {
                return Err(ConfigError::NoCacerts);
            }
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone());
            let verifier = if verify == Verify::Optional {
                verifier.allow_unauthenticated()
            } else {
                verifier
            };
            let verifier = verifier.build().map_err(|_| ConfigError::InvalidCacerts)?;
            builder.with_client_cert_verifier(verifier)
        }
    };

    let mut config = builder.with_single_cert(chain, key).map_err(|e| match e {
        Error::InconsistentKeys(InconsistentKeys::KeyMismatch) => ConfigError::KeyMismatch,
        Error::General(_) => ConfigError::InvalidKey,
        other => ConfigError::Tls(other.to_string()),
    })?;
    config.alpn_protocols = alpn;
    Ok(config)
}

/// `verify: :request`: asks for a certificate naming no CA, accepts any, and
/// checks only that the client proves the key in it. The key is read from the
/// certificate's SubjectPublicKeyInfo alone, so the certificate's version,
/// extensions and validity do not matter, as with the OTP gateway's
/// accept-anything `verify_fun`.
#[derive(Debug)]
struct AnyCertificate {
    provider: Arc<CryptoProvider>,
}

impl ClientCertVerifier for AnyCertificate {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 is not offered".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let spki = der::spki(cert).ok_or(Error::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ))?;
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(spki),
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! fixture {
        ($path:literal) => {
            include_bytes!(concat!("../../../test/fixtures/", $path))
        };
    }

    fn identity(cert: &[u8], key: &[u8], verify: Verify) -> Result<ServerConfig, ConfigError> {
        build(cert, key, verify, None, vec![])
    }

    #[test]
    fn supported_identities_build() {
        let cases: [(&[u8], &[u8]); 6] = [
            (
                fixture!("identity/ec-p256/cert.pem"),
                fixture!("identity/ec-p256/key.pem"),
            ),
            (
                fixture!("identity/ec-p384/cert.pem"),
                fixture!("identity/ec-p384/key.pem"),
            ),
            (
                fixture!("identity/rsa2048/cert.pem"),
                fixture!("identity/rsa2048/key.pem"),
            ),
            (
                fixture!("identity/rsa4096/cert.pem"),
                fixture!("identity/rsa4096/key.pem"),
            ),
            (
                fixture!("identity/ed25519/cert.pem"),
                fixture!("identity/ed25519/key.pem"),
            ),
            (
                fixture!("identity/chain/cert.pem"),
                fixture!("identity/chain/key.pem"),
            ),
        ];
        for (cert, key) in cases {
            for verify in [Verify::None, Verify::Request] {
                assert!(identity(cert, key, verify).is_ok());
            }
        }
    }

    #[test]
    fn unsupported_identities_are_named() {
        let cases: [(&[u8], &[u8], &str); 5] = [
            (
                fixture!("identity/ec-p521/cert.pem"),
                fixture!("identity/ec-p521/key.pem"),
                "ECDSA P-521",
            ),
            (
                fixture!("identity/rsa1024/cert.pem"),
                fixture!("identity/rsa1024/key.pem"),
                "RSA 1024-bit",
            ),
            (
                fixture!("identity/rsa8192/cert.pem"),
                fixture!("identity/rsa8192/key.pem"),
                "RSA 8192-bit",
            ),
            (
                fixture!("identity/ed448/cert.pem"),
                fixture!("identity/ed448/key.pem"),
                "Ed448",
            ),
            (
                fixture!("identity/rsa-pss/cert.pem"),
                fixture!("identity/rsa-pss/key.pem"),
                "RSA-PSS",
            ),
        ];
        for (cert, key, name) in cases {
            assert_eq!(
                identity(cert, key, Verify::None).err(),
                Some(ConfigError::UnsupportedKey(name.into()))
            );
        }
    }

    #[test]
    fn mismatched_and_malformed_material() {
        let cert = fixture!("identity/ec-p384/cert.pem");
        let key = fixture!("identity/ec-p384/key.pem");
        let other = fixture!("identity/chain/key.pem");
        assert_eq!(
            identity(cert, other, Verify::None).err(),
            Some(ConfigError::KeyMismatch)
        );
        assert_eq!(
            identity(b"", key, Verify::None).err(),
            Some(ConfigError::NoCertificate)
        );
        assert_eq!(
            identity(cert, b"", Verify::None).err(),
            Some(ConfigError::InvalidKey)
        );
        assert_eq!(
            identity(key, key, Verify::None).err(),
            Some(ConfigError::NoCertificate)
        );
    }

    #[test]
    fn ca_modes() {
        let cert = fixture!("identity/ec-p384/cert.pem");
        let key = fixture!("identity/ec-p384/key.pem");
        let ca = fixture!("ca/cert.pem");
        for verify in [Verify::Optional, Verify::Required] {
            assert!(build(cert, key, verify, Some(ca), vec![]).is_ok());
            assert_eq!(
                build(cert, key, verify, None, vec![]).err(),
                Some(ConfigError::NoCacerts)
            );
            assert_eq!(
                build(cert, key, verify, Some(b""), vec![]).err(),
                Some(ConfigError::NoCacerts)
            );
        }
        for verify in [Verify::None, Verify::Request] {
            assert_eq!(
                build(cert, key, verify, Some(ca), vec![]).err(),
                Some(ConfigError::UnexpectedCacerts)
            );
        }
    }

    #[test]
    // TLS 1.2 refusal is checked with a real client in the handshake tests.
    fn alpn() {
        let config = build(
            fixture!("identity/ec-p384/cert.pem"),
            fixture!("identity/ec-p384/key.pem"),
            Verify::Request,
            None,
            vec![b"http/1.1".to_vec()],
        )
        .unwrap();
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }
}
