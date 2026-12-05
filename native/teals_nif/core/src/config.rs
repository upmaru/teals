//! The server configuration: a rustls `ServerConfig` built once and shared by
//! every connection.

use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    DigitallySignedStruct, DistinguishedName, Error, InconsistentKeys, RootCertStore, ServerConfig,
    SignatureScheme,
};
use webpki::aws_lc_rs as algs;

use crate::der;

#[derive(Debug, PartialEq)]
pub enum ConfigError {
    NoCertificate,
    InvalidCertificate,
    InvalidKey,
    KeyMismatch,
    UnsupportedKey(String),
    NoCacerts,
    InvalidCacerts,
    UnexpectedCacerts,
    Tls(String),
}

/// Client certificate verification.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Verify {
    None,
    Request,
    Optional,
    Required,
}

/// Builds a configuration from PEM. `cacerts_pem` is required for
/// `Optional` and `Required` and refused otherwise; `alpn` lists protocols in
/// preference order.
pub fn build(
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

    let provider = Arc::new(provider());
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

fn provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        signature_verification_algorithms: RING_EQUIVALENT_SIG_ALGS,
        ..aws_lc_rs::default_provider()
    }
}

// Keep the certificate policy established with ring, including the order
// of the schemes advertised to clients.
static RING_EQUIVALENT_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        algs::ECDSA_P256_SHA256,
        algs::ECDSA_P256_SHA384,
        algs::ECDSA_P384_SHA256,
        algs::ECDSA_P384_SHA384,
        algs::ED25519,
        algs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        algs::RSA_PKCS1_2048_8192_SHA256,
        algs::RSA_PKCS1_2048_8192_SHA384,
        algs::RSA_PKCS1_2048_8192_SHA512,
        algs::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
        algs::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
        algs::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    ],
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[algs::ECDSA_P384_SHA384, algs::ECDSA_P256_SHA384],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[algs::ECDSA_P256_SHA256, algs::ECDSA_P384_SHA256],
        ),
        (SignatureScheme::ED25519, &[algs::ED25519]),
        (
            SignatureScheme::RSA_PSS_SHA512,
            &[algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA384,
            &[algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA256,
            &[algs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA512,
            &[algs::RSA_PKCS1_2048_8192_SHA512],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA384,
            &[algs::RSA_PKCS1_2048_8192_SHA384],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA256,
            &[algs::RSA_PKCS1_2048_8192_SHA256],
        ),
    ],
};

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
            include_bytes!(concat!("../../../../test/fixtures/", $path))
        };
    }

    fn identity(cert: &[u8], key: &[u8], verify: Verify) -> Result<ServerConfig, ConfigError> {
        build(cert, key, verify, None, vec![])
    }

    #[test]
    fn server_provider_offers_the_fixed_groups_and_signature_schemes() {
        use rustls::NamedGroup;

        let config = identity(
            fixture!("identity/ec-p256/cert.pem"),
            fixture!("identity/ec-p256/key.pem"),
            Verify::None,
        )
        .unwrap();
        let provider = config.crypto_provider();
        assert_eq!(
            provider
                .kx_groups
                .iter()
                .map(|group| group.name())
                .collect::<Vec<_>>(),
            [
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]
        );
        assert_eq!(
            provider
                .signature_verification_algorithms
                .supported_schemes(),
            [
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ED25519,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PKCS1_SHA512,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA256,
            ]
        );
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
