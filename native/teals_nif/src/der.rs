//! Just enough DER to find a certificate's SubjectPublicKeyInfo and name its
//! key. Inputs are untrusted: every read is bounds-checked and malformed input
//! yields `None`, never a panic.

/// One DER element and what follows it: `(tag, whole element, contents, rest)`.
type Element<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

/// Reads one DER element. Definite lengths of up to four length bytes only.
pub(crate) fn tlv(input: &[u8]) -> Option<Element<'_>> {
    let (&tag, after) = input.split_first()?;
    let (&first, after) = after.split_first()?;
    let (len, after) = if first < 0x80 {
        (first as usize, after)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || after.len() < n {
            return None;
        }
        let len = after[..n]
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | b as usize);
        (len, &after[n..])
    };
    if after.len() < len {
        return None;
    }
    let header = input.len() - after.len();
    Some((tag, &input[..header + len], &after[..len], &after[len..]))
}

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const OID: u8 = 0x06;
const BIT_STRING: u8 = 0x03;
const VERSION: u8 = 0xa0;

/// The SubjectPublicKeyInfo of an X.509 certificate of any version, read
/// without interpreting anything else in the certificate.
pub(crate) fn spki(cert: &[u8]) -> Option<&[u8]> {
    let (SEQUENCE, _, cert, _) = tlv(cert)? else {
        return None;
    };
    let (SEQUENCE, _, tbs, _) = tlv(cert)? else {
        return None;
    };
    let mut rest = tbs;
    if rest.first() == Some(&VERSION) {
        rest = tlv(rest)?.3;
    }
    // serial, signature algorithm, issuer, validity, subject
    for expected in [INTEGER, SEQUENCE, SEQUENCE, SEQUENCE, SEQUENCE] {
        let (tag, _, _, next) = tlv(rest)?;
        if tag != expected {
            return None;
        }
        rest = next;
    }
    match tlv(rest)? {
        (SEQUENCE, whole, _, _) => Some(whole),
        _ => None,
    }
}

const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const ED448: &[u8] = &[0x2b, 0x65, 0x71];

/// The kind of key in a SubjectPublicKeyInfo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeyKind {
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
    EcdsaOtherCurve,
    /// `rsaEncryption`, with the modulus size in bits.
    Rsa(usize),
    RsaPss,
    Ed25519,
    Ed448,
    Other,
}

impl KeyKind {
    /// Whether rustls with `ring` can sign with this key as a server.
    pub(crate) fn server_supported(&self) -> bool {
        match self {
            KeyKind::EcdsaP256 | KeyKind::EcdsaP384 | KeyKind::Ed25519 => true,
            KeyKind::Rsa(bits) => (2048..=4096).contains(bits),
            _ => false,
        }
    }

    pub(crate) fn describe(&self) -> String {
        match self {
            KeyKind::EcdsaP256 => "ECDSA P-256".into(),
            KeyKind::EcdsaP384 => "ECDSA P-384".into(),
            KeyKind::EcdsaP521 => "ECDSA P-521".into(),
            KeyKind::EcdsaOtherCurve => "ECDSA with an unnamed or unknown curve".into(),
            KeyKind::Rsa(bits) => format!("RSA {bits}-bit"),
            KeyKind::RsaPss => "RSA-PSS".into(),
            KeyKind::Ed25519 => "Ed25519".into(),
            KeyKind::Ed448 => "Ed448".into(),
            KeyKind::Other => "an unknown key algorithm".into(),
        }
    }
}

/// Names the key in a SubjectPublicKeyInfo.
pub(crate) fn key_kind(spki: &[u8]) -> Option<KeyKind> {
    let (SEQUENCE, _, spki, _) = tlv(spki)? else {
        return None;
    };
    let (SEQUENCE, _, algorithm, rest) = tlv(spki)? else {
        return None;
    };
    let (OID, _, oid, parameters) = tlv(algorithm)? else {
        return None;
    };
    let kind = match oid {
        EC_PUBLIC_KEY => match tlv(parameters) {
            Some((OID, _, P256, _)) => KeyKind::EcdsaP256,
            Some((OID, _, P384, _)) => KeyKind::EcdsaP384,
            Some((OID, _, P521, _)) => KeyKind::EcdsaP521,
            _ => KeyKind::EcdsaOtherCurve,
        },
        RSA => KeyKind::Rsa(rsa_bits(rest)?),
        RSA_PSS => KeyKind::RsaPss,
        ED25519 => KeyKind::Ed25519,
        ED448 => KeyKind::Ed448,
        _ => KeyKind::Other,
    };
    Some(kind)
}

/// The modulus size of an RSA key, from the SubjectPublicKeyInfo's BIT STRING.
fn rsa_bits(rest: &[u8]) -> Option<usize> {
    let (BIT_STRING, _, bits, _) = tlv(rest)? else {
        return None;
    };
    let (0, key) = bits.split_first()? else {
        return None;
    };
    let (SEQUENCE, _, key, _) = tlv(key)? else {
        return None;
    };
    let (INTEGER, _, modulus, _) = tlv(key)? else {
        return None;
    };
    let start = modulus.iter().position(|&b| b != 0)?;
    let significant = &modulus[start..];
    Some(significant.len() * 8 - significant[0].leading_zeros() as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;

    fn leaf(pem: &str) -> Vec<u8> {
        CertificateDer::pem_slice_iter(pem.as_bytes())
            .next()
            .unwrap()
            .unwrap()
            .to_vec()
    }

    macro_rules! fixture {
        ($name:literal) => {
            include_str!(concat!(
                "../../../test/fixtures/identity/",
                $name,
                "/cert.pem"
            ))
        };
    }

    #[test]
    fn names_each_key() {
        let cases = [
            (fixture!("ec-p256"), KeyKind::EcdsaP256),
            (fixture!("ec-p384"), KeyKind::EcdsaP384),
            (fixture!("ec-p521"), KeyKind::EcdsaP521),
            (fixture!("rsa1024"), KeyKind::Rsa(1024)),
            (fixture!("rsa2048"), KeyKind::Rsa(2048)),
            (fixture!("rsa4096"), KeyKind::Rsa(4096)),
            (fixture!("rsa8192"), KeyKind::Rsa(8192)),
            (fixture!("rsa-pss"), KeyKind::RsaPss),
            (fixture!("ed25519"), KeyKind::Ed25519),
            (fixture!("ed448"), KeyKind::Ed448),
            (fixture!("chain"), KeyKind::EcdsaP256),
        ];
        for (pem, expected) in cases {
            let der = leaf(pem);
            let spki = spki(&der).expect("spki");
            assert_eq!(key_kind(spki), Some(expected));
        }
    }

    #[test]
    fn server_support() {
        assert!(KeyKind::EcdsaP384.server_supported());
        assert!(KeyKind::Rsa(2048).server_supported());
        assert!(KeyKind::Rsa(4096).server_supported());
        assert!(!KeyKind::Rsa(1024).server_supported());
        assert!(!KeyKind::Rsa(8192).server_supported());
        assert!(!KeyKind::EcdsaP521.server_supported());
        assert_eq!(KeyKind::Rsa(1024).describe(), "RSA 1024-bit");
    }

    #[test]
    fn truncated_and_corrupted_input_is_rejected_without_panic() {
        let der = leaf(fixture!("rsa2048"));
        for end in 0..der.len() {
            assert_eq!(spki(&der[..end]), None, "prefix {end}");
        }
        for i in 0..der.len() {
            let mut bad = der.clone();
            bad[i] ^= 0xff;
            if let Some(spki) = spki(&bad) {
                let _ = key_kind(spki);
            }
        }
    }

    #[test]
    fn long_lengths_are_bounded() {
        assert_eq!(tlv(&[0x30, 0x85, 1, 0, 0, 0, 0]), None);
        assert_eq!(tlv(&[0x30, 0x80]), None);
        assert_eq!(tlv(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]), None);
    }
}
