//! Pure ML-DSA-65 with the empty context, independent of TLS.

use aws_lc_rs::error::Unspecified;
use aws_lc_rs::pkcs8::Document;
use aws_lc_rs::signature::{
    KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};

pub struct SigningKey(PqdsaKeyPair);

pub const PUBLIC_KEY_LEN: usize = 1952;
const SIGNATURE_LEN: usize = 3309;

// RFC 9881 section 6. AWS-LC also accepts PKCS#8 v2 and expanded keys.
// Require a 52-byte SEQUENCE with version INTEGER 0 (v1). AWS-LC checks
// the algorithm identifier and parses the seed inside it.
fn is_seed_document(der: &[u8]) -> bool {
    der.len() == 54 && der.starts_with(&[0x30, 0x34, 0x02, 0x01, 0x00])
}

impl SigningKey {
    pub fn generate() -> Result<(Self, Document), Unspecified> {
        let pair = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)?;
        let der = pair.to_pkcs8v1()?;
        if !is_seed_document(der.as_ref()) {
            return Err(Unspecified);
        }
        Ok((Self(pair), der))
    }

    pub fn load(der: &[u8]) -> Option<Self> {
        if !is_seed_document(der) {
            return None;
        }
        PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, der)
            .ok()
            .map(Self)
    }

    pub fn public_key(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    pub fn sign(&self, message: &[u8]) -> Result<[u8; SIGNATURE_LEN], Unspecified> {
        let mut signature = [0; SIGNATURE_LEN];
        self.0.sign(message, &mut signature)?;
        Ok(signature)
    }
}

pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    // AWS-LC also accepts SubjectPublicKeyInfo. This API accepts only raw keys.
    public_key.len() == PUBLIC_KEY_LEN
        && signature.len() == SIGNATURE_LEN
        && UnparsedPublicKey::new(&ML_DSA_65, public_key)
            .verify(message, signature)
            .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_form_round_trip() {
        let (key, der) = SigningKey::generate().unwrap();
        let bytes = der.as_ref();
        assert_eq!(&bytes[18..22], &[0x04, 0x22, 0x80, 0x20]);
        let loaded = SigningKey::load(bytes).unwrap();
        assert_eq!(key.public_key(), loaded.public_key());
        let message = b"assertion\0\xff";
        let signature = loaded.sign(message).unwrap();
        assert!(verify(key.public_key(), message, &signature));
        assert!(!verify(key.public_key(), b"assertion", &signature));
    }

    #[test]
    fn other_parameter_sets_have_the_same_seed_length() {
        use aws_lc_rs::signature::{ML_DSA_44_SIGNING, ML_DSA_87_SIGNING};

        for algorithm in [&ML_DSA_44_SIGNING, &ML_DSA_87_SIGNING] {
            let pair = PqdsaKeyPair::generate(algorithm).unwrap();
            let der = pair.to_pkcs8v1().unwrap();
            assert!(is_seed_document(der.as_ref()));
            assert!(SigningKey::load(der.as_ref()).is_none());
        }
    }
}
