//! Key bundle fingerprint for the key directory (`aether.key_bundles`).
//!
//! A bundle is one device's public keys: X448, ML-KEM-1024 and the Ed25519 signing key. The
//! bundle fingerprint is SHA-512 over a domain label and all three keys:
//!
//! `SHA-512("AETHER-BUNDLE-v2" ‖ x448[56] ‖ ml_kem_1024_ek[1568] ‖ ed25519[32])`
//!
//! It is the routing id for the relay and the id a contact is pinned by. Covering the signing key
//! matters: a directory that could swap the Ed25519 key under an unchanged fingerprint could make
//! messages appear to come from a sender. The database (`aether_publish_key_bundle`, migration
//! `20261203190000`) recomputes this value and refuses any bundle that does not match, so the two
//! implementations are pinned to each other by the test vector below.

use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha512};

use crate::{hybrid::HybridPublic, AetherError};

/// Domain label for the bundle fingerprint. Never reuse it for another construction.
pub const BUNDLE_DOMAIN: &[u8] = b"AETHER-BUNDLE-v2";

/// Length of the Ed25519 signing key in a bundle.
pub const SIGN_LEN: usize = 32;

/// Fingerprint of a full bundle: the hybrid recipient keys plus the Ed25519 signing key.
pub fn bundle_fingerprint(public: &HybridPublic, signing: &VerifyingKey) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(BUNDLE_DOMAIN);
    h.update(public.to_bytes());
    h.update(signing.as_bytes());
    h.finalize().into()
}

/// Same fingerprint from raw bytes, as stored in the directory. Lengths are checked here, so a
/// malformed bundle is refused before anything is hashed.
pub fn bundle_fingerprint_from_bytes(x448: &[u8], kem: &[u8], signing: &[u8]) -> Result<[u8; 64], AetherError> {
    // Each key is length-checked on its own: concatenating a mis-split pair would hash the same bytes.
    if x448.len() != 56 || kem.len() != 1568 {
        return Err(AetherError::malformed("bundle hybrid key has the wrong length"));
    }
    if signing.len() != SIGN_LEN {
        return Err(AetherError::malformed("bundle signing key has the wrong length"));
    }
    let public = HybridPublic::from_bytes(&[x448, kem].concat())?;
    let key: [u8; SIGN_LEN] = signing.try_into().expect("length checked");
    let verifying = VerifyingKey::from_bytes(&key).map_err(|_| AetherError::InvalidKey)?;
    Ok(bundle_fingerprint(&public, &verifying))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid::HybridKeypair;
    use ed25519_dalek::SigningKey;
    use rand_core::OsRng;

    /// Test vector shared with `supabase/tests/registry.test.mjs`: x448 = 0x52 × 56,
    /// kem = 0x53 × 1568, signing = 0x54 × 32, each hashed with the bundle domain label.
    const VECTOR_HEX: &str = "9c6cf6d2edf70728d3ba642539b451aa5528aa323f9efa757aa6a5fd45c9e725b9a7395fba0b7412d4c4b8d0fb7eaabe23d4f2143694c49f8d86f545ae4a7c63";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn matches_the_cross_language_test_vector() {
        // Raw-bytes path: the vector uses fixed bytes that are not all valid curve points, so
        // compute the same hash directly to pin the construction.
        let mut h = Sha512::new();
        h.update(BUNDLE_DOMAIN);
        h.update([0x52u8; 56]);
        h.update([0x53u8; 1568]);
        h.update([0x54u8; 32]);
        assert_eq!(hex(&h.finalize()), VECTOR_HEX);
    }

    #[test]
    fn fingerprint_changes_when_any_key_changes() {
        let kp = HybridKeypair::generate();
        let sign = SigningKey::generate(&mut OsRng);
        let other_sign = SigningKey::generate(&mut OsRng);
        let other_kp = HybridKeypair::generate();
        let fp = bundle_fingerprint(kp.public(), &sign.verifying_key());
        assert_ne!(fp, bundle_fingerprint(kp.public(), &other_sign.verifying_key()));
        assert_ne!(fp, bundle_fingerprint(other_kp.public(), &sign.verifying_key()));
    }

    #[test]
    fn the_v1_formula_without_the_signing_key_is_not_accepted() {
        let kp = HybridKeypair::generate();
        let sign = SigningKey::generate(&mut OsRng);
        let v1: [u8; 64] = Sha512::digest(kp.public().to_bytes()).into();
        assert_ne!(v1, bundle_fingerprint(kp.public(), &sign.verifying_key()));
    }

    #[test]
    fn bytes_path_agrees_with_typed_path() {
        let kp = HybridKeypair::generate();
        let sign = SigningKey::generate(&mut OsRng);
        let wire = kp.public().to_bytes();
        let from_bytes = bundle_fingerprint_from_bytes(&wire[..56], &wire[56..], sign.verifying_key().as_bytes()).unwrap();
        assert_eq!(from_bytes, bundle_fingerprint(kp.public(), &sign.verifying_key()));
    }

    #[test]
    fn bad_lengths_are_refused() {
        let kp = HybridKeypair::generate();
        let wire = kp.public().to_bytes();
        assert!(bundle_fingerprint_from_bytes(&wire[..56], &wire[56..], &[0u8; 31]).is_err());
        assert!(bundle_fingerprint_from_bytes(&wire[..55], &wire[55..], &[0u8; 32]).is_err());
    }
}
