//! Hybrid key agreement for `aether-msg-v2`: X448 plus ML-KEM-1024, combined with HKDF-SHA-512.
//!
//! Each recipient holds a long-term X448 key and an ML-KEM-1024 key. A sender makes a fresh
//! ephemeral X448 key and one ML-KEM-1024 encapsulation to the recipient, then derives a 64-byte
//! message key from both shared secrets. The derivation transcript binds the ephemeral public key,
//! the KEM ciphertext and a hash of the recipient's public bundle, so the key only exists for that
//! sender-recipient pair. Breaking the agreement needs both X448 and ML-KEM-1024 to fall.
//!
//! Private keys stay on the device. This module never serializes a private key.

use hkdf::Hkdf;
use kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, EncodedSizeUser, KemCore, MlKem1024};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::AetherError;

/// A fresh X448 secret from the OS RNG. Bytes are drawn here so the x448 crate's RNG trait
/// version does not have to match this crate's.
fn fresh_x448() -> x448::Secret {
    let mut b = Zeroizing::new([0u8; X448_LEN]);
    OsRng.fill_bytes(&mut *b);
    x448::Secret::from(*b)
}

/// Format identifier, used in every derivation label.
pub const FORMAT_ID: &str = "aether-msg-v2";
pub const X448_LEN: usize = 56;
pub type KemEk = <MlKem1024 as KemCore>::EncapsulationKey;
type KemDk = <MlKem1024 as KemCore>::DecapsulationKey;
pub const KEM_EK_LEN: usize = 1568;
pub const KEM_CT_LEN: usize = 1568;

/// A recipient's public bundle. Safe to publish; it is what the key directory stores.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct HybridPublic {
    x448: [u8; X448_LEN],
    kem_ek: Vec<u8>,
}

impl HybridPublic {
    /// Wire form: `x448[56] | kem_ek[1568]`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(X448_LEN + KEM_EK_LEN);
        out.extend_from_slice(&self.x448);
        out.extend_from_slice(&self.kem_ek);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AetherError> {
        if bytes.len() != X448_LEN + KEM_EK_LEN {
            return Err(AetherError::malformed("hybrid public key has the wrong length"));
        }
        let x448: [u8; X448_LEN] = bytes[..X448_LEN].try_into().expect("length checked");
        let kem_ek = bytes[X448_LEN..].to_vec();
        // Reject keys that do not parse as ML-KEM-1024 encapsulation keys.
        parse_ek(&kem_ek)?;
        if x448::PublicKey::from_bytes(&x448).is_none() {
            return Err(AetherError::malformed("invalid X448 public key"));
        }
        Ok(Self { x448, kem_ek })
    }

    /// SHA-512 over the wire form. Binds a derivation to this exact recipient bundle.
    pub fn fingerprint(&self) -> [u8; 64] {
        Sha512::digest(self.to_bytes()).into()
    }
}

/// A recipient's private hybrid keypair. Keep it in the OS keystore or secure enclave.
pub struct HybridKeypair {
    x448: x448::Secret,
    kem_dk: KemDk,
    public: HybridPublic,
}

impl HybridKeypair {
    pub fn generate() -> Self {
        let x448 = fresh_x448();
        let x448_pub = x448::PublicKey::from(&x448);
        let (kem_dk, kem_ek) = MlKem1024::generate(&mut OsRng);
        let public = HybridPublic { x448: *x448_pub.as_bytes(), kem_ek: kem_ek.as_bytes().to_vec() };
        Self { x448, kem_dk, public }
    }

    pub fn public(&self) -> &HybridPublic {
        &self.public
    }
}

/// What a sender transmits so the recipient can derive the same message key.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct HybridCapsule {
    pub ephemeral_x448: [u8; X448_LEN],
    pub kem_ciphertext: Vec<u8>,
}

fn parse_ek(bytes: &[u8]) -> Result<KemEk, AetherError> {
    let enc = ml_kem::Encoded::<KemEk>::try_from(bytes).map_err(|_| AetherError::malformed("bad ML-KEM key length"))?;
    Ok(KemEk::from_bytes(&enc))
}

/// Derives the 64-byte message key from the two shared secrets, bound to the transcript.
fn derive(classical: &[u8], kem: &[u8], capsule: &HybridCapsule, recipient: &HybridPublic) -> Zeroizing<[u8; 64]> {
    let mut transcript = Sha512::new();
    transcript.update(FORMAT_ID.as_bytes());
    transcript.update(capsule.ephemeral_x448);
    transcript.update(&capsule.kem_ciphertext);
    transcript.update(recipient.fingerprint());
    let salt: [u8; 64] = transcript.finalize().into();

    let mut ikm = Zeroizing::new(Vec::with_capacity(classical.len() + kem.len()));
    ikm.extend_from_slice(classical);
    ikm.extend_from_slice(kem);

    let hk = Hkdf::<Sha512>::new(Some(&salt), &ikm);
    let mut key = Zeroizing::new([0u8; 64]);
    hk.expand(b"aether-msg-v2 message key", &mut *key).expect("64 bytes is a valid HKDF-SHA-512 length");
    key
}

/// Sender side: encapsulates to `recipient` and returns the capsule plus the 64-byte message key.
pub fn encapsulate(recipient: &HybridPublic) -> Result<(HybridCapsule, Zeroizing<[u8; 64]>), AetherError> {
    let eph = fresh_x448();
    let eph_pub = x448::PublicKey::from(&eph);
    let peer = x448::PublicKey::from_bytes(&recipient.x448).ok_or(AetherError::InvalidKey)?;
    let classical = eph.as_diffie_hellman(&peer).ok_or(AetherError::InvalidKey)?;

    let ek = parse_ek(&recipient.kem_ek)?;
    let (ct, shared) = ek.encapsulate(&mut OsRng).map_err(|_| AetherError::InvalidKey)?;

    let capsule = HybridCapsule { ephemeral_x448: *eph_pub.as_bytes(), kem_ciphertext: ct.to_vec() };
    let key = derive(classical.as_bytes(), &shared, &capsule, recipient);
    Ok((capsule, key))
}

/// Recipient side: derives the same 64-byte message key from a capsule.
pub fn decapsulate(keypair: &HybridKeypair, capsule: &HybridCapsule) -> Result<Zeroizing<[u8; 64]>, AetherError> {
    if capsule.kem_ciphertext.len() != KEM_CT_LEN {
        return Err(AetherError::malformed("ML-KEM ciphertext has the wrong length"));
    }
    let peer = x448::PublicKey::from_bytes(&capsule.ephemeral_x448).ok_or(AetherError::malformed("invalid ephemeral X448 key"))?;
    let classical = keypair.x448.as_diffie_hellman(&peer).ok_or(AetherError::InvalidKey)?;

    let ct = Ciphertext::<MlKem1024>::try_from(&capsule.kem_ciphertext[..]).map_err(|_| AetherError::malformed("bad ML-KEM ciphertext"))?;
    let shared = keypair.kem_dk.decapsulate(&ct).map_err(|_| AetherError::Decrypt)?;

    Ok(derive(classical.as_bytes(), &shared, capsule, &keypair.public))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sender_and_recipient_derive_the_same_key() {
        let bob = HybridKeypair::generate();
        let (capsule, sent) = encapsulate(bob.public()).unwrap();
        let got = decapsulate(&bob, &capsule).unwrap();
        assert_eq!(*sent, *got);
    }

    #[test]
    fn each_message_gets_a_fresh_key() {
        let bob = HybridKeypair::generate();
        let (c1, k1) = encapsulate(bob.public()).unwrap();
        let (c2, k2) = encapsulate(bob.public()).unwrap();
        assert_ne!(c1, c2);
        assert_ne!(*k1, *k2);
    }

    #[test]
    fn a_wrong_recipient_does_not_get_the_key() {
        let bob = HybridKeypair::generate();
        let eve = HybridKeypair::generate();
        let (capsule, sent) = encapsulate(bob.public()).unwrap();
        // ML-KEM uses implicit rejection, so Eve gets a different key rather than an error.
        let got = decapsulate(&eve, &capsule).unwrap();
        assert_ne!(*sent, *got);
    }

    #[test]
    fn tampering_with_the_ephemeral_key_changes_the_key() {
        let bob = HybridKeypair::generate();
        let (mut capsule, sent) = encapsulate(bob.public()).unwrap();
        capsule.ephemeral_x448[0] ^= 1;
        // Either the decapsulation is refused outright, or it yields a different key.
        if let Ok(got) = decapsulate(&bob, &capsule) {
            assert_ne!(*sent, *got);
        }
    }

    #[test]
    fn tampering_with_the_kem_ciphertext_changes_the_key() {
        let bob = HybridKeypair::generate();
        let (mut capsule, sent) = encapsulate(bob.public()).unwrap();
        capsule.kem_ciphertext[10] ^= 0x40;
        let got = decapsulate(&bob, &capsule).unwrap();
        assert_ne!(*sent, *got);
    }

    #[test]
    fn public_bundle_round_trips_and_rejects_bad_lengths() {
        let bob = HybridKeypair::generate();
        let wire = bob.public().to_bytes();
        assert_eq!(wire.len(), X448_LEN + KEM_EK_LEN);
        assert_eq!(HybridPublic::from_bytes(&wire).unwrap(), *bob.public());
        assert!(HybridPublic::from_bytes(&wire[..wire.len() - 1]).is_err());
        assert!(HybridPublic::from_bytes(&[]).is_err());
    }

    #[test]
    fn wrong_length_capsule_is_refused() {
        let bob = HybridKeypair::generate();
        let (mut capsule, _) = encapsulate(bob.public()).unwrap();
        capsule.kem_ciphertext.truncate(10);
        assert!(decapsulate(&bob, &capsule).is_err());
    }
}
