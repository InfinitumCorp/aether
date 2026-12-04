//! `aether-msg-v2`: one end-to-end encrypted message to one recipient device.
//!
//! Layout: `0x02 | ephemeral_x448[56] | kem_ciphertext[1568] | cascade_blob | signature[64]`.
//! - The message key comes from `hybrid::encapsulate` (X448 + ML-KEM-1024, HKDF-SHA-512).
//! - The body is sealed with the `aether-enc-v2` cascade (AES-256-GCM then ChaCha20-Poly1305)
//!   under that 64-byte key, with the context `recipient fingerprint` and AAD = header ‖ caller AAD.
//! - An Ed25519 signature by the sender covers every byte before it, so the recipient knows who
//!   sent it. Signature and both AEAD tags are checked before any plaintext is returned.
//!
//! The server only ever stores these bytes. It never has a private key.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use zeroize::Zeroizing;

use crate::{
    cascade,
    hybrid::{self, HybridKeypair, HybridPublic, KEM_CT_LEN, X448_LEN},
    AetherError,
};

const VERSION: u8 = 0x02;
const PURPOSE: &str = "talk-msg";
const SIG_LEN: usize = 64;
const HEADER_LEN: usize = 1 + X448_LEN + KEM_CT_LEN;
/// Smallest possible message: header, cascade header (1+32+12+12), two 16-byte tags, signature.
const MIN_LEN: usize = HEADER_LEN + (1 + 32 + 12 + 12) + 32 + SIG_LEN;

/// Seals `plaintext` for `recipient`, signed by `sender`. `aad` is authenticated but not encrypted.
pub fn seal(sender: &SigningKey, recipient: &HybridPublic, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, AetherError> {
    let (capsule, key) = hybrid::encapsulate(recipient)?;
    let master = cascade::MasterKey::from_bytes(&key[..])?;
    let fp = recipient.fingerprint();

    let mut out = Vec::with_capacity(HEADER_LEN + 200 + plaintext.len() + SIG_LEN);
    out.push(VERSION);
    out.extend_from_slice(&capsule.ephemeral_x448);
    out.extend_from_slice(&capsule.kem_ciphertext);
    let header = out.clone();

    let body_aad = [header.as_slice(), aad].concat();
    let blob = cascade::seal(&master, PURPOSE, &[fp.as_slice()], &body_aad, plaintext)?;
    out.extend_from_slice(&blob);

    let sig = sender.sign(&out);
    out.extend_from_slice(&sig.to_bytes());
    Ok(out)
}

/// Opens a message addressed to `recipient`. `expected_sender` is the sender's key from the key
/// directory; the signature must verify under it. Any failure returns an error with no detail.
pub fn open(recipient: &HybridKeypair, expected_sender: &VerifyingKey, aad: &[u8], message: &[u8]) -> Result<Zeroizing<Vec<u8>>, AetherError> {
    if message.len() < MIN_LEN || message[0] != VERSION {
        return Err(AetherError::malformed("not an aether-msg-v2 message"));
    }
    let (signed, sig_bytes) = message.split_at(message.len() - SIG_LEN);
    let sig = Signature::from_slice(sig_bytes).map_err(|_| AetherError::Decrypt)?;
    expected_sender.verify(signed, &sig).map_err(|_| AetherError::Decrypt)?;

    let header = &signed[..HEADER_LEN];
    let capsule = hybrid::HybridCapsule {
        ephemeral_x448: header[1..1 + X448_LEN].try_into().expect("length checked"),
        kem_ciphertext: header[1 + X448_LEN..].to_vec(),
    };
    let key = hybrid::decapsulate(recipient, &capsule)?;
    let master = cascade::MasterKey::from_bytes(&key[..])?;
    let fp = recipient.public().fingerprint();
    let body_aad = [header, aad].concat();
    let pt = cascade::open(&master, PURPOSE, &[fp.as_slice()], &body_aad, &signed[HEADER_LEN..])?;
    Ok(Zeroizing::new(pt))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand_core::OsRng;

    fn sender() -> SigningKey {
        SigningKey::generate(&mut OsRng)
    }

    #[test]
    fn round_trip_between_sender_and_recipient() {
        let alice = sender();
        let bob = HybridKeypair::generate();
        let msg = seal(&alice, bob.public(), b"thread-1", b"meet at grid 38S MB 1234 5678").unwrap();
        let got = open(&bob, &alice.verifying_key(), b"thread-1", &msg).unwrap();
        assert_eq!(got.as_slice(), b"meet at grid 38S MB 1234 5678");
    }

    #[test]
    fn the_stored_bytes_hold_no_plaintext() {
        let alice = sender();
        let bob = HybridKeypair::generate();
        let msg = seal(&alice, bob.public(), &[], b"confidential payload text").unwrap();
        assert!(!msg.windows(12).any(|w| w == b"confidential"));
    }

    #[test]
    fn a_wrong_recipient_cannot_open() {
        let alice = sender();
        let bob = HybridKeypair::generate();
        let eve = HybridKeypair::generate();
        let msg = seal(&alice, bob.public(), &[], b"x").unwrap();
        assert!(open(&eve, &alice.verifying_key(), &[], &msg).is_err());
    }

    #[test]
    fn a_message_from_another_sender_is_refused() {
        let alice = sender();
        let mallory = sender();
        let bob = HybridKeypair::generate();
        let msg = seal(&mallory, bob.public(), &[], b"x").unwrap();
        assert!(open(&bob, &alice.verifying_key(), &[], &msg).is_err());
    }

    #[test]
    fn tampering_anywhere_fails() {
        let alice = sender();
        let bob = HybridKeypair::generate();
        let msg = seal(&alice, bob.public(), b"aad", b"0123456789").unwrap();
        // Sample positions across the header, the body and the signature.
        let positions = [0, 1, 40, HEADER_LEN - 1, HEADER_LEN, HEADER_LEN + 20, msg.len() - SIG_LEN, msg.len() - 1];
        for &i in &positions {
            let mut bad = msg.clone();
            bad[i] ^= 0x01;
            assert!(open(&bob, &alice.verifying_key(), b"aad", &bad).is_err(), "flip at {i} accepted");
        }
    }

    #[test]
    fn caller_aad_is_bound() {
        let alice = sender();
        let bob = HybridKeypair::generate();
        let msg = seal(&alice, bob.public(), b"thread-1", b"x").unwrap();
        assert!(open(&bob, &alice.verifying_key(), b"thread-2", &msg).is_err());
    }

    #[test]
    fn short_or_wrong_version_is_refused() {
        let alice = sender();
        let bob = HybridKeypair::generate();
        assert!(open(&bob, &alice.verifying_key(), &[], &[0x02; 10]).is_err());
        let mut msg = seal(&alice, bob.public(), &[], b"x").unwrap();
        msg[0] = 0x01;
        assert!(open(&bob, &alice.verifying_key(), &[], &msg).is_err());
    }
}
