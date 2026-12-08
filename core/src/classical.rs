//! Classical key agreement fallbacks for `aether-msg-v2` peers that cannot run the full hybrid suite.
//!
//! - `X448Only`: used when the platform has no ML-KEM-1024. Same transcript binding as the hybrid
//!   path, but the message key comes from X448 alone. Callers must record the suite so a peer that
//!   has ML-KEM is never silently downgraded.
//! - `X25519`: used when the platform has no X448. A sender makes a fresh X25519 key per message.
//!
//! Both derive a 64-byte message key with HKDF-SHA-512 under suite-specific labels, so a key from
//! one suite can never be confused with another. Private keys never leave the device.

use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::AetherError;

pub const X448_LEN: usize = 56;
pub const X25519_LEN: usize = 32;

/// Which classical suite produced a key. Carried by the caller, never guessed from bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Suite {
    X448Only,
    X25519,
}

impl Suite {
    fn label(self) -> &'static [u8] {
        match self {
            Suite::X448Only => b"aether-classical-v1 x448-only message key",
            Suite::X25519 => b"aether-classical-v1 x25519 message key",
        }
    }
}

/// Derives the 64-byte key from one shared secret, bound to the ephemeral and recipient public keys.
fn derive(suite: Suite, shared: &[u8], ephemeral: &[u8], recipient: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut t = Sha512::new();
    t.update(suite.label());
    t.update(ephemeral);
    t.update(recipient);
    let salt: [u8; 64] = t.finalize().into();
    let hk = Hkdf::<Sha512>::new(Some(&salt), shared);
    let mut key = Zeroizing::new([0u8; 64]);
    hk.expand(suite.label(), &mut *key).expect("64 bytes is a valid HKDF-SHA-512 length");
    key
}

fn random_32() -> Zeroizing<[u8; 32]> {
    let mut b = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *b);
    b
}

fn random_56() -> Zeroizing<[u8; X448_LEN]> {
    let mut b = Zeroizing::new([0u8; X448_LEN]);
    OsRng.fill_bytes(&mut *b);
    b
}

/// Sender side, X448 only. Returns the ephemeral public key (send it) and the message key.
pub fn x448_only_encapsulate(recipient_public: &[u8; X448_LEN]) -> Result<([u8; X448_LEN], Zeroizing<[u8; 64]>), AetherError> {
    let eph = x448::Secret::from(*random_56());
    let eph_pub = *x448::PublicKey::from(&eph).as_bytes();
    let peer = x448::PublicKey::from_bytes(recipient_public).ok_or(AetherError::InvalidKey)?;
    let shared = eph.as_diffie_hellman(&peer).ok_or(AetherError::InvalidKey)?;
    let key = derive(Suite::X448Only, shared.as_bytes(), &eph_pub, recipient_public);
    Ok((eph_pub, key))
}

/// Recipient side, X448 only.
pub fn x448_only_decapsulate(
    recipient_secret: &x448::Secret,
    recipient_public: &[u8; X448_LEN],
    ephemeral_public: &[u8; X448_LEN],
) -> Result<Zeroizing<[u8; 64]>, AetherError> {
    let peer = x448::PublicKey::from_bytes(ephemeral_public).ok_or(AetherError::malformed("invalid ephemeral X448 key"))?;
    let shared = recipient_secret.as_diffie_hellman(&peer).ok_or(AetherError::InvalidKey)?;
    Ok(derive(Suite::X448Only, shared.as_bytes(), ephemeral_public, recipient_public))
}

/// Sender side, X25519. Refuses an all-zero shared secret (low-order peer key).
pub fn x25519_encapsulate(recipient_public: &[u8; X25519_LEN]) -> Result<([u8; X25519_LEN], Zeroizing<[u8; 64]>), AetherError> {
    let eph = x25519_dalek::StaticSecret::from(*random_32());
    let eph_pub = *x25519_dalek::PublicKey::from(&eph).as_bytes();
    let peer = x25519_dalek::PublicKey::from(*recipient_public);
    let shared = eph.diffie_hellman(&peer);
    if !shared.was_contributory() {
        return Err(AetherError::InvalidKey);
    }
    Ok((eph_pub, derive(Suite::X25519, shared.as_bytes(), &eph_pub, recipient_public)))
}

/// Recipient side, X25519.
pub fn x25519_decapsulate(
    recipient_secret: &x25519_dalek::StaticSecret,
    recipient_public: &[u8; X25519_LEN],
    ephemeral_public: &[u8; X25519_LEN],
) -> Result<Zeroizing<[u8; 64]>, AetherError> {
    let peer = x25519_dalek::PublicKey::from(*ephemeral_public);
    let shared = recipient_secret.diffie_hellman(&peer);
    if !shared.was_contributory() {
        return Err(AetherError::InvalidKey);
    }
    Ok(derive(Suite::X25519, shared.as_bytes(), ephemeral_public, recipient_public))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn x448_keypair() -> (x448::Secret, [u8; X448_LEN]) {
        let s = x448::Secret::from(*random_56());
        let p = *x448::PublicKey::from(&s).as_bytes();
        (s, p)
    }

    fn x25519_keypair() -> (x25519_dalek::StaticSecret, [u8; X25519_LEN]) {
        let s = x25519_dalek::StaticSecret::from(*random_32());
        let p = *x25519_dalek::PublicKey::from(&s).as_bytes();
        (s, p)
    }

    #[test]
    fn x448_only_round_trip() {
        let (s, p) = x448_keypair();
        let (eph, sent) = x448_only_encapsulate(&p).unwrap();
        let got = x448_only_decapsulate(&s, &p, &eph).unwrap();
        assert_eq!(*sent, *got);
    }

    #[test]
    fn x448_only_wrong_recipient_gets_a_different_key() {
        let (_s, p) = x448_keypair();
        let (eve, _ep) = x448_keypair();
        let (eph, sent) = x448_only_encapsulate(&p).unwrap();
        let got = x448_only_decapsulate(&eve, &p, &eph).unwrap();
        assert_ne!(*sent, *got);
    }

    #[test]
    fn x25519_fallback_round_trip() {
        let (s, p) = x25519_keypair();
        let (eph, sent) = x25519_encapsulate(&p).unwrap();
        let got = x25519_decapsulate(&s, &p, &eph).unwrap();
        assert_eq!(*sent, *got);
    }

    #[test]
    fn x25519_fallback_wrong_recipient_gets_a_different_key() {
        let (_s, p) = x25519_keypair();
        let (eve, _ep) = x25519_keypair();
        let (eph, sent) = x25519_encapsulate(&p).unwrap();
        let got = x25519_decapsulate(&eve, &p, &eph).unwrap();
        assert_ne!(*sent, *got);
    }

    #[test]
    fn x25519_refuses_low_order_peer_key() {
        let zero = [0u8; X25519_LEN];
        assert!(x25519_encapsulate(&zero).is_err());
    }

    #[test]
    fn each_suite_derives_a_distinct_key_domain() {
        let ikm = [7u8; 32];
        let a = derive(Suite::X448Only, &ikm, b"e", b"r");
        let b = derive(Suite::X25519, &ikm, b"e", b"r");
        assert_ne!(*a, *b);
    }

    #[test]
    fn fresh_ephemeral_per_message() {
        let (_s, p) = x25519_keypair();
        let (e1, k1) = x25519_encapsulate(&p).unwrap();
        let (e2, k2) = x25519_encapsulate(&p).unwrap();
        assert_ne!(e1, e2);
        assert_ne!(*k1, *k2);
    }
}
