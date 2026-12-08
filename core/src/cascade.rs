//! `aether-enc-v2`: 512-bit key material for data at rest and per-object encryption.
//!
//! This is NOT an "AES-512" cipher (no such standard exists). It is a cascade of two
//! independent 256-bit keys, 512 bits in total:
//!
//! 1. the inner layer seals the plaintext with AES-256-GCM under key A;
//! 2. the outer layer seals that ciphertext with ChaCha20-Poly1305 under key B.
//!
//! Keys A and B are HKDF-SHA-512 outputs from a 64-byte master key, with distinct
//! labels for each layer, purpose and context (for example a vault, a channel or an
//! object id). Every object also gets a fresh random 32-byte salt, so each object is
//! sealed under its own derived keys, and each layer uses a fresh random 96-bit nonce.
//!
//! Wire format (all lengths fixed except the ciphertext):
//! `0x02 | object_salt[32] | nonce_aes[12] | nonce_chacha[12] | outer_ciphertext`.
//! The version byte and the whole header are authenticated as AAD by both layers.
//! Both authentication tags must verify before any plaintext is returned.
//!
//! Key material is held in `Zeroizing` buffers and never leaves this module in clear form.

use aes_gcm::{aead::Aead as _, Aes256Gcm, KeyInit as _, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaNonce};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::AetherError;

/// Format identifier. Stored as the leading version byte and in every derivation label.
pub const FORMAT_ID: &str = "aether-enc-v2";
const VERSION: u8 = 0x02;
pub const MASTER_KEY_LEN: usize = 64;
const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = 1 + SALT_LEN + NONCE_LEN + NONCE_LEN;
const TAG_LEN: usize = 16;

/// A 512-bit master key (64 random bytes) from the platform key store.
pub struct MasterKey(Zeroizing<[u8; MASTER_KEY_LEN]>);

impl MasterKey {
    /// Wraps 64 bytes of key material. Any other length is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AetherError> {
        let arr: [u8; MASTER_KEY_LEN] = bytes.try_into().map_err(|_| AetherError::InvalidKey)?;
        Ok(Self(Zeroizing::new(arr)))
    }

    /// Generates a fresh random master key. Callers store it in the OS or hardware keystore.
    pub fn generate() -> Self {
        let mut k = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        OsRng.fill_bytes(&mut *k);
        Self(k)
    }

    fn expand(&self, salt: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>, AetherError> {
        let hk = Hkdf::<Sha512>::new(Some(salt), &self.0[..]);
        let mut out = Zeroizing::new([0u8; 32]);
        hk.expand(info, &mut *out).map_err(|_| AetherError::InvalidKey)?;
        Ok(out)
    }
}

/// Builds an unambiguous HKDF info string: the format id, the purpose, then each
/// context part, each prefixed by its length (so no two inputs can collide by concatenation).
fn info(layer: &[u8], purpose: &str, context: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in std::iter::once(FORMAT_ID.as_bytes()).chain(std::iter::once(layer)).chain(std::iter::once(purpose.as_bytes())).chain(context.iter().copied()) {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// The two independent 256-bit layer keys (inner AES-256-GCM, outer ChaCha20-Poly1305).
type LayerKeys = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

/// Derives the two independent layer keys for one object.
fn layer_keys(
    master: &MasterKey,
    salt: &[u8],
    purpose: &str,
    context: &[&[u8]],
) -> Result<LayerKeys, AetherError> {
    let a = master.expand(salt, &info(b"aes-256-gcm", purpose, context))?;
    let b = master.expand(salt, &info(b"chacha20-poly1305", purpose, context))?;
    Ok((a, b))
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

/// Seals `plaintext` under the cascade. `purpose` and `context` bind the output to a use
/// (for example `"vault"` and the vault id), so a blob cannot be replayed in another context.
pub fn seal(master: &MasterKey, purpose: &str, context: &[&[u8]], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, AetherError> {
    let salt: [u8; SALT_LEN] = random_bytes();
    let n_aes: [u8; NONCE_LEN] = random_bytes();
    let n_cha: [u8; NONCE_LEN] = random_bytes();
    let (k_aes, k_cha) = layer_keys(master, &salt, purpose, context)?;

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.push(VERSION);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&n_aes);
    header.extend_from_slice(&n_cha);

    // Inner layer: AES-256-GCM. AAD = header ‖ caller AAD.
    let inner_aad = [header.as_slice(), aad].concat();
    let aes = Aes256Gcm::new_from_slice(&k_aes[..]).map_err(|_| AetherError::InvalidKey)?;
    let inner = aes
        .encrypt(AesNonce::from_slice(&n_aes), aes_gcm::aead::Payload { msg: plaintext, aad: &inner_aad })
        .map_err(|_| AetherError::Decrypt)?;

    // Outer layer: ChaCha20-Poly1305 over the inner ciphertext. Same AAD.
    let cha = ChaCha20Poly1305::new_from_slice(&k_cha[..]).map_err(|_| AetherError::InvalidKey)?;
    let outer = cha
        .encrypt(ChaNonce::from_slice(&n_cha), chacha20poly1305::aead::Payload { msg: &inner, aad: &inner_aad })
        .map_err(|_| AetherError::Decrypt)?;

    let mut blob = header;
    blob.extend_from_slice(&outer);
    Ok(blob)
}

/// Opens a blob produced by [`seal`]. Verifies both tags; any failure returns `Decrypt`
/// with no detail about which layer or byte failed.
pub fn open(master: &MasterKey, purpose: &str, context: &[&[u8]], aad: &[u8], blob: &[u8]) -> Result<Vec<u8>, AetherError> {
    if blob.len() < HEADER_LEN + 2 * TAG_LEN || blob[0] != VERSION {
        return Err(AetherError::malformed("not an aether-enc-v2 blob"));
    }
    let header = &blob[..HEADER_LEN];
    let salt = &blob[1..1 + SALT_LEN];
    let n_aes = &blob[1 + SALT_LEN..1 + SALT_LEN + NONCE_LEN];
    let n_cha = &blob[1 + SALT_LEN + NONCE_LEN..HEADER_LEN];
    let outer = &blob[HEADER_LEN..];

    let (k_aes, k_cha) = layer_keys(master, salt, purpose, context)?;
    let inner_aad = [header, aad].concat();

    let cha = ChaCha20Poly1305::new_from_slice(&k_cha[..]).map_err(|_| AetherError::InvalidKey)?;
    let inner = Zeroizing::new(
        cha.decrypt(ChaNonce::from_slice(n_cha), chacha20poly1305::aead::Payload { msg: outer, aad: &inner_aad })
            .map_err(|_| AetherError::Decrypt)?,
    );

    let aes = Aes256Gcm::new_from_slice(&k_aes[..]).map_err(|_| AetherError::InvalidKey)?;
    aes.decrypt(AesNonce::from_slice(n_aes), aes_gcm::aead::Payload { msg: &inner, aad: &inner_aad })
        .map_err(|_| AetherError::Decrypt)
}

/// True if `blob` carries the v2 version byte. Used to pick the right reader during migration.
pub fn is_v2(blob: &[u8]) -> bool {
    blob.first() == Some(&VERSION)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    const PURPOSE: &str = "vault";

    fn master(seed: u8) -> MasterKey {
        MasterKey::from_bytes(&[seed; MASTER_KEY_LEN]).unwrap()
    }

    #[test]
    fn round_trip() {
        let m = master(7);
        let blob = seal(&m, PURPOSE, &[b"vault-1"], b"aad", b"classified payload").unwrap();
        assert!(is_v2(&blob));
        assert_eq!(open(&m, PURPOSE, &[b"vault-1"], b"aad", &blob).unwrap(), b"classified payload");
    }

    #[test]
    fn empty_plaintext_round_trips() {
        let m = master(7);
        let blob = seal(&m, PURPOSE, &[], &[], &[]).unwrap();
        assert!(open(&m, PURPOSE, &[], &[], &blob).unwrap().is_empty());
    }

    #[test]
    fn plaintext_not_visible_in_blob() {
        let m = master(7);
        let blob = seal(&m, PURPOSE, &[], &[], b"top secret payload").unwrap();
        assert!(!blob.windows(6).any(|w| w == b"secret"));
    }

    #[test]
    fn every_bit_flip_fails() {
        let m = master(9);
        let blob = seal(&m, PURPOSE, &[b"c"], b"aad", b"0123456789").unwrap();
        for i in 0..blob.len() {
            for bit in 0..8 {
                let mut bad = blob.clone();
                bad[i] ^= 1 << bit;
                assert!(open(&m, PURPOSE, &[b"c"], b"aad", &bad).is_err(), "flip at byte {i} bit {bit} accepted");
            }
        }
    }

    #[test]
    fn wrong_key_fails() {
        let blob = seal(&master(1), PURPOSE, &[], &[], b"x").unwrap();
        assert!(open(&master(2), PURPOSE, &[], &[], &blob).is_err());
    }

    #[test]
    fn wrong_purpose_context_or_aad_fails() {
        let m = master(3);
        let blob = seal(&m, PURPOSE, &[b"vault-1"], b"aad", b"x").unwrap();
        assert!(open(&m, "talk", &[b"vault-1"], b"aad", &blob).is_err());
        assert!(open(&m, PURPOSE, &[b"vault-2"], b"aad", &blob).is_err());
        assert!(open(&m, PURPOSE, &[b"vault-1"], b"other", &blob).is_err());
    }

    #[test]
    fn nonces_and_salts_are_unique() {
        let m = master(5);
        let mut nonces = HashSet::new();
        let mut salts = HashSet::new();
        for _ in 0..512 {
            let blob = seal(&m, PURPOSE, &[], &[], b"same plaintext").unwrap();
            salts.insert(blob[1..1 + SALT_LEN].to_vec());
            nonces.insert(blob[1 + SALT_LEN..HEADER_LEN].to_vec());
        }
        assert_eq!(salts.len(), 512);
        assert_eq!(nonces.len(), 512);
    }

    #[test]
    fn rejects_wrong_master_length_and_short_blobs() {
        assert!(matches!(MasterKey::from_bytes(&[0u8; 32]), Err(AetherError::InvalidKey)));
        let m = master(1);
        assert!(open(&m, PURPOSE, &[], &[], &[VERSION; 10]).is_err());
        assert!(!is_v2(&[0x01, 0, 0]));
    }
}
