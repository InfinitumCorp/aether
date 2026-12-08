//! `aether-mail-v1`: one message, one fresh per-message key, wrapped to every recipient device.
//!
//! The body is sealed once with a fresh random 64-byte message key `K` (AES-256-GCM then
//! ChaCha20-Poly1305, `aether-enc-v2`). `K` is then wrapped to each device with the hybrid
//! key agreement (X448 + ML-KEM-1024). The sender's own other devices are simply more entries
//! in the recipient list. The whole envelope is signed by the sender with Ed25519.
//!
//! Layout: `0x03 | msg_id[16] | count u16 | count x entry | body_len u32 | body | sig[64]`
//! where an entry is `fingerprint[64] | ephemeral_x448[56] | kem_ct[1568] | wrap_len u16 | wrap`.
//! The server stores these bytes and never holds a key.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::{
    cascade,
    hybrid::{self, HybridKeypair, HybridPublic, KEM_CT_LEN, X448_LEN},
    AetherError,
};

const VERSION: u8 = 0x03;
const BODY_PURPOSE: &str = "mail-body";
const WRAP_PURPOSE: &str = "mail-key";
const SIG_LEN: usize = 64;
const FP_LEN: usize = 64;
const MSG_ID_LEN: usize = 16;
/// Largest number of devices one message can go to (the count field is u16; keep it sane).
pub const MAX_RECIPIENTS: usize = 256;
/// Largest plaintext one message can carry.
pub const MAX_PLAINTEXT: usize = 8 * 1024 * 1024;

fn fresh_message_key() -> Zeroizing<[u8; 64]> {
    let mut k = Zeroizing::new([0u8; 64]);
    OsRng.fill_bytes(&mut *k);
    k
}

/// Seals `plaintext` once and wraps the message key for every device in `recipients`.
/// Include the sender's own other devices in `recipients` to let them read their sent mail.
pub fn seal_fanout(
    sender: &SigningKey,
    recipients: &[HybridPublic],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, AetherError> {
    if recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {
        return Err(AetherError::malformed("recipient count out of range"));
    }
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(AetherError::malformed("plaintext too large"));
    }
    let mut msg_id = [0u8; MSG_ID_LEN];
    OsRng.fill_bytes(&mut msg_id);
    let key = fresh_message_key();

    let mut out = Vec::with_capacity(64 + recipients.len() * 1700 + plaintext.len());
    out.push(VERSION);
    out.extend_from_slice(&msg_id);
    out.extend_from_slice(&(recipients.len() as u16).to_be_bytes());

    // Wrap K to each device. Each wrap is bound to the header so far and to that device's fingerprint.
    for r in recipients {
        let (capsule, shared) = hybrid::encapsulate(r)?;
        let wrap_master = cascade::MasterKey::from_bytes(&shared[..])?;
        let fp = r.fingerprint();
        let mut entry = Vec::with_capacity(FP_LEN + X448_LEN + KEM_CT_LEN + 2 + 200);
        entry.extend_from_slice(&fp);
        entry.extend_from_slice(&capsule.ephemeral_x448);
        entry.extend_from_slice(&capsule.kem_ciphertext);
        let wrap_aad = [out.as_slice(), entry.as_slice(), aad].concat();
        let wrap = cascade::seal(&wrap_master, WRAP_PURPOSE, &[fp.as_slice()], &wrap_aad, &key[..])?;
        entry.extend_from_slice(&(wrap.len() as u16).to_be_bytes());
        entry.extend_from_slice(&wrap);
        out.extend_from_slice(&entry);
    }

    // Seal the body once, bound to the whole header (every wrap) and the caller's AAD.
    let body_master = cascade::MasterKey::from_bytes(&key[..])?;
    let body_aad = [out.as_slice(), aad].concat();
    let body = cascade::seal(&body_master, BODY_PURPOSE, &[&msg_id], &body_aad, plaintext)?;
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);

    let sig = sender.sign(&out);
    out.extend_from_slice(&sig.to_bytes());
    Ok(out)
}

/// Opens an envelope for `recipient`. The signature must verify under `expected_sender`.
/// Any failure (not a recipient, tampering, wrong sender) returns an error with no detail.
pub fn open_fanout(
    recipient: &HybridKeypair,
    expected_sender: &VerifyingKey,
    aad: &[u8],
    envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AetherError> {
    if envelope.len() < 1 + MSG_ID_LEN + 2 + SIG_LEN || envelope[0] != VERSION {
        return Err(AetherError::malformed("not an aether-mail-v1 envelope"));
    }
    let (signed, sig_bytes) = envelope.split_at(envelope.len() - SIG_LEN);
    let sig = Signature::from_slice(sig_bytes).map_err(|_| AetherError::Decrypt)?;
    expected_sender.verify(signed, &sig).map_err(|_| AetherError::Decrypt)?;

    let msg_id: [u8; MSG_ID_LEN] = signed[1..1 + MSG_ID_LEN].try_into().expect("length checked");
    let count = u16::from_be_bytes([signed[1 + MSG_ID_LEN], signed[2 + MSG_ID_LEN]]) as usize;
    let my_fp = recipient.public().fingerprint();

    // Walk the entries; the header is everything before the body length.
    let mut pos = 1 + MSG_ID_LEN + 2;
    // (entry start, wrap-length field position, wrap bytes) for this recipient's entry.
    let mut wrapped_key: Option<(usize, usize, Vec<u8>)> = None;
    for _ in 0..count {
        let entry_start = pos;
        let fp = signed.get(pos..pos + FP_LEN).ok_or_else(|| AetherError::malformed("truncated envelope"))?;
        let eph_start = pos + FP_LEN;
        let kem_start = eph_start + X448_LEN;
        let wl_pos = kem_start + KEM_CT_LEN;
        let wl_bytes = signed.get(wl_pos..wl_pos + 2).ok_or_else(|| AetherError::malformed("truncated envelope"))?;
        let wl = u16::from_be_bytes([wl_bytes[0], wl_bytes[1]]) as usize;
        let wrap_start = wl_pos + 2;
        let wrap_end = wrap_start + wl;
        if wrap_end > signed.len() {
            return Err(AetherError::malformed("truncated envelope"));
        }
        if fp == my_fp.as_slice() && wrapped_key.is_none() {
            wrapped_key = Some((entry_start, wl_pos, signed[wrap_start..wrap_end].to_vec()));
        }
        pos = wrap_end;
    }
    let body_len_pos = pos;
    let body_len_bytes = signed.get(body_len_pos..body_len_pos + 4).ok_or_else(|| AetherError::malformed("truncated envelope"))?;
    let body_len = u32::from_be_bytes([body_len_bytes[0], body_len_bytes[1], body_len_bytes[2], body_len_bytes[3]]) as usize;
    let body_start = body_len_pos + 4;
    if body_start + body_len != signed.len() {
        return Err(AetherError::malformed("envelope length mismatch"));
    }
    // Not in the recipient list: refuse without saying why.
    let (entry_start, wl_pos, wrap) = wrapped_key.ok_or(AetherError::Decrypt)?;
    let fp = my_fp;
    let eph: [u8; X448_LEN] = signed[entry_start + FP_LEN..entry_start + FP_LEN + X448_LEN].try_into().expect("length checked");
    let kem = signed[entry_start + FP_LEN + X448_LEN..entry_start + FP_LEN + X448_LEN + KEM_CT_LEN].to_vec();
    let shared = hybrid::decapsulate(recipient, &hybrid::HybridCapsule { ephemeral_x448: eph, kem_ciphertext: kem })?;
    let wrap_master = cascade::MasterKey::from_bytes(&shared[..])?;
    // The sealer bound the header up to this entry's wrap-length field, then the caller's AAD.
    let wrap_aad = [&signed[..wl_pos], aad].concat();
    let key = Zeroizing::new(cascade::open(&wrap_master, WRAP_PURPOSE, &[fp.as_slice()], &wrap_aad, &wrap)?);
    let body_master = cascade::MasterKey::from_bytes(&key[..])?;
    let body_aad = [&signed[..body_len_pos], aad].concat();
    let pt = cascade::open(&body_master, BODY_PURPOSE, &[&msg_id], &body_aad, &signed[body_start..])?;
    Ok(Zeroizing::new(pt))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    fn sender() -> SigningKey {
        SigningKey::generate(&mut OsRng)
    }

    #[test]
    fn every_listed_device_opens_and_the_sender_own_device_too() {
        let alice = sender();
        let bob = HybridKeypair::generate();
        let carol = HybridKeypair::generate();
        let alice_laptop = HybridKeypair::generate();
        let list = [bob.public().clone(), carol.public().clone(), alice_laptop.public().clone()];
        let env = seal_fanout(&alice, &list, b"thread", b"fan-out payload").unwrap();
        for dev in [&bob, &carol, &alice_laptop] {
            let got = open_fanout(dev, &alice.verifying_key(), b"thread", &env).unwrap();
            assert_eq!(got.as_slice(), b"fan-out payload");
        }
    }

    #[test]
    fn a_device_not_in_the_list_cannot_open() {
        let alice = sender();
        let bob = HybridKeypair::generate();
        let eve = HybridKeypair::generate();
        let env = seal_fanout(&alice, &[bob.public().clone()], &[], b"x").unwrap();
        assert!(open_fanout(&eve, &alice.verifying_key(), &[], &env).is_err());
    }

    #[test]
    fn body_is_stored_once_and_holds_no_plaintext() {
        let alice = sender();
        let devices: Vec<HybridPublic> = (0..4).map(|_| HybridKeypair::generate().public().clone()).collect();
        let env = seal_fanout(&alice, &devices, &[], b"confidential payload text").unwrap();
        assert!(!env.windows(12).any(|w| w == b"confidential"));
        // The body appears once: a 4-device envelope is not four copies of the message.
        let one = seal_fanout(&alice, &devices[..1], &[], &vec![0x41u8; 4000]).unwrap();
        let four = seal_fanout(&alice, &devices, &[], &vec![0x41u8; 4000]).unwrap();
        // Each extra device adds one wrap entry (about 1.9 KB of key material), never another
        // 4000-byte body. The per-device growth must stay under the body size.
        let per_device = (four.len() - one.len()) / 3;
        assert!(per_device < 2500, "per-device growth {per_device} looks like a repeated body");
    }

    #[test]
    fn each_message_gets_a_fresh_key_and_id() {
        let alice = sender();
        let bob = HybridKeypair::generate();
        let a = seal_fanout(&alice, &[bob.public().clone()], &[], b"same").unwrap();
        let b = seal_fanout(&alice, &[bob.public().clone()], &[], b"same").unwrap();
        assert_ne!(a, b);
        assert_ne!(a[1..17], b[1..17], "message ids must differ");
    }

    #[test]
    fn wrong_sender_is_refused() {
        let alice = sender();
        let mallory = sender();
        let bob = HybridKeypair::generate();
        let env = seal_fanout(&mallory, &[bob.public().clone()], &[], b"x").unwrap();
        assert!(open_fanout(&bob, &alice.verifying_key(), &[], &env).is_err());
    }

    #[test]
    fn tampering_and_wrong_aad_fail() {
        let alice = sender();
        let bob = HybridKeypair::generate();
        let carol = HybridKeypair::generate();
        let list = [bob.public().clone(), carol.public().clone()];
        let env = seal_fanout(&alice, &list, b"aad", b"0123456789").unwrap();
        assert!(open_fanout(&bob, &alice.verifying_key(), b"other", &env).is_err());
        let positions = [0, 3, 20, 100, env.len() / 2, env.len() - SIG_LEN - 1, env.len() - 1];
        for &i in &positions {
            let mut bad = env.clone();
            bad[i] ^= 0x01;
            assert!(open_fanout(&bob, &alice.verifying_key(), b"aad", &bad).is_err(), "flip at {i} accepted");
        }
    }

    #[test]
    fn empty_and_oversized_lists_are_refused() {
        let alice = sender();
        assert!(seal_fanout(&alice, &[], &[], b"x").is_err());
        let bob = HybridKeypair::generate().public().clone();
        let too_many = vec![bob; MAX_RECIPIENTS + 1];
        assert!(seal_fanout(&alice, &too_many, &[], b"x").is_err());
    }
}
