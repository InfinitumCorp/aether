//! Double ratchet for chat forward secrecy, with HKDF-SHA-512 chains.
//!
//! The session starts from a 64-byte secret agreed with `hybrid` (X448 + ML-KEM-1024). Each
//! direction then has a symmetric chain that advances one message key at a time, and a fresh
//! X448 exchange happens whenever the other side sends with a new ratchet key. A message key is
//! used once and deleted; chain keys only move forward, so a compromised device cannot decrypt
//! messages that were already read. Keys for skipped messages are kept (up to `MAX_SKIP`) so
//! out-of-order delivery works.
//!
//! Each message body is sealed with the `aether-enc-v2` cascade under its message key, with the
//! header bound as AAD. State changes are applied only after a message authenticates.

use std::collections::HashMap;

use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::{cascade, AetherError};

type Result<T, E = AetherError> = std::result::Result<T, E>;

pub const MAX_SKIP: u32 = 100;
const X448_LEN: usize = 56;
const HEADER_LEN: usize = X448_LEN + 4 + 4;
const VERSION: u8 = 0x03;

/// Header sent in clear with each message: the sender's current ratchet key, the length of its
/// previous sending chain, and this message's index in the current chain.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub dh: [u8; X448_LEN],
    pub pn: u32,
    pub n: u32,
}

impl Header {
    fn to_bytes(self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[..X448_LEN].copy_from_slice(&self.dh);
        out[X448_LEN..X448_LEN + 4].copy_from_slice(&self.pn.to_be_bytes());
        out[X448_LEN + 4..].copy_from_slice(&self.n.to_be_bytes());
        out
    }

    fn from_bytes(b: &[u8]) -> Result<Self, AetherError> {
        if b.len() != HEADER_LEN {
            return Err(AetherError::malformed("ratchet header has the wrong length"));
        }
        Ok(Self {
            dh: b[..X448_LEN].try_into().expect("length checked"),
            pn: u32::from_be_bytes(b[X448_LEN..X448_LEN + 4].try_into().expect("4 bytes")),
            n: u32::from_be_bytes(b[X448_LEN + 4..].try_into().expect("4 bytes")),
        })
    }
}

type MessageKey = Zeroizing<[u8; 64]>;

/// One side of a double-ratchet session. Cloneable so that a failed decrypt can roll back.
#[derive(Clone)]
pub struct Ratchet {
    root: Zeroizing<[u8; 32]>,
    dhs: Zeroizing<[u8; X448_LEN]>,
    dhr: Option<[u8; X448_LEN]>,
    cks: Option<Zeroizing<[u8; 32]>>,
    ckr: Option<Zeroizing<[u8; 32]>>,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped: HashMap<([u8; X448_LEN], u32), MessageKey>,
}

/// HKDF-SHA-512 root step: (new root key, new chain key) from the old root and a DH output.
fn kdf_root(root: &[u8; 32], dh_out: &[u8]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let hk = Hkdf::<Sha512>::new(Some(root), dh_out);
    let mut out = Zeroizing::new([0u8; 64]);
    hk.expand(b"aether-ratchet-root", &mut *out).expect("64 bytes is valid");
    let mut r = Zeroizing::new([0u8; 32]);
    let mut c = Zeroizing::new([0u8; 32]);
    r.copy_from_slice(&out[..32]);
    c.copy_from_slice(&out[32..]);
    (r, c)
}

/// HKDF-SHA-512 chain step: (next chain key, 64-byte message key) from a chain key.
fn kdf_chain(ck: &[u8; 32]) -> (Zeroizing<[u8; 32]>, MessageKey) {
    let hk = Hkdf::<Sha512>::new(None, ck);
    let mut out = Zeroizing::new([0u8; 96]);
    hk.expand(b"aether-ratchet-chain", &mut *out).expect("96 bytes is valid");
    let mut next = Zeroizing::new([0u8; 32]);
    let mut mk = Zeroizing::new([0u8; 64]);
    next.copy_from_slice(&out[..32]);
    mk.copy_from_slice(&out[32..]);
    (next, mk)
}

fn dh(secret: &[u8; X448_LEN], their_pub: &[u8; X448_LEN]) -> Result<Zeroizing<Vec<u8>>, AetherError> {
    let s = x448::Secret::from(*secret);
    let p = x448::PublicKey::from_bytes(their_pub).ok_or(AetherError::malformed("invalid ratchet public key"))?;
    let shared = s.as_diffie_hellman(&p).ok_or(AetherError::InvalidKey)?;
    Ok(Zeroizing::new(shared.as_bytes().to_vec()))
}

fn new_secret() -> [u8; X448_LEN] {
    let mut b = [0u8; X448_LEN];
    OsRng.fill_bytes(&mut b);
    b
}

fn public_of(secret: &[u8; X448_LEN]) -> [u8; X448_LEN] {
    *x448::PublicKey::from(&x448::Secret::from(*secret)).as_bytes()
}

/// Derives the 32-byte root for a new session from the hybrid 64-byte secret.
fn root_from(shared: &[u8; 64]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha512>::new(Some(b"aether-ratchet-init"), shared);
    let mut r = Zeroizing::new([0u8; 32]);
    hk.expand(b"aether-ratchet root", &mut *r).expect("32 bytes is valid");
    r
}

fn open_with(mk: &MessageKey, header: &Header, blob: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, AetherError> {
    let master = cascade::MasterKey::from_bytes(&mk[..])?;
    let body_aad = [header.to_bytes().as_slice(), aad].concat();
    let pt = cascade::open(&master, "ratchet", &[], &body_aad, blob)?;
    Ok(Zeroizing::new(pt))
}

impl Ratchet {
    /// Sender side of a new session. `shared` is the hybrid 64-byte secret; `their_pub` is the
    /// recipient's initial ratchet public key (their X448 bundle key).
    pub fn init_sender(shared: &[u8; 64], their_pub: &[u8; X448_LEN]) -> Result<Self, AetherError> {
        let root = root_from(shared);
        let dhs = new_secret();
        let out = dh(&dhs, their_pub)?;
        let (root, cks) = kdf_root(&root, &out);
        Ok(Self {
            root,
            dhs: Zeroizing::new(dhs),
            dhr: Some(*their_pub),
            cks: Some(cks),
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: HashMap::new(),
        })
    }

    /// Recipient side. `my_secret` is the X448 secret matching the bundle the sender used.
    pub fn init_receiver(shared: &[u8; 64], my_secret: [u8; X448_LEN]) -> Self {
        Self {
            root: root_from(shared),
            dhs: Zeroizing::new(my_secret),
            dhr: None,
            cks: None,
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: HashMap::new(),
        }
    }

    /// Our current ratchet public key (goes into every header we send).
    pub fn public(&self) -> [u8; X448_LEN] {
        public_of(&self.dhs)
    }

    /// Encrypts the next message in the sending chain. Returns the clear header and the sealed body.
    pub fn encrypt(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<(Header, Vec<u8>), AetherError> {
        let cks = self.cks.clone().ok_or_else(|| AetherError::state("no sending chain yet"))?;
        let (next, mk) = kdf_chain(&cks);
        self.cks = Some(next);
        let header = Header { dh: self.public(), pn: self.pn, n: self.ns };
        self.ns += 1;
        let master = cascade::MasterKey::from_bytes(&mk[..])?;
        let body_aad = [header.to_bytes().as_slice(), aad].concat();
        let blob = cascade::seal(&master, "ratchet", &[], &body_aad, plaintext)?;
        Ok((header, blob))
    }

    /// Decrypts a message. State changes apply only if the message authenticates; a failed
    /// decrypt leaves the session exactly as it was.
    pub fn decrypt(&mut self, header: &Header, blob: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, AetherError> {
        let mut next = self.clone();
        let pt = next.decrypt_inner(header, blob, aad)?;
        *self = next;
        Ok(pt)
    }

    fn decrypt_inner(&mut self, header: &Header, blob: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, AetherError> {
        if let Some(mk) = self.skipped.remove(&(header.dh, header.n)) {
            return open_with(&mk, header, blob, aad);
        }
        if self.dhr != Some(header.dh) {
            self.skip_message_keys(header.pn)?;
            self.dh_ratchet(&header.dh)?;
        }
        self.skip_message_keys(header.n)?;
        let ckr = self.ckr.clone().ok_or(AetherError::Decrypt)?;
        let (next, mk) = kdf_chain(&ckr);
        self.ckr = Some(next);
        self.nr += 1;
        open_with(&mk, header, blob, aad)
    }

    /// Stores message keys for messages that have not arrived yet, up to `until` in the receiving chain.
    fn skip_message_keys(&mut self, until: u32) -> Result<(), AetherError> {
        let Some(mut ck) = self.ckr.clone() else { return Ok(()) };
        let Some(their) = self.dhr else { return Ok(()) };
        if until.saturating_sub(self.nr) > MAX_SKIP {
            return Err(AetherError::state("too many skipped messages"));
        }
        while self.nr < until {
            let (next, mk) = kdf_chain(&ck);
            self.skipped.insert((their, self.nr), mk);
            ck = next;
            self.nr += 1;
        }
        self.ckr = Some(ck);
        Ok(())
    }

    /// Starts a fresh DH ratchet step after the other side sent with a new ratchet key.
    fn dh_ratchet(&mut self, their: &[u8; X448_LEN]) -> Result<(), AetherError> {
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.dhr = Some(*their);
        let out = dh(&self.dhs, their)?;
        let (root, ckr) = kdf_root(&self.root, &out);
        self.root = root;
        self.ckr = Some(ckr);
        self.dhs = Zeroizing::new(new_secret());
        let out2 = dh(&self.dhs, their)?;
        let (root, cks) = kdf_root(&self.root, &out2);
        self.root = root;
        self.cks = Some(cks);
        Ok(())
    }
}

/// Wire form of one ratchet message: `0x03 | header[64] | sealed body`.
pub fn encode_message(header: &Header, blob: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + HEADER_LEN + blob.len());
    out.push(VERSION);
    out.extend_from_slice(&header.to_bytes());
    out.extend_from_slice(blob);
    out
}

pub fn decode_message(msg: &[u8]) -> Result<(Header, Vec<u8>), AetherError> {
    if msg.len() < 1 + HEADER_LEN + 1 || msg[0] != VERSION {
        return Err(AetherError::malformed("not a ratchet message"));
    }
    let header = Header::from_bytes(&msg[1..1 + HEADER_LEN])?;
    Ok((header, msg[1 + HEADER_LEN..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHARED: [u8; 64] = [7u8; 64];

    fn pair() -> (Ratchet, Ratchet) {
        let bob_secret = new_secret();
        let bob_pub = public_of(&bob_secret);
        let alice = Ratchet::init_sender(&SHARED, &bob_pub).unwrap();
        let bob = Ratchet::init_receiver(&SHARED, bob_secret);
        (alice, bob)
    }

    fn send(from: &mut Ratchet, to: &mut Ratchet, text: &[u8]) -> Result<Zeroizing<Vec<u8>>, AetherError> {
        let (h, blob) = from.encrypt(text, b"thread").unwrap();
        let wire = encode_message(&h, &blob);
        let (h2, b2) = decode_message(&wire)?;
        to.decrypt(&h2, &b2, b"thread")
    }

    #[test]
    fn conversation_both_ways_with_ratchet_steps() {
        let (mut alice, mut bob) = pair();
        assert_eq!(send(&mut alice, &mut bob, b"hello bob").unwrap().as_slice(), b"hello bob");
        assert_eq!(send(&mut bob, &mut alice, b"hello alice").unwrap().as_slice(), b"hello alice");
        let a_key_before = alice.public();
        assert_eq!(send(&mut alice, &mut bob, b"again").unwrap().as_slice(), b"again");
        assert_eq!(send(&mut bob, &mut alice, b"and back").unwrap().as_slice(), b"and back");
        assert_ne!(alice.public(), a_key_before, "a reply should rotate the sender's ratchet key");
    }

    #[test]
    fn out_of_order_delivery_uses_skipped_keys() {
        let (mut alice, mut bob) = pair();
        let m: Vec<_> = (0..3).map(|i| alice.encrypt(&[i], b"t").unwrap()).collect();
        assert_eq!(bob.decrypt(&m[2].0, &m[2].1, b"t").unwrap().as_slice(), &[2]);
        assert_eq!(bob.decrypt(&m[0].0, &m[0].1, b"t").unwrap().as_slice(), &[0]);
        assert_eq!(bob.decrypt(&m[1].0, &m[1].1, b"t").unwrap().as_slice(), &[1]);
    }

    #[test]
    fn a_replayed_message_is_refused() {
        let (mut alice, mut bob) = pair();
        let (h, blob) = alice.encrypt(b"once", b"t").unwrap();
        bob.decrypt(&h, &blob, b"t").unwrap();
        assert!(bob.decrypt(&h, &blob, b"t").is_err());
    }

    #[test]
    fn a_failed_decrypt_leaves_the_session_unchanged() {
        let (mut alice, mut bob) = pair();
        let (h, blob) = alice.encrypt(b"keep me", b"t").unwrap();
        let mut bad_blob = blob.clone();
        bad_blob[40] ^= 1;
        assert!(bob.decrypt(&h, &bad_blob, b"t").is_err());
        assert!(bob.decrypt(&h, &blob, b"wrong aad").is_err());
        assert_eq!(bob.decrypt(&h, &blob, b"t").unwrap().as_slice(), b"keep me");
    }

    #[test]
    fn tampered_header_fails() {
        let (mut alice, mut bob) = pair();
        let (mut h, blob) = alice.encrypt(b"x", b"t").unwrap();
        h.n += 1;
        assert!(bob.decrypt(&h, &blob, b"t").is_err());
    }

    #[test]
    fn too_many_skipped_messages_is_refused() {
        let (mut alice, mut bob) = pair();
        let mut last = None;
        for _ in 0..(MAX_SKIP + 5) {
            last = Some(alice.encrypt(b"x", b"t").unwrap());
        }
        let (h, blob) = last.unwrap();
        assert!(bob.decrypt(&h, &blob, b"t").is_err());
    }

    #[test]
    fn wire_format_round_trips_and_rejects_bad_version() {
        let (mut alice, _bob) = pair();
        let (h, blob) = alice.encrypt(b"x", b"t").unwrap();
        let wire = encode_message(&h, &blob);
        let (h2, b2) = decode_message(&wire).unwrap();
        assert_eq!(h2, h);
        assert_eq!(b2, blob);
        let mut bad = wire.clone();
        bad[0] = 0x02;
        assert!(decode_message(&bad).is_err());
    }
}
