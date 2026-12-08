//! `aether-link-v2`: cascade-sealed mesh link frames.
//!
//! Each frame is sealed with the `aether-enc-v2` cascade (AES-256-GCM then ChaCha20-Poly1305,
//! 512-bit key material, HKDF-SHA-512). The sequence number is bound into the AAD, so a frame
//! cannot be reordered to another position without failing authentication. This is 512-bit key
//! material; it is not an "AES-512" cipher.
//!
//! Frame wire format: `seq u64 BE | cascade blob`.

use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::cascade::{self, MasterKey};
use crate::AetherError;

const LINK_PURPOSE: &str = "aether-link-v2";
const LABEL: &[u8] = b"aether-link-v2";

/// Derives the 64-byte link master key for one unit or channel and one direction, from a
/// shared secret established by the session handshake. Direction labels keep the two
/// directions apart, so a frame cannot be reflected back to its sender.
pub fn derive_link_master(
    shared_secret: &[u8],
    channel_id: &[u8],
    direction: u8,
) -> Result<MasterKey, AetherError> {
    if shared_secret.len() < 32 {
        return Err(AetherError::InvalidKey);
    }
    let mut info = Vec::with_capacity(channel_id.len() + 1 + LABEL.len());
    info.extend_from_slice(LABEL);
    info.extend_from_slice(channel_id);
    info.push(direction);
    let hk = Hkdf::<Sha512>::new(Some(LABEL), shared_secret);
    let mut out = Zeroizing::new([0u8; 64]);
    hk.expand(&info, &mut *out).map_err(|_| AetherError::InvalidKey)?;
    MasterKey::from_bytes(&out[..])
}

fn frame_aad(channel_id: &[u8], direction: u8, seq: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(channel_id.len() + 10);
    aad.extend_from_slice(&(channel_id.len() as u16).to_be_bytes());
    aad.extend_from_slice(channel_id);
    aad.push(direction);
    aad.extend_from_slice(&seq.to_be_bytes());
    aad
}

/// Sends frames for one channel and direction. The sequence number starts at 0 and never repeats.
pub struct LinkSender {
    master: MasterKey,
    channel_id: Vec<u8>,
    direction: u8,
    next_seq: u64,
}

impl LinkSender {
    pub fn new(master: MasterKey, channel_id: &[u8], direction: u8) -> Self {
        Self { master, channel_id: channel_id.to_vec(), direction, next_seq: 0 }
    }

    /// Seals one payload into a frame. Refuses once the sequence space is exhausted.
    pub fn seal_frame(&mut self, payload: &[u8]) -> Result<Vec<u8>, AetherError> {
        let seq = self.next_seq;
        self.next_seq = seq.checked_add(1).ok_or_else(|| AetherError::State {
            reason: "link sequence exhausted; re-key the link".to_owned(),
        })?;
        let aad = frame_aad(&self.channel_id, self.direction, seq);
        let blob = cascade::seal(&self.master, LINK_PURPOSE, &[&self.channel_id, &[self.direction]], &aad, payload)?;
        let mut frame = Vec::with_capacity(8 + blob.len());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&blob);
        Ok(frame)
    }
}

/// Opens frames for one channel and direction. Accepts each sequence number once, within a
/// 64-frame window behind the highest number seen. Older or duplicate frames are refused.
pub struct LinkReceiver {
    master: MasterKey,
    channel_id: Vec<u8>,
    direction: u8,
    highest: Option<u64>,
    seen: u64,
}

impl LinkReceiver {
    pub fn new(master: MasterKey, channel_id: &[u8], direction: u8) -> Self {
        Self { master, channel_id: channel_id.to_vec(), direction, highest: None, seen: 0 }
    }

    /// Opens one frame. The window state changes only after the frame authenticates.
    pub fn open_frame(&mut self, frame: &[u8]) -> Result<Vec<u8>, AetherError> {
        if frame.len() < 8 {
            return Err(AetherError::malformed("link frame too short"));
        }
        let mut seq_bytes = [0u8; 8];
        seq_bytes.copy_from_slice(&frame[..8]);
        let seq = u64::from_be_bytes(seq_bytes);
        let window_ok = match self.highest {
            None => true,
            Some(h) if seq > h => true,
            Some(h) => {
                let behind = h - seq;
                behind < 64 && (self.seen >> behind) & 1 == 0
            }
        };
        if !window_ok {
            return Err(AetherError::State { reason: "link frame replayed or too old".to_owned() });
        }
        let aad = frame_aad(&self.channel_id, self.direction, seq);
        let payload = cascade::open(&self.master, LINK_PURPOSE, &[&self.channel_id, &[self.direction]], &aad, &frame[8..])?;
        match self.highest {
            None => {
                self.highest = Some(seq);
                self.seen = 1;
            }
            Some(h) if seq > h => {
                let shift = seq - h;
                self.seen = if shift >= 64 { 0 } else { self.seen << shift };
                self.seen |= 1;
                self.highest = Some(seq);
            }
            Some(h) => {
                self.seen |= 1 << (h - seq);
            }
        }
        Ok(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(channel: &[u8], direction: u8) -> (LinkSender, LinkReceiver) {
        let secret = [7u8; 32];
        let m1 = derive_link_master(&secret, channel, direction).unwrap();
        let m2 = derive_link_master(&secret, channel, direction).unwrap();
        (LinkSender::new(m1, channel, direction), LinkReceiver::new(m2, channel, direction))
    }

    #[test]
    fn round_trip_in_order_and_out_of_order_within_window() {
        let (mut tx, mut rx) = pair(b"unit-7", 0);
        let frames: Vec<_> = (0..5u8).map(|i| tx.seal_frame(&[i; 20]).unwrap()).collect();
        assert_eq!(rx.open_frame(&frames[0]).unwrap(), vec![0u8; 20]);
        assert_eq!(rx.open_frame(&frames[3]).unwrap(), vec![3u8; 20]);
        assert_eq!(rx.open_frame(&frames[1]).unwrap(), vec![1u8; 20]);
        assert_eq!(rx.open_frame(&frames[2]).unwrap(), vec![2u8; 20]);
        assert_eq!(rx.open_frame(&frames[4]).unwrap(), vec![4u8; 20]);
    }

    #[test]
    fn duplicates_are_refused() {
        let (mut tx, mut rx) = pair(b"unit-7", 0);
        let f = tx.seal_frame(b"hello").unwrap();
        rx.open_frame(&f).unwrap();
        assert!(rx.open_frame(&f).is_err());
    }

    #[test]
    fn frames_older_than_the_window_are_refused() {
        let (mut tx, mut rx) = pair(b"unit-7", 0);
        let old = tx.seal_frame(b"old").unwrap();
        for _ in 0..70 {
            let f = tx.seal_frame(b"x").unwrap();
            rx.open_frame(&f).unwrap();
        }
        assert!(rx.open_frame(&old).is_err());
    }

    #[test]
    fn every_bit_flip_fails_and_does_not_advance_the_window() {
        let (mut tx, mut rx) = pair(b"unit-7", 0);
        let f = tx.seal_frame(b"tamper me").unwrap();
        for i in 0..f.len() {
            for bit in 0..8 {
                let mut bad = f.clone();
                bad[i] ^= 1 << bit;
                assert!(rx.open_frame(&bad).is_err(), "flip at byte {i} bit {bit} was accepted");
            }
        }
        // The genuine frame still opens after all the failed attempts.
        assert_eq!(rx.open_frame(&f).unwrap(), b"tamper me".to_vec());
    }

    #[test]
    fn wrong_channel_or_direction_cannot_open() {
        let secret = [7u8; 32];
        let mut tx = LinkSender::new(derive_link_master(&secret, b"unit-7", 0).unwrap(), b"unit-7", 0);
        let f = tx.seal_frame(b"secret").unwrap();
        let mut other_channel = LinkReceiver::new(derive_link_master(&secret, b"unit-8", 0).unwrap(), b"unit-8", 0);
        assert!(other_channel.open_frame(&f).is_err());
        let mut reflected = LinkReceiver::new(derive_link_master(&secret, b"unit-7", 1).unwrap(), b"unit-7", 1);
        assert!(reflected.open_frame(&f).is_err());
    }

    #[test]
    fn wrong_shared_secret_cannot_open() {
        let mut tx = LinkSender::new(derive_link_master(&[7u8; 32], b"c", 0).unwrap(), b"c", 0);
        let f = tx.seal_frame(b"x").unwrap();
        let mut rx = LinkReceiver::new(derive_link_master(&[8u8; 32], b"c", 0).unwrap(), b"c", 0);
        assert!(rx.open_frame(&f).is_err());
    }

    #[test]
    fn nonces_and_frames_are_unique_for_identical_payloads() {
        let (mut tx, _) = pair(b"unit-7", 0);
        let a = tx.seal_frame(b"same").unwrap();
        let b = tx.seal_frame(b"same").unwrap();
        assert_ne!(a, b);
        assert_ne!(a[..8], b[..8]);
    }

    #[test]
    fn short_secret_is_refused() {
        assert!(derive_link_master(&[1u8; 16], b"c", 0).is_err());
    }
}
