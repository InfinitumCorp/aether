//! Device-local store-and-forward queue of texts waiting for a live session.
//! The queue holds plaintext until the caller encrypts it with an existing session.
//! Items stay until the peer ACKs them, or until their TTL expires. It is not a
//! new cipher and not a relay.

use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};

/// Maximum queued texts per peer. The oldest is dropped when this is exceeded.
pub const MAX_QUEUED: usize = 100;

/// Default time-to-live for a queued text (24 hours).
pub const DEFAULT_TTL_MS: u64 = 24 * 60 * 60 * 1000;

/// One text waiting to be delivered to a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxItem {
    pub id: String,
    pub peer: String,
    pub body: String,
    pub enqueued_at_ms: u64,
    pub ttl_ms: u64,
}

impl OutboxItem {
    /// Instant at which the item is no longer eligible to send.
    pub fn expires_at_ms(&self) -> u64 {
        self.enqueued_at_ms.saturating_add(self.ttl_ms)
    }

    pub fn expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms()
    }
}

#[derive(Debug, Default)]
pub struct Outbox {
    queues: HashMap<String, VecDeque<OutboxItem>>,
    seq: u64,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn item_id(peer: &str, body: &str, now_ms: u64, seq: u64) -> String {
    let mut h = Sha256::new();
    h.update(b"AETHER-OUTBOX/1");
    h.update(peer.as_bytes());
    h.update([0]);
    h.update(body.as_bytes());
    h.update(now_ms.to_be_bytes());
    h.update(seq.to_be_bytes());
    let d = h.finalize();
    // 16 bytes (32 hex chars) is enough to identify an item.
    d[..16].iter().map(|b| format!("{b:02x}")).collect()
}

impl Outbox {
    /// Queue a text for `peer` with the default TTL, timestamped now.
    pub fn enqueue(&mut self, peer: &str, text: &str) -> Result<(), &'static str> {
        self.enqueue_at(peer, text, now_ms(), DEFAULT_TTL_MS).map(|_| ())
    }

    /// Queue a text for `peer` and return its id. The item stays until [`Self::ack`] or TTL.
    pub fn enqueue_at(
        &mut self,
        peer: &str,
        text: &str,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<String, &'static str> {
        if peer.is_empty() || text.is_empty() || text.len() > crate::MAX_BODY_BYTES {
            return Err("outbox rejected");
        }
        if ttl_ms == 0 {
            return Err("outbox rejected");
        }
        self.seq = self.seq.saturating_add(1);
        let item = OutboxItem {
            id: item_id(peer, text, now_ms, self.seq),
            peer: peer.to_owned(),
            body: text.to_owned(),
            enqueued_at_ms: now_ms,
            ttl_ms,
        };
        let id = item.id.clone();
        let q = self.queues.entry(peer.to_owned()).or_default();
        if q.len() >= MAX_QUEUED {
            // Reclaim expired items before evicting one that can still be delivered.
            q.retain(|i| !i.expired(now_ms));
        }
        while q.len() >= MAX_QUEUED {
            q.pop_front();
        }
        q.push_back(item);
        Ok(id)
    }

    /// Unacked, unexpired texts for `peer`, in enqueue order. They stay in the queue
    /// so a failed send can be retried until ACK or TTL.
    pub fn pending(&self, peer: &str, now_ms: u64) -> Vec<OutboxItem> {
        self.queues
            .get(peer)
            .map(|q| q.iter().filter(|i| !i.expired(now_ms)).cloned().collect())
            .unwrap_or_default()
    }

    /// Mark a previously queued item delivered. Idempotent: a second ACK is a no-op and
    /// returns false. Expired items can still be ACKed (they are then dropped).
    pub fn ack(&mut self, id: &str) -> bool {
        if id.is_empty() {
            return false;
        }
        let mut found_peer: Option<String> = None;
        for (peer, q) in self.queues.iter_mut() {
            if let Some(idx) = q.iter().position(|i| i.id == id) {
                q.remove(idx);
                found_peer = Some(peer.clone());
                break;
            }
        }
        if let Some(peer) = found_peer {
            if self.queues.get(&peer).is_some_and(|q| q.is_empty()) {
                self.queues.remove(&peer);
            }
            true
        } else {
            false
        }
    }

    /// Apply a delivery receipt whose body is the item id (`MessageKind::Receipt`).
    pub fn ack_receipt(&mut self, body: &str) -> bool {
        self.ack(body.trim())
    }

    /// Drop expired items. Returns how many were removed.
    pub fn sweep(&mut self, now_ms: u64) -> usize {
        let mut dropped = 0;
        self.queues.retain(|_, q| {
            let before = q.len();
            q.retain(|i| !i.expired(now_ms));
            dropped += before - q.len();
            !q.is_empty()
        });
        dropped
    }

    /// Take every queued text for `peer` (including expired) and remove them.
    /// Prefer [`Self::pending`] + [`Self::ack`] when the send may need to be retried.
    pub fn drain(&mut self, peer: &str) -> Vec<String> {
        self.queues
            .remove(peer)
            .map(|q| q.into_iter().map(|i| i.body).collect())
            .unwrap_or_default()
    }

    /// Like [`Self::drain`], but expired texts are discarded instead of returned,
    /// so a stale message is never sent after its TTL.
    pub fn drain_live(&mut self, peer: &str, now_ms: u64) -> Vec<String> {
        self.queues
            .remove(peer)
            .map(|q| {
                q.into_iter()
                    .filter(|i| !i.expired(now_ms))
                    .map(|i| i.body)
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drains_in_order_and_drops_the_oldest_past_the_cap() {
        let mut box_ = Outbox::default();
        box_.enqueue("peer", "one").unwrap();
        box_.enqueue("peer", "two").unwrap();
        assert_eq!(box_.drain("peer"), vec!["one".to_string(), "two".to_string()]);
        assert!(box_.drain("peer").is_empty());
        for i in 0..(MAX_QUEUED + 1) {
            box_.enqueue("peer", &format!("m{i}")).unwrap();
        }
        let got = box_.drain("peer");
        assert_eq!(got.len(), MAX_QUEUED);
        assert_eq!(got[0], "m1");
        assert_eq!(got[MAX_QUEUED - 1], format!("m{MAX_QUEUED}"));
    }

    #[test]
    fn rejects_empty_and_oversized_text() {
        let mut box_ = Outbox::default();
        assert!(box_.enqueue("", "x").is_err());
        assert!(box_.enqueue("peer", "").is_err());
        assert!(box_.enqueue("peer", &"x".repeat(crate::MAX_BODY_BYTES + 1)).is_err());
        assert_eq!(box_.enqueue("peer", "ok").unwrap(), ());
        assert!(box_.enqueue_at("peer", "ok", 1, 0).is_err());
    }

    #[test]
    fn pending_stays_until_ack_and_ack_is_idempotent() {
        let mut box_ = Outbox::default();
        let id = box_.enqueue_at("peer", "hello", 1_000, 60_000).unwrap();
        let again = box_.pending("peer", 1_001);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].id, id);
        assert_eq!(again[0].body, "hello");
        assert_eq!(box_.pending("peer", 1_001).len(), 1, "a read is not a delivery");
        assert!(box_.ack(&id));
        assert!(box_.pending("peer", 1_001).is_empty());
        assert!(!box_.ack(&id), "a second ACK is a no-op");
        assert!(!box_.ack(""));
        assert!(!box_.ack("missing"));
    }

    #[test]
    fn expired_items_are_not_pending_and_sweep_drops_them() {
        let mut box_ = Outbox::default();
        let live = box_.enqueue_at("peer", "live", 1_000, 5_000).unwrap();
        let stale = box_.enqueue_at("peer", "stale", 1_000, 200).unwrap();
        assert_eq!(
            box_.pending("peer", 1_400).iter().map(|i| i.id.clone()).collect::<Vec<_>>(),
            vec![live.clone()]
        );
        assert_eq!(box_.sweep(1_400), 1);
        assert!(box_.pending("peer", 1_400).iter().all(|i| i.id != stale));
        assert_eq!(box_.pending("peer", 1_400)[0].id, live);
        assert_eq!(box_.sweep(10_000), 1);
        assert!(box_.pending("peer", 10_000).is_empty());
    }

    #[test]
    fn a_receipt_body_acks_the_matching_item() {
        let mut box_ = Outbox::default();
        let id = box_.enqueue_at("alpha", "ping", 50, DEFAULT_TTL_MS).unwrap();
        box_.enqueue_at("beta", "other", 50, DEFAULT_TTL_MS).unwrap();
        assert!(box_.ack_receipt(&format!("  {id}  ")));
        assert!(box_.pending("alpha", 51).is_empty());
        assert_eq!(box_.pending("beta", 51).len(), 1);
    }

    #[test]
    fn each_item_gets_its_own_id() {
        let mut box_ = Outbox::default();
        let a = box_.enqueue_at("peer", "same", 9, 1_000).unwrap();
        let b = box_.enqueue_at("peer", "same", 9, 1_000).unwrap();
        assert_ne!(a, b);
        assert_eq!(box_.pending("peer", 9).len(), 2);
    }

    #[test]
    fn a_full_queue_reclaims_expired_items_before_evicting_live_ones() {
        let mut box_ = Outbox::default();
        let live = box_.enqueue_at("peer", "live", 0, 1_000_000).unwrap();
        for i in 0..(MAX_QUEUED - 1) {
            box_.enqueue_at("peer", &format!("s{i}"), 0, 10).unwrap();
        }
        box_.enqueue_at("peer", "new", 500, 1_000_000).unwrap();
        let ids: Vec<_> = box_.pending("peer", 500).into_iter().map(|i| i.body).collect();
        assert_eq!(ids, vec!["live".to_string(), "new".to_string()]);
        assert!(box_.ack(&live));
    }

    #[test]
    fn drain_live_discards_expired_texts() {
        let mut box_ = Outbox::default();
        box_.enqueue_at("peer", "stale", 0, 10).unwrap();
        box_.enqueue_at("peer", "fresh", 0, 1_000).unwrap();
        assert_eq!(box_.drain_live("peer", 100), vec!["fresh".to_string()]);
        assert!(box_.drain_live("peer", 100).is_empty());
    }
}
