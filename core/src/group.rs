//! Group (unit or channel) keys with epochs.
//!
//! A group has a 64-byte root per epoch. The epoch's message key is HKDF-SHA-512 of the root,
//! bound to the group id and the epoch number, so keys never repeat across groups or epochs.
//! When membership changes, or a device is reported lost, the sender makes a fresh random root
//! for the next epoch and seals it to each remaining member with `msg::seal` (hybrid KEM,
//! cascade, Ed25519 signature). A removed member is not a recipient, so they never receive the
//! new root and cannot read the new epoch.

use ed25519_dalek::{SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::{
    hybrid::{HybridKeypair, HybridPublic},
    msg, AetherError,
};

/// One epoch of one group: the group id, the epoch number and the epoch root.
pub struct GroupEpoch {
    group_id: Vec<u8>,
    epoch: u64,
    root: Zeroizing<[u8; 64]>,
}

/// A fresh 64-byte root from the OS RNG.
pub fn fresh_root() -> Zeroizing<[u8; 64]> {
    let mut r = Zeroizing::new([0u8; 64]);
    OsRng.fill_bytes(&mut *r);
    r
}

fn aad(group_id: &[u8], epoch: u64) -> Vec<u8> {
    [group_id, &epoch.to_be_bytes()].concat()
}

impl GroupEpoch {
    pub fn new(group_id: &[u8], epoch: u64, root: Zeroizing<[u8; 64]>) -> Result<Self, AetherError> {
        if group_id.is_empty() || group_id.len() > 64 {
            return Err(AetherError::malformed("group id must be 1 to 64 bytes"));
        }
        Ok(Self { group_id: group_id.to_vec(), epoch, root })
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The epoch message key, 64 bytes, for the cascade. Different groups or epochs never share it.
    pub fn message_key(&self) -> Zeroizing<[u8; 64]> {
        let hk = Hkdf::<Sha512>::new(Some(b"aether-group-v2"), &self.root[..]);
        let info = aad(&self.group_id, self.epoch);
        let mut key = Zeroizing::new([0u8; 64]);
        hk.expand(&[b"aether-group-v2 key".as_slice(), &info].concat(), &mut *key).expect("64 bytes is valid");
        key
    }

    /// Seals this epoch's root to each recipient (the members who keep access). Returns one
    /// sealed envelope per recipient, in the same order.
    pub fn distribute(&self, sender: &SigningKey, recipients: &[HybridPublic]) -> Result<Vec<Vec<u8>>, AetherError> {
        let bind = aad(&self.group_id, self.epoch);
        recipients.iter().map(|r| msg::seal(sender, r, &bind, &self.root[..])).collect()
    }

    /// Starts the next epoch after a membership change or a lost device (remote revoke). The new
    /// epoch number is exactly one higher, its root is fresh, and it is sealed only to `remaining`:
    /// the devices that keep access. A removed or revoked device must not appear in `remaining`.
    /// Returns the new epoch and one sealed envelope per remaining member, in the same order.
    pub fn rotate(
        &self,
        sender: &SigningKey,
        remaining: &[HybridPublic],
    ) -> Result<(Self, Vec<Vec<u8>>), AetherError> {
        if remaining.is_empty() {
            return Err(AetherError::malformed("a group epoch needs at least one remaining member"));
        }
        let next_epoch = self.epoch.checked_add(1).ok_or_else(|| AetherError::malformed("epoch number exhausted"))?;
        let next = Self::new(&self.group_id, next_epoch, fresh_root())?;
        let sealed = next.distribute(sender, remaining)?;
        Ok((next, sealed))
    }

    /// Opens an epoch root sealed for this device and returns the epoch.
    pub fn receive(
        keypair: &HybridKeypair,
        sender: &VerifyingKey,
        group_id: &[u8],
        epoch: u64,
        sealed: &[u8],
    ) -> Result<Self, AetherError> {
        let pt = msg::open(keypair, sender, &aad(group_id, epoch), sealed)?;
        // Copy straight into a zeroizing buffer: a plain `[u8; 64]` local would leave an
        // unzeroized copy of the root on the stack.
        if pt.len() != 64 {
            return Err(AetherError::malformed("epoch root has the wrong length"));
        }
        let mut root = Zeroizing::new([0u8; 64]);
        root.copy_from_slice(&pt);
        Self::new(group_id, epoch, root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn signer() -> SigningKey {
        SigningKey::generate(&mut OsRng)
    }

    #[test]
    fn members_derive_the_same_message_key() {
        let s = signer();
        let (a, b) = (HybridKeypair::generate(), HybridKeypair::generate());
        let root = fresh_root();
        let epoch = GroupEpoch::new(b"unit-7", 0, root.clone()).unwrap();
        let sealed = epoch.distribute(&s, &[a.public().clone(), b.public().clone()]).unwrap();
        let got_a = GroupEpoch::receive(&a, &s.verifying_key(), b"unit-7", 0, &sealed[0]).unwrap();
        let got_b = GroupEpoch::receive(&b, &s.verifying_key(), b"unit-7", 0, &sealed[1]).unwrap();
        assert_eq!(*got_a.message_key(), *epoch.message_key());
        assert_eq!(*got_b.message_key(), *epoch.message_key());
    }

    #[test]
    fn keys_are_separated_by_group_and_epoch() {
        let root = fresh_root();
        let base = GroupEpoch::new(b"unit-7", 0, root.clone()).unwrap().message_key();
        let other_epoch = GroupEpoch::new(b"unit-7", 1, root.clone()).unwrap().message_key();
        let other_group = GroupEpoch::new(b"unit-8", 0, root).unwrap().message_key();
        assert_ne!(*base, *other_epoch);
        assert_ne!(*base, *other_group);
    }

    #[test]
    fn a_wrong_group_or_epoch_cannot_open_the_root() {
        let s = signer();
        let a = HybridKeypair::generate();
        let sealed = GroupEpoch::new(b"unit-7", 3, fresh_root()).unwrap().distribute(&s, &[a.public().clone()]).unwrap();
        assert!(GroupEpoch::receive(&a, &s.verifying_key(), b"unit-8", 3, &sealed[0]).is_err());
        assert!(GroupEpoch::receive(&a, &s.verifying_key(), b"unit-7", 4, &sealed[0]).is_err());
    }

    #[test]
    fn removing_a_member_rekeys_and_the_removed_member_is_locked_out() {
        let s = signer();
        let (keep, removed) = (HybridKeypair::generate(), HybridKeypair::generate());
        let old = GroupEpoch::new(b"unit-7", 0, fresh_root()).unwrap();
        // Epoch 0 was delivered to both members.
        let old_sealed = old.distribute(&s, &[keep.public().clone(), removed.public().clone()]).unwrap();
        let removed_old = GroupEpoch::receive(&removed, &s.verifying_key(), b"unit-7", 0, &old_sealed[1]).unwrap();

        // The removed member is reported lost: epoch 1 gets a fresh root and goes only to `keep`.
        let new = GroupEpoch::new(b"unit-7", 1, fresh_root()).unwrap();
        let new_sealed = new.distribute(&s, &[keep.public().clone()]).unwrap();
        let keep_new = GroupEpoch::receive(&keep, &s.verifying_key(), b"unit-7", 1, &new_sealed[0]).unwrap();

        assert_eq!(*keep_new.message_key(), *new.message_key());
        assert_ne!(*removed_old.message_key(), *new.message_key());
        // The removed device cannot open the new distribution at all.
        assert!(GroupEpoch::receive(&removed, &s.verifying_key(), b"unit-7", 1, &new_sealed[0]).is_err());
    }

    #[test]
    fn rotate_after_a_lost_device_excludes_it_and_advances_the_epoch() {
        let s = signer();
        let (keep, lost) = (HybridKeypair::generate(), HybridKeypair::generate());
        let current = GroupEpoch::new(b"unit-7", 4, fresh_root()).unwrap();
        let (next, sealed) = current.rotate(&s, &[keep.public().clone()]).unwrap();
        assert_eq!(next.epoch(), 5);
        assert_eq!(sealed.len(), 1);
        let keep_next = GroupEpoch::receive(&keep, &s.verifying_key(), b"unit-7", 5, &sealed[0]).unwrap();
        assert_eq!(*keep_next.message_key(), *next.message_key());
        assert_ne!(*next.message_key(), *current.message_key());
        // The lost device cannot open the new epoch, even with the new envelope in hand.
        assert!(GroupEpoch::receive(&lost, &s.verifying_key(), b"unit-7", 5, &sealed[0]).is_err());
    }

    #[test]
    fn rotate_refuses_an_empty_membership_and_an_exhausted_epoch() {
        let s = signer();
        let a = HybridKeypair::generate();
        let current = GroupEpoch::new(b"unit-7", 0, fresh_root()).unwrap();
        assert!(current.rotate(&s, &[]).is_err());
        let last = GroupEpoch::new(b"unit-7", u64::MAX, fresh_root()).unwrap();
        assert!(last.rotate(&s, &[a.public().clone()]).is_err());
    }

    #[test]
    fn an_epoch_root_of_the_wrong_length_is_refused() {
        let s = signer();
        let a = HybridKeypair::generate();
        // Correctly signed and bound to this group and epoch, but one byte short of a root.
        let short = msg::seal(&s, a.public(), &aad(b"unit-7", 0), &[7u8; 63]).unwrap();
        assert!(GroupEpoch::receive(&a, &s.verifying_key(), b"unit-7", 0, &short).is_err());
    }

    #[test]
    fn a_distribution_from_another_sender_is_refused() {
        let real = signer();
        let impostor = signer();
        let a = HybridKeypair::generate();
        let sealed = GroupEpoch::new(b"unit-7", 0, fresh_root()).unwrap().distribute(&impostor, &[a.public().clone()]).unwrap();
        assert!(GroupEpoch::receive(&a, &real.verifying_key(), b"unit-7", 0, &sealed[0]).is_err());
    }
}
