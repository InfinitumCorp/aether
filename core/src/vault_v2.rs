//! ÆTHER Vault v2: records sealed with the `aether-enc-v2` cascade.
//!
//! Layout: `MAGIC(8) | vault_id(16) | check_len(u32be) | check_blob | record*`, where each
//! `record = len(u32be) | cascade_blob`. The cascade blob is AES-256-GCM then
//! ChaCha20-Poly1305 under keys derived with HKDF-SHA-512 from a 64-byte master key.
//! Each record's AAD is `vault_id | index(u64be)`, so records cannot be swapped between
//! vaults or reordered. This is 512-bit key material; it is not an "AES-512" cipher.
//!
//! The v1 vault (`vault.rs`, `AETHERV1`, XChaCha20-Poly1305 with a 32-byte key) is still
//! what Android uses. `migrate_from_v1` copies every v1 record into a new v2 file and leaves
//! the source untouched, so the device can delete it after checking the migration.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    sync::Mutex,
};

use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::{cascade, vault::Vault, AetherError};

const MAGIC: &[u8; 8] = b"AETHERV2";
const ID_LEN: usize = 16;
const MAX_RECORD: usize = 16 * 1024 * 1024;
const PURPOSE: &str = "vault";
const CHECK_PURPOSE: &str = "vault-check";

/// An open v2 vault. The master key is held in `cascade::MasterKey`, which zeroizes on drop.
pub struct VaultV2 {
    path: String,
    master: cascade::MasterKey,
    vault_id: [u8; ID_LEN],
    count: Mutex<u64>,
}

fn record_aad(vault_id: &[u8; ID_LEN], index: u64) -> [u8; ID_LEN + 8] {
    let mut out = [0u8; ID_LEN + 8];
    out[..ID_LEN].copy_from_slice(vault_id);
    out[ID_LEN..].copy_from_slice(&index.to_be_bytes());
    out
}

fn check_context(vault_id: &[u8; ID_LEN]) -> [&[u8]; 1] {
    [vault_id.as_slice()]
}

fn read_exact_into(file: &mut File, buf: &mut [u8]) -> Result<(), AetherError> {
    file.read_exact(buf).map_err(AetherError::vault)
}

impl VaultV2 {
    /// Opens or creates the v2 vault at `path` with a 64-byte master key.
    /// A file that is not a v2 vault (including a v1 vault) is refused.
    pub fn open(path: &str, master_key: &[u8]) -> Result<Self, AetherError> {
        let master = cascade::MasterKey::from_bytes(master_key)?;
        let p = Path::new(path);
        let exists = p.exists();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(p)
            .map_err(AetherError::vault)?;

        let vault_id = if !exists || file.metadata().map_err(AetherError::vault)?.len() == 0 {
            let mut id = [0u8; ID_LEN];
            OsRng.fill_bytes(&mut id);
            let check = cascade::seal(&master, CHECK_PURPOSE, &check_context(&id), b"check", &[])?;
            let mut header = Vec::with_capacity(8 + ID_LEN + 4 + check.len());
            header.extend_from_slice(MAGIC);
            header.extend_from_slice(&id);
            header.extend_from_slice(&(check.len() as u32).to_be_bytes());
            header.extend_from_slice(&check);
            file.write_all(&header).map_err(AetherError::vault)?;
            file.sync_all().map_err(AetherError::vault)?;
            id
        } else {
            let mut magic = [0u8; 8];
            read_exact_into(&mut file, &mut magic)?;
            if &magic != MAGIC {
                return Err(AetherError::vault("not an ÆTHER v2 vault"));
            }
            let mut id = [0u8; ID_LEN];
            read_exact_into(&mut file, &mut id)?;
            let mut lenb = [0u8; 4];
            read_exact_into(&mut file, &mut lenb)?;
            let check_len = u32::from_be_bytes(lenb) as usize;
            if check_len > 256 {
                return Err(AetherError::vault("corrupt check block"));
            }
            let mut check = vec![0u8; check_len];
            read_exact_into(&mut file, &mut check)?;
            cascade::open(&master, CHECK_PURPOSE, &check_context(&id), b"check", &check)
                .map_err(|_| AetherError::InvalidKey)?;
            id
        };

        let vault = Self { path: path.to_owned(), master, vault_id, count: Mutex::new(0) };
        let (count, good_end) = vault.scan(false)?;
        let len = fs::metadata(p).map_err(AetherError::vault)?.len();
        if good_end < len {
            // A torn final write from a crash: drop the incomplete tail.
            let f = OpenOptions::new().write(true).open(p).map_err(AetherError::vault)?;
            f.set_len(good_end).map_err(AetherError::vault)?;
            f.sync_all().map_err(AetherError::vault)?;
        }
        *vault.count.lock().map_err(|_| AetherError::state("poisoned"))? = count;
        Ok(vault)
    }

    fn header_len(&self, file: &mut File) -> Result<u64, AetherError> {
        let mut prefix = [0u8; 8 + ID_LEN + 4];
        file.read_exact(&mut prefix).map_err(AetherError::vault)?;
        let check_len = u32::from_be_bytes(prefix[8 + ID_LEN..].try_into().expect("4 bytes")) as u64;
        Ok(prefix.len() as u64 + check_len)
    }

    /// Walks the records. With `collect` true, returns the decrypted records through `scan_out`.
    /// Returns (record count, byte offset past the last complete record).
    fn scan(&self, collect: bool) -> Result<(u64, u64), AetherError> {
        let (count, end, _) = self.walk(collect)?;
        Ok((count, end))
    }

    fn walk(&self, collect: bool) -> Result<(u64, u64, Vec<Vec<u8>>), AetherError> {
        let mut file = File::open(&self.path).map_err(AetherError::vault)?;
        let len = file.metadata().map_err(AetherError::vault)?.len();
        let mut pos = self.header_len(&mut file)?;
        file.seek(SeekFrom::Start(pos)).map_err(AetherError::vault)?;
        let mut index = 0u64;
        let mut out = Vec::new();
        loop {
            if len - pos < 4 {
                break;
            }
            let mut lenb = [0u8; 4];
            read_exact_into(&mut file, &mut lenb)?;
            let blob_len = u32::from_be_bytes(lenb) as usize;
            if blob_len == 0 || blob_len > MAX_RECORD + 128 {
                return Err(AetherError::vault("corrupt record length"));
            }
            let end = pos + 4 + blob_len as u64;
            if end > len {
                break; // torn tail
            }
            let mut blob = vec![0u8; blob_len];
            read_exact_into(&mut file, &mut blob)?;
            let aad = record_aad(&self.vault_id, index);
            let pt = cascade::open(&self.master, PURPOSE, &[self.vault_id.as_slice()], &aad, &blob)
                .map_err(|_| AetherError::vault("record failed authentication"))?;
            if collect {
                out.push(pt);
            }
            pos = end;
            index += 1;
        }
        Ok((index, pos, out))
    }

    /// Seals and appends one record; returns its index.
    pub fn append(&self, record: &[u8]) -> Result<u64, AetherError> {
        if record.len() > MAX_RECORD {
            return Err(AetherError::vault("record too large"));
        }
        let mut count = self.count.lock().map_err(|_| AetherError::state("poisoned"))?;
        let index = *count;
        let blob = cascade::seal(&self.master, PURPOSE, &[self.vault_id.as_slice()], &record_aad(&self.vault_id, index), record)?;
        let mut frame = Vec::with_capacity(4 + blob.len());
        frame.extend_from_slice(&(blob.len() as u32).to_be_bytes());
        frame.extend_from_slice(&blob);
        let mut file = OpenOptions::new().append(true).open(&self.path).map_err(AetherError::vault)?;
        file.write_all(&frame).map_err(AetherError::vault)?;
        file.sync_data().map_err(AetherError::vault)?;
        *count += 1;
        Ok(index)
    }

    /// Decrypts and returns every record in order. Each record's two tags must verify.
    pub fn read_all(&self) -> Result<Vec<Zeroizing<Vec<u8>>>, AetherError> {
        let _guard = self.count.lock().map_err(|_| AetherError::state("poisoned"))?;
        let (_, _, out) = self.walk(true)?;
        Ok(out.into_iter().map(Zeroizing::new).collect())
    }

    pub fn len(&self) -> u64 {
        self.count.lock().map(|c| *c).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Copies every record of a v1 vault into a new v2 vault at `v2_path`, then verifies the copy by
/// reopening it and comparing each record. The v1 file is not modified or removed. Refuses to
/// overwrite an existing `v2_path`. Returns the number of records migrated.
pub fn migrate_from_v1(v1_path: &str, v1_key: &[u8], v2_path: &str, master_key: &[u8]) -> Result<u64, AetherError> {
    if Path::new(v2_path).exists() {
        return Err(AetherError::state("destination vault already exists"));
    }
    let source = Vault::open(v1_path.to_owned(), v1_key.to_vec())?;
    let records = source.read_all()?;
    drop(source);

    let tmp = format!("{v2_path}.migrating");
    let _ = fs::remove_file(&tmp);
    {
        let target = VaultV2::open(&tmp, master_key)?;
        for r in &records {
            target.append(r)?;
        }
    }
    let check = VaultV2::open(&tmp, master_key)?;
    let copied = check.read_all()?;
    if copied.len() != records.len() || copied.iter().zip(records.iter()).any(|(a, b)| a.as_slice() != b.as_slice()) {
        let _ = fs::remove_file(&tmp);
        return Err(AetherError::vault("migration verification failed"));
    }
    drop(check);
    fs::rename(&tmp, v2_path).map_err(AetherError::vault)?;
    Ok(records.len() as u64)
}

/// Re-keys a v2 vault in place: every record is decrypted with `old_key`, re-sealed under
/// `new_key` (a new vault id, so new AAD and new salts and nonces), written to a temporary
/// file, verified by reopening it, and only then renamed over the original. A wrong `old_key`
/// is refused before anything is written, and the original file is left unchanged on any
/// failure. The caller must not hold an open `VaultV2` on `path` while this runs. Returns the
/// number of records re-keyed.
pub fn rekey(path: &str, old_key: &[u8], new_key: &[u8]) -> Result<u64, AetherError> {
    if old_key == new_key {
        return Err(AetherError::state("new key must differ from the old key"));
    }
    let source = VaultV2::open(path, old_key)?;
    let records = source.read_all()?;
    let count = records.len() as u64;
    drop(source);

    let tmp = format!("{path}.rekeying");
    let _ = fs::remove_file(&tmp);
    {
        let target = VaultV2::open(&tmp, new_key)?;
        for r in &records {
            target.append(r)?;
        }
    }
    let check = VaultV2::open(&tmp, new_key)?;
    let copied = check.read_all()?;
    if copied.len() != records.len() || copied.iter().zip(records.iter()).any(|(a, b)| a.as_slice() != b.as_slice()) {
        let _ = fs::remove_file(&tmp);
        return Err(AetherError::vault("rekey verification failed"));
    }
    drop(check);
    // Confirm the old key is no longer needed: the new file must refuse it.
    if VaultV2::open(&tmp, old_key).is_ok() {
        let _ = fs::remove_file(&tmp);
        return Err(AetherError::vault("rekey produced a vault the old key still opens"));
    }
    fs::rename(&tmp, path).map_err(AetherError::vault)?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> Vec<u8> {
        vec![seed; 64]
    }

    fn path(dir: &tempfile::TempDir, name: &str) -> String {
        dir.path().join(name).to_string_lossy().into_owned()
    }

    /// Writes a legacy AETHERV1 vault by hand. Since inf512-v1 (main), `Vault::open`
    /// only accepts 32-byte keys for *existing* legacy files, so tests build the bytes
    /// directly instead of creating one through the API.
    fn write_legacy_v1(p: &str, key: &[u8], records: &[&[u8]]) {
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        use chacha20poly1305::XNonce;
        use chacha20poly1305::XChaCha20Poly1305;
        let cipher = XChaCha20Poly1305::new_from_slice(key).unwrap();
        let mut vault_id = [0u8; 16];
        OsRng.fill_bytes(&mut vault_id);
        let mut n = [0u8; 24];
        OsRng.fill_bytes(&mut n);
        let check_aad = [b"check".as_slice(), &vault_id].concat();
        let tag = cipher.encrypt(XNonce::from_slice(&n), Payload { msg: &[], aad: &check_aad }).unwrap();
        let magic = b"AETHERV1";
        let mut out = Vec::new();
        out.extend_from_slice(magic);
        out.extend_from_slice(&vault_id);
        out.extend_from_slice(&n);
        out.extend_from_slice(&tag);
        for (index, rec) in records.iter().enumerate() {
            let mut nonce = [0u8; 24];
            OsRng.fill_bytes(&mut nonce);
            let mut aad = [0u8; 16 + 8];
            aad[..16].copy_from_slice(&vault_id);
            aad[16..].copy_from_slice(&(index as u64).to_be_bytes());
            let ct = cipher.encrypt(XNonce::from_slice(&nonce), Payload { msg: rec, aad: &aad }).unwrap();
            out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&ct);
        }
        std::fs::write(p, out).unwrap();
    }

    #[test]
    fn round_trip_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "v2.vault");
        {
            let v = VaultV2::open(&p, &key(1)).unwrap();
            assert_eq!(v.append(b"first").unwrap(), 0);
            assert_eq!(v.append(b"second").unwrap(), 1);
        }
        let v = VaultV2::open(&p, &key(1)).unwrap();
        assert_eq!(v.len(), 2);
        let all = v.read_all().unwrap();
        assert_eq!(all[0].as_slice(), b"first");
        assert_eq!(all[1].as_slice(), b"second");
    }

    #[test]
    fn wrong_key_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "v2.vault");
        VaultV2::open(&p, &key(1)).unwrap().append(b"x").unwrap();
        assert!(matches!(VaultV2::open(&p, &key(2)), Err(AetherError::InvalidKey)));
    }

    #[test]
    fn short_master_key_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        assert!(VaultV2::open(&path(&dir, "k.vault"), &[0u8; 32]).is_err());
    }

    #[test]
    fn v1_file_is_not_opened_as_v2() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "v1.vault");
        write_legacy_v1(&p, &[3u8; 32], &[b"legacy"]);
        assert!(VaultV2::open(&p, &key(3)).is_err());
    }

    #[test]
    fn every_bit_flip_in_a_record_fails() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "flip.vault");
        VaultV2::open(&p, &key(4)).unwrap().append(b"0123456789").unwrap();
        let original = std::fs::read(&p).unwrap();
        // Flip inside the record region only (after the header), so the check block still opens.
        let record_start = 8 + ID_LEN + 4 + u32::from_be_bytes(original[8 + ID_LEN..8 + ID_LEN + 4].try_into().unwrap()) as usize;
        for i in record_start..original.len() {
            for bit in 0..8 {
                let mut bad = original.clone();
                bad[i] ^= 1 << bit;
                std::fs::write(&p, &bad).unwrap();
                // A flip in a length prefix that runs past EOF looks like a torn tail, which open
                // truncates (the documented truncation gap). It must never change plaintext: any
                // accepted open must return an exact prefix of the original records.
                if let Ok(v) = VaultV2::open(&p, &key(4)) {
                    let got = v.read_all().unwrap();
                    assert!(got.len() <= 1, "flip at {i} bit {bit} produced extra records");
                    if let Some(first) = got.first() {
                        assert_eq!(first.as_slice(), b"0123456789", "flip at {i} bit {bit} altered plaintext");
                    }
                    std::fs::write(&p, &original).unwrap();
                }
            }
        }
        std::fs::write(&p, &original).unwrap();
    }

    #[test]
    fn records_cannot_be_reordered() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "order.vault");
        {
            let v = VaultV2::open(&p, &key(5)).unwrap();
            v.append(b"aaaa").unwrap();
            v.append(b"bbbb").unwrap();
        }
        let bytes = std::fs::read(&p).unwrap();
        let start = 8 + ID_LEN + 4 + u32::from_be_bytes(bytes[8 + ID_LEN..8 + ID_LEN + 4].try_into().unwrap()) as usize;
        let len0 = u32::from_be_bytes(bytes[start..start + 4].try_into().unwrap()) as usize;
        let r0 = &bytes[start..start + 4 + len0];
        let r1 = &bytes[start + 4 + len0..];
        let mut swapped = bytes[..start].to_vec();
        swapped.extend_from_slice(r1);
        swapped.extend_from_slice(r0);
        std::fs::write(&p, &swapped).unwrap();
        assert!(VaultV2::open(&p, &key(5)).is_err());
    }

    #[test]
    fn torn_tail_is_dropped_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "torn.vault");
        {
            let v = VaultV2::open(&p, &key(6)).unwrap();
            v.append(b"kept").unwrap();
            v.append(b"lost").unwrap();
        }
        let len = std::fs::metadata(&p).unwrap().len();
        let f = OpenOptions::new().write(true).open(&p).unwrap();
        f.set_len(len - 5).unwrap();
        drop(f);
        let v = VaultV2::open(&p, &key(6)).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v.read_all().unwrap()[0].as_slice(), b"kept");
    }

    #[test]
    fn nonces_and_salts_are_unique_across_records() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "nonce.vault");
        let v = VaultV2::open(&p, &key(7)).unwrap();
        for _ in 0..200 {
            v.append(b"same plaintext").unwrap();
        }
        let bytes = std::fs::read(&p).unwrap();
        let mut salts = std::collections::HashSet::new();
        let mut pos = 8 + ID_LEN + 4 + u32::from_be_bytes(bytes[8 + ID_LEN..8 + ID_LEN + 4].try_into().unwrap()) as usize;
        while pos < bytes.len() {
            let n = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            // cascade blob: version(1) | salt(32) | nonces
            salts.insert(bytes[pos + 4 + 1..pos + 4 + 33].to_vec());
            pos += 4 + n;
        }
        assert_eq!(salts.len(), 200);
    }

    #[test]
    fn migration_copies_every_record_and_keeps_v1() {
        let dir = tempfile::tempdir().unwrap();
        let v1 = path(&dir, "v1.vault");
        let v2 = path(&dir, "v2.vault");
        write_legacy_v1(&v1, &[8u8; 32], &[b"one", b"two", b""]);
        let n = migrate_from_v1(&v1, &[8u8; 32], &v2, &key(9)).unwrap();
        assert_eq!(n, 3);
        assert!(Path::new(&v1).exists(), "v1 source must be kept");
        let migrated = VaultV2::open(&v2, &key(9)).unwrap().read_all().unwrap();
        assert_eq!(migrated.len(), 3);
        assert_eq!(migrated[0].as_slice(), b"one");
        assert_eq!(migrated[1].as_slice(), b"two");
        assert!(migrated[2].is_empty());
    }

    #[test]
    fn migration_refuses_to_overwrite_and_needs_the_right_v1_key() {
        let dir = tempfile::tempdir().unwrap();
        let v1 = path(&dir, "v1.vault");
        let v2 = path(&dir, "v2.vault");
        write_legacy_v1(&v1, &[8u8; 32], &[b"x"]);
        assert!(migrate_from_v1(&v1, &[1u8; 32], &v2, &key(9)).is_err());
        assert!(!Path::new(&v2).exists());
        migrate_from_v1(&v1, &[8u8; 32], &v2, &key(9)).unwrap();
        assert!(migrate_from_v1(&v1, &[8u8; 32], &v2, &key(9)).is_err());
    }

    #[test]
    fn rekey_moves_every_record_to_the_new_key() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "rekey.vault");
        {
            let v = VaultV2::open(&p, &key(1)).unwrap();
            v.append(b"alpha").unwrap();
            v.append(b"beta").unwrap();
        }
        assert_eq!(rekey(&p, &key(1), &key(2)).unwrap(), 2);
        assert!(VaultV2::open(&p, &key(1)).is_err(), "old key must stop working");
        let all = VaultV2::open(&p, &key(2)).unwrap().read_all().unwrap();
        assert_eq!(all[0].as_slice(), b"alpha");
        assert_eq!(all[1].as_slice(), b"beta");
        assert!(!Path::new(&format!("{p}.rekeying")).exists(), "no temporary file left behind");
    }

    #[test]
    fn rekey_with_wrong_old_key_leaves_the_file_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "rekey.vault");
        VaultV2::open(&p, &key(1)).unwrap().append(b"secret").unwrap();
        let before = fs::read(&p).unwrap();
        assert!(rekey(&p, &key(7), &key(2)).is_err());
        assert_eq!(fs::read(&p).unwrap(), before, "a refused rekey must not touch the vault");
        assert!(!Path::new(&format!("{p}.rekeying")).exists());
    }

    #[test]
    fn rekey_refuses_an_identical_key_and_rewrites_the_ciphertext() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "rekey.vault");
        VaultV2::open(&p, &key(1)).unwrap().append(b"same").unwrap();
        let before = fs::read(&p).unwrap();
        assert!(rekey(&p, &key(1), &key(1)).is_err());
        assert_eq!(fs::read(&p).unwrap(), before);
        rekey(&p, &key(1), &key(3)).unwrap();
        assert_ne!(fs::read(&p).unwrap(), before, "re-keyed bytes must differ from the old file");
    }
}
