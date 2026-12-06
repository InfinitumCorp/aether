use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
    sync::{Arc, Mutex},
};

use rand_core::RngCore;
use zeroize::Zeroizing;

use crate::inf512 as inf5;
use crate::AetherError;

const MAGIC: &[u8; 8] = b"AETHERV2";
/// Magic of the legacy (XChaCha20-Poly1305) vault format, migrated transparently.
const LEGACY_MAGIC: &[u8; 8] = b"AETHERV1";
const ID_LEN: usize = 16;
/// Per-record inf512-v1 info string prefix: `inf512-v1|aether|vault|<vault_id-hex>/record/<index>`.
const INFO_PRODUCT: &str = "aether";
const INFO_PURPOSE: &str = "vault";
const MAX_RECORD: usize = 16 * 1024 * 1024;

/// Append-only encrypted record store, sealed with **inf512-v1** (512-bit key material).
///
/// File layout:
/// `MAGIC | vault_id[16] | check | record*`
/// where each `record = len:u32be | INF5 envelope` sealed by [`crate::inf512::seal_gcm`]
/// (AES-256-GCM under HKDF-SHA-512 subkeys of the 64-byte master key). The per-record
/// info string binds the vault id and record index,
/// `inf512-v1|aether|vault|<id>/record/<index>`, so records cannot be swapped between
/// vaults or reordered within one. The `check = len:u32be | INF5 envelope` block seals the
/// empty string under info `<id>/check`, proving the key on open without reading records.
/// A torn final write (crash mid-append) is truncated away on the next open.
///
/// Vaults written by the previous format (`AETHERV1`, XChaCha20-Poly1305) are detected
/// by their magic and migrated in place on first successful open: every legacy record
/// is resealed as an inf512-v1 GCM record and the file rewritten atomically, re-keyed
/// under an HKDF-SHA-512 stretch of the legacy 32-byte key.
#[derive(uniffi::Object)]
pub struct Vault {
    path: PathBuf,
    master: Zeroizing<Vec<u8>>,
    vault_id: [u8; ID_LEN],
    /// File offset where record frames begin (past magic, id and check block).
    data_start: u64,
    count: Mutex<u64>,
}

fn record_info(vault_id: &[u8; ID_LEN], index: u64) -> String {
    id_hex_info(vault_id, &format!("record/{index}"))
}

fn id_hex_info(vault_id: &[u8; ID_LEN], what: &str) -> String {
    let hex: String = vault_id.iter().map(|b| format!("{b:02x}")).collect();
    // Constant length and character set; the only failure mode is unreachable.
    inf5::info_string(INFO_PRODUCT, INFO_PURPOSE, &format!("{hex}/{what}"))
        .expect("vault info components are generated without '|'")
}

/// Stretches a legacy 32-byte vault key into a 64-byte inf512-v1 master with
/// HKDF-SHA-512 during one-time migration, so existing devices keep their data
/// without storing a second key. The legacy key material itself never changes.
fn derive_master_from_legacy(legacy_key: &[u8]) -> Vec<u8> {
    let hk = hkdf::Hkdf::<sha2::Sha512>::new(Some(b"aether-legacy-vault"), legacy_key);
    let mut okm = vec![0u8; inf5::MASTER_LEN];
    hk.expand(b"inf512-v1 master", &mut okm).expect("HKDF-SHA-512 supports 64-byte output");
    okm
}

impl Vault {
    fn create(file: &mut File, master: &[u8]) -> Result<[u8; ID_LEN], AetherError> {
        let mut vault_id = [0u8; ID_LEN];
        rand_core::OsRng.fill_bytes(&mut vault_id);
        file.write_all(MAGIC).map_err(AetherError::vault)?;
        file.write_all(&vault_id).map_err(AetherError::vault)?;
        let check = Self::check_frame(master, &vault_id)?;
        file.write_all(&check).map_err(AetherError::vault)?;
        file.sync_all().map_err(AetherError::vault)?;
        Ok(vault_id)
    }

    /// The key-check frame: an INF5 GCM envelope over the empty string bound to
    /// the vault id. Opening it verifies the master without touching records.
    fn check_frame(master: &[u8], vault_id: &[u8; ID_LEN]) -> Result<Vec<u8>, AetherError> {
        let info = id_hex_info(vault_id, "check");
        let env = inf5::seal_gcm(master, &info, &[]).map_err(|_| AetherError::vault("seal check"))?;
        let mut frame = Vec::with_capacity(4 + env.len());
        frame.extend_from_slice(&(env.len() as u32).to_be_bytes());
        frame.extend_from_slice(&env);
        Ok(frame)
    }

    fn open_check(frame: &[u8], master: &[u8], vault_id: &[u8; ID_LEN]) -> Result<(), AetherError> {
        if frame.len() < 4 {
            return Err(AetherError::vault("truncated check"));
        }
        let l = u32::from_be_bytes(frame[..4].try_into().expect("4 bytes")) as usize;
        if frame.len() != 4 + l {
            return Err(AetherError::vault("corrupt check length"));
        }
        let info = id_hex_info(vault_id, "check");
        inf5::open_gcm(master, &info, &frame[4..]).map_err(|_| AetherError::InvalidKey)?;
        Ok(())
    }

    /// Walks every record, decrypting when `out` is given. Returns
    /// (record count, byte offset just past the last complete record).
    fn scan(
        &self,
        file: &mut File,
        start: u64,
        master: &[u8],
        vault_id: &[u8; ID_LEN],
        mut out: Option<&mut Vec<Vec<u8>>>,
    ) -> Result<(u64, u64), AetherError> {
        let len = file.metadata().map_err(AetherError::vault)?.len();
        let mut pos = start;
        let mut index = 0u64;
        file.seek(SeekFrom::Start(pos)).map_err(AetherError::vault)?;
        loop {
            if len - pos < 4 {
                break;
            }
            let mut lenb = [0u8; 4];
            file.read_exact(&mut lenb).map_err(AetherError::vault)?;
            let env_len = u32::from_be_bytes(lenb) as u64;
            if env_len < (inf5::HEADER_LEN + inf5::SALT_LEN + inf5::GCM_NONCE_LEN + inf5::GCM_TAG_LEN) as u64
                || env_len as usize > MAX_RECORD + 1024
            {
                return Err(AetherError::vault("corrupt record length"));
            }
            let end = pos + 4 + env_len;
            if end > len {
                break; // torn tail
            }
            let mut env = vec![0u8; env_len as usize];
            file.read_exact(&mut env).map_err(AetherError::vault)?;
            let info = record_info(vault_id, index);
            let pt =
                inf5::open_gcm(master, &info, &env).map_err(|_| AetherError::vault("record failed authentication"))?;
            if let Some(o) = out.as_deref_mut() {
                o.push(pt);
            }
            pos = end;
            index += 1;
        }
        Ok((index, pos))
    }

    /// Reads all records of a legacy `AETHERV1` vault (XChaCha20-Poly1305).
    fn scan_legacy(
        cipher: &chacha20poly1305::XChaCha20Poly1305,
        file: &mut File,
        vault_id: &[u8; ID_LEN],
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(u64, u64), AetherError> {
        const LEGACY_NONCE: usize = 24;
        const LEGACY_TAG: usize = 16;
        const LEGACY_HEADER: usize = 8 + ID_LEN + LEGACY_NONCE + LEGACY_TAG;
        let len = file.metadata().map_err(AetherError::vault)?.len();
        let mut pos = LEGACY_HEADER as u64;
        let mut index = 0u64;
        file.seek(SeekFrom::Start(pos)).map_err(AetherError::vault)?;
        use chacha20poly1305::aead::{Aead, Payload};
        use chacha20poly1305::XNonce;
        loop {
            if len - pos < (4 + LEGACY_NONCE + LEGACY_TAG) as u64 {
                break;
            }
            let mut lenb = [0u8; 4];
            file.read_exact(&mut lenb).map_err(AetherError::vault)?;
            let ct_len = u32::from_be_bytes(lenb) as u64;
            if ct_len < LEGACY_TAG as u64 || ct_len as usize > MAX_RECORD + LEGACY_TAG {
                return Err(AetherError::vault("corrupt legacy record length"));
            }
            let end = pos + 4 + LEGACY_NONCE as u64 + ct_len;
            if end > len {
                break; // torn tail
            }
            let mut n = [0u8; LEGACY_NONCE];
            file.read_exact(&mut n).map_err(AetherError::vault)?;
            let mut ct = vec![0u8; ct_len as usize];
            file.read_exact(&mut ct).map_err(AetherError::vault)?;
            // Legacy AAD was vault_id || index:u64be.
            let mut a = [0u8; ID_LEN + 8];
            a[..ID_LEN].copy_from_slice(vault_id);
            a[ID_LEN..].copy_from_slice(&index.to_be_bytes());
            let pt = cipher
                .decrypt(XNonce::from_slice(&n), Payload { msg: &ct, aad: &a })
                .map_err(|_| AetherError::vault("legacy record failed authentication"))?;
            out.push(pt);
            pos = end;
            index += 1;
        }
        Ok((index, pos))
    }

    /// Rewrites the whole vault in the new format from plaintext records.
    fn rewrite(&self, records: &[Vec<u8>]) -> Result<(), AetherError> {
        let tmp = self.path.with_extension("vault.new");
        {
            let mut file = File::create(&tmp).map_err(AetherError::vault)?;
            file.write_all(MAGIC).map_err(AetherError::vault)?;
            file.write_all(&self.vault_id).map_err(AetherError::vault)?;
            let check = Self::check_frame(&self.master, &self.vault_id)?;
            file.write_all(&check).map_err(AetherError::vault)?;
            for (index, pt) in records.iter().enumerate() {
                let frame = Self::seal_frame(&self.master, &self.vault_id, index as u64, pt)?;
                file.write_all(&frame).map_err(AetherError::vault)?;
            }
            file.sync_all().map_err(AetherError::vault)?;
        }
        std::fs::rename(&tmp, &self.path).map_err(AetherError::vault)?;
        Ok(())
    }

    fn seal_frame(
        master: &[u8],
        vault_id: &[u8; ID_LEN],
        index: u64,
        record: &[u8],
    ) -> Result<Vec<u8>, AetherError> {
        let info = record_info(vault_id, index);
        let env = inf5::seal_gcm(master, &info, record).map_err(|_| AetherError::vault("seal record"))?;
        let mut frame = Vec::with_capacity(4 + env.len());
        frame.extend_from_slice(&(env.len() as u32).to_be_bytes());
        frame.extend_from_slice(&env);
        Ok(frame)
    }
}

#[uniffi::export]
impl Vault {
    /// Opens (or creates) the vault at `path` with a 64-byte master key.
    ///
    /// Legacy 32-byte-key `AETHERV1` vaults are detected and migrated in place:
    /// every record is decrypted under the old key and resealed as inf512-v1 GCM.
    #[uniffi::constructor]
    pub fn open(path: String, key: Vec<u8>) -> Result<Arc<Self>, AetherError> {
        let master = Zeroizing::new(key);
        if master.len() != inf5::MASTER_LEN {
            // Legacy key lengths are accepted only to run migration below.
            if !(master.len() == 32 && File::open(&path).map(|f| f.metadata().ok().map_or(false, |m| m.len() >= 8)).unwrap_or(false)
                && magic_of(std::path::Path::new(&path)) == Some(*LEGACY_MAGIC))
            {
                return Err(AetherError::InvalidKey);
            }
        }
        let path = PathBuf::from(path);

        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let mut file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&path).map_err(AetherError::vault)?;

        if size == 0 {
            if master.len() != inf5::MASTER_LEN {
                return Err(AetherError::InvalidKey);
            }
            let vault_id = Self::create(&mut file, &master)?;
            let data_start = file.metadata().map_err(AetherError::vault)?.len();
            let vault = Self { path, master, vault_id, data_start, count: Mutex::new(0) };
            return Ok(Arc::new(vault));
        }

        let magic = magic_of_file(&mut file).ok_or_else(|| AetherError::vault("not an ÆTHER vault"))?;
        if &magic == LEGACY_MAGIC {
            // --- legacy migration path (32-byte key, XChaCha20-Poly1305) ---
            if master.len() != 32 {
                return Err(AetherError::InvalidKey);
            }
            use chacha20poly1305::aead::{Aead, KeyInit, Payload};
            use chacha20poly1305::XNonce;
            let cipher =
                chacha20poly1305::XChaCha20Poly1305::new_from_slice(&master).map_err(|_| AetherError::InvalidKey)?;
            const LEGACY_NONCE: usize = 24;
            const LEGACY_TAG: usize = 16;
            const LEGACY_HEADER: usize = 8 + ID_LEN + LEGACY_NONCE + LEGACY_TAG;
            if size < LEGACY_HEADER as u64 {
                return Err(AetherError::vault("truncated legacy header"));
            }
            file.seek(SeekFrom::Start(0)).map_err(AetherError::vault)?;
            let mut header = [0u8; LEGACY_HEADER];
            file.read_exact(&mut header).map_err(AetherError::vault)?;
            let vault_id: [u8; ID_LEN] = header[8..8 + ID_LEN].try_into().expect("16 bytes");
            let n = &header[8 + ID_LEN..8 + ID_LEN + LEGACY_NONCE];
            let tag = &header[8 + ID_LEN + LEGACY_NONCE..];
            let check_aad = [b"check".as_slice(), &vault_id].concat();
            cipher
                .decrypt(XNonce::from_slice(n), Payload { msg: tag, aad: &check_aad })
                .map_err(|_| AetherError::InvalidKey)?;
            let mut records = Vec::new();
            let (count, _) = Self::scan_legacy(&cipher, &mut file, &vault_id, &mut records)?;
            // Re-key under the HKDF-stretched 64-byte master so the same device
            // key material keeps working after migration.
            let stretched = Zeroizing::new(derive_master_from_legacy(&master));
            // After rewrite the fresh file is MAGIC|id|check|records.
            let data_start = (MAGIC.len() + ID_LEN + 4 + inf5::HEADER_LEN + inf5::SALT_LEN + inf5::GCM_NONCE_LEN
                + inf5::GCM_TAG_LEN) as u64;
            let vault = Self { path, master: stretched, vault_id, data_start, count: Mutex::new(count) };
            vault.rewrite(&records)?;
            return Ok(Arc::new(vault));
        }

        if magic != *MAGIC {
            return Err(AetherError::vault("not an ÆTHER vault"));
        }
        if master.len() != inf5::MASTER_LEN {
            return Err(AetherError::InvalidKey);
        }
        if size < (8 + ID_LEN) as u64 {
            return Err(AetherError::vault("truncated header"));
        }
        file.seek(SeekFrom::Start(8)).map_err(AetherError::vault)?;
        let mut idb = [0u8; ID_LEN];
        file.read_exact(&mut idb).map_err(AetherError::vault)?;

        // Key-check block right after the id: wrong master fails fast here.
        let size_now = file.metadata().map_err(AetherError::vault)?.len();
        let mut checkb = Vec::new();
        file.read_to_end(&mut checkb).map_err(AetherError::vault)?;
        let (check, _records) = split_check(&checkb).ok_or_else(|| AetherError::vault("corrupt check"))?;
        Self::open_check(check, &master, &idb)?;
        let records_start = size_now - _records.len() as u64;

        let data_start = records_start;
        let vault = Self { path, master: master.clone(), vault_id: idb, data_start, count: Mutex::new(0) };
        // Prove the key on open by reading everything once.
        let (count, good_end) = vault.scan(&mut file, data_start, &master, &idb, None)?;
        if good_end < file.metadata().map_err(AetherError::vault)?.len() {
            file.set_len(good_end).map_err(AetherError::vault)?;
            file.sync_all().map_err(AetherError::vault)?;
        }
        *vault.count.lock().map_err(|_| AetherError::state("poisoned"))? = count;
        Ok(Arc::new(vault))
    }

    /// Seals and appends one record; returns its index.
    pub fn append(&self, record: Vec<u8>) -> Result<u64, AetherError> {
        let record = Zeroizing::new(record);
        if record.len() > MAX_RECORD {
            return Err(AetherError::vault("record too large"));
        }
        let mut count = self.count.lock().map_err(|_| AetherError::state("poisoned"))?;
        let index = *count;
        let frame = Self::seal_frame(&self.master, &self.vault_id, index, &record)?;
        let mut file = OpenOptions::new().append(true).open(&self.path).map_err(AetherError::vault)?;
        file.write_all(&frame).map_err(AetherError::vault)?;
        file.sync_data().map_err(AetherError::vault)?;
        *count += 1;
        Ok(index)
    }

    /// Decrypts and returns every record in order.
    pub fn read_all(&self) -> Result<Vec<Vec<u8>>, AetherError> {
        let _guard = self.count.lock().map_err(|_| AetherError::state("poisoned"))?;
        let mut file = File::open(&self.path).map_err(AetherError::vault)?;
        let mut out = Vec::new();
        self.scan(&mut file, self.data_start, &self.master, &self.vault_id, Some(&mut out))?;
        Ok(out)
    }

    pub fn len(&self) -> u64 {
        self.count.lock().map(|c| *c).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Splits `MAGIC|id`-suffixed bytes into (check frame, remaining record frames).
fn split_check(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    if bytes.len() < 4 {
        return None;
    }
    let l = u32::from_be_bytes(bytes[..4].try_into().ok()?) as usize;
    if bytes.len() < 4 + l {
        return None;
    }
    Some((&bytes[..4 + l], &bytes[4 + l..]))
}

/// Reads the first 8 bytes of a file on disk without opening a handle twice.
fn magic_of(path: &std::path::Path) -> Option<[u8; 8]> {
    let mut f = File::open(path).ok()?;
    magic_of_file(&mut f)
}

fn magic_of_file(file: &mut File) -> Option<[u8; 8]> {
    let mut m = [0u8; 8];
    match file.read_exact(&mut m) {
        Ok(()) => Some(m),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(dir: &tempfile::TempDir, name: &str) -> String {
        dir.path().join(name).to_string_lossy().into_owned()
    }

    fn key64(b: u8) -> Vec<u8> {
        vec![b; inf5::MASTER_LEN]
    }

    /// Writes a legacy AETHERV1 vault by hand (the layout the old format produced):
    /// header with key-check block, then XChaCha20-Poly1305 records.
    fn write_legacy_vault(p: &str, key: &[u8], records: &[&[u8]]) {
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        use chacha20poly1305::XNonce;
        use rand_core::RngCore;
        let cipher = chacha20poly1305::XChaCha20Poly1305::new_from_slice(key).unwrap();
        let mut vault_id = [0u8; ID_LEN];
        rand_core::OsRng.fill_bytes(&mut vault_id);
        let mut n = [0u8; 24];
        rand_core::OsRng.fill_bytes(&mut n);
        let check_aad = [b"check".as_slice(), &vault_id].concat();
        let tag = cipher.encrypt(XNonce::from_slice(&n), Payload { msg: &[], aad: &check_aad }).unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(LEGACY_MAGIC);
        out.extend_from_slice(&vault_id);
        out.extend_from_slice(&n);
        out.extend_from_slice(&tag);
        for (index, rec) in records.iter().enumerate() {
            let mut nonce = [0u8; 24];
            rand_core::OsRng.fill_bytes(&mut nonce);
            let mut aad = [0u8; ID_LEN + 8];
            aad[..ID_LEN].copy_from_slice(&vault_id);
            aad[ID_LEN..].copy_from_slice(&(index as u64).to_be_bytes());
            let ct = cipher
                .encrypt(XNonce::from_slice(&nonce), Payload { msg: rec, aad: &aad })
                .unwrap();
            out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&ct);
        }
        std::fs::write(p, out).unwrap();
    }

    #[test]
    fn persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "v");
        let key = key64(9);
        let v = Vault::open(p.clone(), key.clone()).unwrap();
        v.append(b"one".to_vec()).unwrap();
        v.append(b"two".to_vec()).unwrap();
        drop(v);
        let v = Vault::open(p, key).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v.read_all().unwrap(), vec![b"one".to_vec(), b"two".to_vec()]);
    }

    #[test]
    fn wrong_key_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "v");
        Vault::open(p.clone(), key64(1)).unwrap().append(b"x".to_vec()).unwrap();
        assert!(matches!(Vault::open(p, key64(2)), Err(AetherError::InvalidKey)));
    }

    #[test]
    fn plaintext_not_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "v");
        Vault::open(p.clone(), key64(1)).unwrap().append(b"top secret payload".to_vec()).unwrap();
        let raw = std::fs::read(&p).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"secret"));
        // And records really are INF5 envelopes behind their length prefixes.
        assert!(raw.windows(4).any(|w| w == b"INF5"));
    }

    #[test]
    fn tampering_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "v");
        let key = key64(1);
        Vault::open(p.clone(), key.clone()).unwrap().append(b"hello".to_vec()).unwrap();
        let mut raw = std::fs::read(&p).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        std::fs::write(&p, raw).unwrap();
        assert!(Vault::open(p, key).is_err());
    }

    #[test]
    fn records_cannot_be_reordered() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "v");
        let key = key64(1);
        let v = Vault::open(p.clone(), key.clone()).unwrap();
        v.append(b"AAAA".to_vec()).unwrap();
        v.append(b"BBBB".to_vec()).unwrap();
        drop(v);
        let raw = std::fs::read(&p).unwrap();
        // Frame = 4-byte length + INF5 envelope; the first one is the key-check
        // block, followed by both record frames (same plaintext length => same size).
        let head_len = 8 + ID_LEN;
        let mut pos = head_len;
        let mut frames = Vec::new();
        while pos < raw.len() {
            let l = u32::from_be_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
            frames.push((pos, raw[pos..pos + 4 + l].to_vec()));
            pos += 4 + l;
        }
        assert_eq!(frames.len(), 3);
        let check_bytes = frames[0].1.clone();
        let mut swapped = Vec::new();
        swapped.extend_from_slice(&raw[..head_len]);
        swapped.extend_from_slice(&check_bytes);
        swapped.extend_from_slice(&frames[2].1); // record 1 first...
        swapped.extend_from_slice(&frames[1].1); // ...record 0 second
        std::fs::write(&p, swapped).unwrap();
        assert!(Vault::open(p, key).is_err());
    }

    #[test]
    fn torn_tail_is_recovered() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "v");
        let key = key64(1);
        let v = Vault::open(p.clone(), key.clone()).unwrap();
        v.append(b"kept".to_vec()).unwrap();
        v.append(b"torn".to_vec()).unwrap();
        drop(v);
        let raw = std::fs::read(&p).unwrap();
        std::fs::write(&p, &raw[..raw.len() - 5]).unwrap();
        let v = Vault::open(p, key).unwrap();
        assert_eq!(v.read_all().unwrap(), vec![b"kept".to_vec()]);
        v.append(b"after".to_vec()).unwrap();
        assert_eq!(v.len(), 2);
    }

    #[test]
    fn bad_key_length() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(Vault::open(path(&dir, "v"), vec![0u8; 16]), Err(AetherError::InvalidKey)));
        // 32 bytes only works against an existing legacy vault; fresh files need 64.
        assert!(matches!(
            Vault::open(path(&dir, "fresh"), vec![0u8; 32]),
            Err(AetherError::InvalidKey)
        ));
    }

    #[test]
    fn legacy_vault_migrates_in_place_to_stretched_master() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "legacy.vault");
        let legacy_key = vec![7u8; 32];
        write_legacy_vault(&p, &legacy_key, &[b"old one", b"old two"]);
        // Open with the legacy 32-byte key: migration must happen transparently.
        let v = Vault::open(p.clone(), legacy_key.clone()).unwrap();
        assert_eq!(v.read_all().unwrap(), vec![b"old one".to_vec(), b"old two".to_vec()]);
        drop(v);
        // On disk it is now the new format...
        let raw = std::fs::read(&p).unwrap();
        assert_eq!(&raw[..8], MAGIC);
        assert!(raw.windows(4).any(|w| w == b"INF5"));
        // ...and the raw legacy key no longer opens it (the format needs 64 bytes).
        assert!(matches!(Vault::open(p.clone(), vec![7u8; 32]), Err(AetherError::InvalidKey)));
        // The migrated vault opens under the same HKDF-stretched master used at migration.
        let v2 = Vault::open(p, derive_master_from_legacy(&legacy_key)).unwrap();
        assert_eq!(v2.read_all().unwrap(), vec![b"old one".to_vec(), b"old two".to_vec()]);
    }

    #[test]
    fn migrated_vault_rejects_other_masters() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "legacy2.vault");
        let legacy_key = vec![3u8; 32];
        write_legacy_vault(&p, &legacy_key, &[b"payload"]);
        Vault::open(p.clone(), legacy_key.clone()).unwrap();
        let other = derive_master_from_legacy(&vec![4u8; 32]);
        assert!(matches!(
            Vault::open(p, other),
            Err(AetherError::InvalidKey) | Err(AetherError::Vault { .. })
        ));
    }
}
