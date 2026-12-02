use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
    sync::{Arc, Mutex},
};

use aes_gcm_siv::{Aes256GcmSiv, Nonce as SivNonce};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::AetherError;

/// v1 (legacy): XChaCha20-Poly1305 under the raw 32-byte key. Opened and migrated, never created.
const MAGIC_V1: &[u8; 8] = b"AETHERV1";
/// v2 (current): AES-256-GCM-SIV under a key derived with HKDF-SHA512.
const MAGIC_V2: &[u8; 8] = b"AETHERV2";
/// HKDF-SHA512 `info` for the v2 record key (salt is the vault id).
const KDF_INFO_V2: &[u8] = b"AETHER-VAULT-v2 AES-256-GCM-SIV record key";
const ID_LEN: usize = 16;
const TAG_LEN: usize = 16;
const MAX_RECORD: usize = 16 * 1024 * 1024;

/// On-disk vault format version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    V1,
    V2,
}

impl Format {
    fn magic(self) -> &'static [u8; 8] {
        match self {
            Format::V1 => MAGIC_V1,
            Format::V2 => MAGIC_V2,
        }
    }
    fn nonce_len(self) -> usize {
        match self {
            Format::V1 => 24,
            Format::V2 => 12,
        }
    }
    fn header_len(self) -> usize {
        8 + ID_LEN + self.nonce_len() + TAG_LEN
    }
}

/// Derives the v2 AES-256-GCM-SIV key: HKDF-SHA512(salt = vault_id, ikm = vault key).
pub(crate) fn derive_v2_key(key: &[u8], vault_id: &[u8; ID_LEN]) -> Zeroizing<[u8; 32]> {
    let mut okm = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha512>::new(Some(vault_id), key).expand(KDF_INFO_V2, okm.as_mut()).expect("32 bytes is a valid HKDF-SHA512 length");
    okm
}

enum Cipher {
    V1(XChaCha20Poly1305),
    V2(Aes256GcmSiv),
}

impl Cipher {
    fn new(format: Format, key: &[u8], vault_id: &[u8; ID_LEN]) -> Result<Self, AetherError> {
        Ok(match format {
            Format::V1 => Cipher::V1(XChaCha20Poly1305::new_from_slice(key).map_err(|_| AetherError::InvalidKey)?),
            Format::V2 => Cipher::V2(Aes256GcmSiv::new_from_slice(derive_v2_key(key, vault_id).as_ref()).map_err(|_| AetherError::InvalidKey)?),
        })
    }
    fn format(&self) -> Format {
        match self {
            Cipher::V1(_) => Format::V1,
            Cipher::V2(_) => Format::V2,
        }
    }
    fn seal(&self, nonce: &[u8], msg: &[u8], aad: &[u8]) -> Result<Vec<u8>, AetherError> {
        let p = Payload { msg, aad };
        match self {
            Cipher::V1(c) => c.encrypt(XNonce::from_slice(nonce), p),
            Cipher::V2(c) => c.encrypt(SivNonce::from_slice(nonce), p),
        }
        .map_err(|_| AetherError::vault("seal"))
    }
    fn open(&self, nonce: &[u8], ct: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        let p = Payload { msg: ct, aad };
        match self {
            Cipher::V1(c) => c.decrypt(XNonce::from_slice(nonce), p).ok(),
            Cipher::V2(c) => c.decrypt(SivNonce::from_slice(nonce), p).ok(),
        }
    }
}

fn aad(vault_id: &[u8; ID_LEN], index: u64) -> [u8; ID_LEN + 8] {
    let mut out = [0u8; ID_LEN + 8];
    out[..ID_LEN].copy_from_slice(vault_id);
    out[ID_LEN..].copy_from_slice(&index.to_be_bytes());
    out
}

fn check_aad(vault_id: &[u8; ID_LEN]) -> Vec<u8> {
    [b"check".as_slice(), vault_id].concat()
}

fn nonce(len: usize) -> Vec<u8> {
    let mut n = vec![0u8; len];
    OsRng.fill_bytes(&mut n);
    n
}

/// Header bytes for a vault: `magic | vault_id | nonce | tag(check)`.
fn header(cipher: &Cipher, vault_id: &[u8; ID_LEN]) -> Result<Vec<u8>, AetherError> {
    let f = cipher.format();
    let n = nonce(f.nonce_len());
    let tag = cipher.seal(&n, &[], &check_aad(vault_id))?;
    Ok([f.magic().as_slice(), vault_id, &n, &tag].concat())
}

/// One sealed record frame: `len:u32be | nonce | ciphertext`.
fn frame(cipher: &Cipher, vault_id: &[u8; ID_LEN], index: u64, record: &[u8]) -> Result<Vec<u8>, AetherError> {
    let n = nonce(cipher.format().nonce_len());
    let ct = cipher.seal(&n, record, &aad(vault_id, index))?;
    Ok([&(ct.len() as u32).to_be_bytes()[..], &n, &ct].concat())
}

struct State {
    cipher: Cipher,
    count: u64,
}

/// Append-only encrypted record store.
///
/// File layout: `MAGIC | vault_id[16] | check(nonce | tag[16]) | record*`, where each
/// `record = len:u32be | nonce | ciphertext`, sealed with AAD `vault_id | index:u64be` so records
/// can't be swapped between vaults or reordered within one. The `check` block authenticates the
/// key on open. A torn final write (crash mid-append) is truncated away on the next open.
///
/// * Format v2 (`AETHERV2`, current): AES-256-GCM-SIV (nonce-misuse resistant, 96-bit random
///   nonces) under a key derived with HKDF-SHA512 from the vault key, salted with the vault id.
/// * Format v1 (`AETHERV1`, legacy): XChaCha20-Poly1305 under the raw key, 192-bit nonces. A v1
///   vault still opens and reads; the first write re-seals every record into v2 and atomically
///   replaces the file (see [`Vault::migrate`]).
#[derive(uniffi::Object)]
pub struct Vault {
    path: PathBuf,
    key: Zeroizing<Vec<u8>>,
    vault_id: [u8; ID_LEN],
    state: Mutex<State>,
}

impl Vault {
    /// Walks every record, decrypting when `out` is given. Returns
    /// (record count, byte offset just past the last complete record).
    fn scan(cipher: &Cipher, vault_id: &[u8; ID_LEN], file: &mut File, mut out: Option<&mut Vec<Vec<u8>>>) -> Result<(u64, u64), AetherError> {
        let f = cipher.format();
        let nl = f.nonce_len() as u64;
        let len = file.metadata().map_err(AetherError::vault)?.len();
        let mut pos = f.header_len() as u64;
        let mut index = 0u64;
        file.seek(SeekFrom::Start(pos)).map_err(AetherError::vault)?;
        loop {
            if len - pos < 4 + nl + TAG_LEN as u64 {
                break;
            }
            let mut lenb = [0u8; 4];
            file.read_exact(&mut lenb).map_err(AetherError::vault)?;
            let ct_len = u32::from_be_bytes(lenb) as u64;
            if ct_len < TAG_LEN as u64 || ct_len as usize > MAX_RECORD + TAG_LEN {
                return Err(AetherError::vault("corrupt record length"));
            }
            let end = pos + 4 + nl + ct_len;
            if end > len {
                break; // torn tail
            }
            let mut n = vec![0u8; nl as usize];
            file.read_exact(&mut n).map_err(AetherError::vault)?;
            let mut ct = vec![0u8; ct_len as usize];
            file.read_exact(&mut ct).map_err(AetherError::vault)?;
            let pt = cipher.open(&n, &ct, &aad(vault_id, index)).ok_or_else(|| AetherError::vault("record failed authentication"))?;
            if let Some(o) = out.as_deref_mut() {
                o.push(pt);
            }
            pos = end;
            index += 1;
        }
        Ok((index, pos))
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, State>, AetherError> {
        self.state.lock().map_err(|_| AetherError::state("poisoned"))
    }

    /// Re-seals every record of a v1 vault into v2 and atomically replaces the file.
    fn migrate_locked(&self, st: &mut State) -> Result<(), AetherError> {
        if st.cipher.format() == Format::V2 {
            return Ok(());
        }
        let mut file = File::open(&self.path).map_err(AetherError::vault)?;
        let mut records = Vec::new();
        Self::scan(&st.cipher, &self.vault_id, &mut file, Some(&mut records))?;
        drop(file);
        let records: Vec<Zeroizing<Vec<u8>>> = records.into_iter().map(Zeroizing::new).collect();
        let v2 = Cipher::new(Format::V2, &self.key, &self.vault_id)?;
        let mut out = header(&v2, &self.vault_id)?;
        for (i, r) in records.iter().enumerate() {
            out.extend_from_slice(&frame(&v2, &self.vault_id, i as u64, r)?);
        }
        let mut tmp = self.path.clone().into_os_string();
        tmp.push(".migrating");
        let tmp = PathBuf::from(tmp);
        {
            let mut t = OpenOptions::new().write(true).create(true).truncate(true).open(&tmp).map_err(AetherError::vault)?;
            t.write_all(&out).map_err(AetherError::vault)?;
            t.sync_all().map_err(AetherError::vault)?;
        }
        std::fs::rename(&tmp, &self.path).map_err(AetherError::vault)?;
        st.cipher = v2;
        st.count = records.len() as u64;
        Ok(())
    }
}

#[uniffi::export]
impl Vault {
    /// Opens (or creates) the vault at `path` with a 32-byte `key`. New vaults are format v2.
    #[uniffi::constructor]
    pub fn open(path: String, key: Vec<u8>) -> Result<Arc<Self>, AetherError> {
        let key = Zeroizing::new(key);
        if key.len() != 32 {
            return Err(AetherError::InvalidKey);
        }
        let path = PathBuf::from(path);
        let mut file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&path).map_err(AetherError::vault)?;
        let size = file.metadata().map_err(AetherError::vault)?.len();

        let (cipher, vault_id) = if size == 0 {
            let mut vault_id = [0u8; ID_LEN];
            OsRng.fill_bytes(&mut vault_id);
            let cipher = Cipher::new(Format::V2, &key, &vault_id)?;
            file.write_all(&header(&cipher, &vault_id)?).map_err(AetherError::vault)?;
            file.sync_all().map_err(AetherError::vault)?;
            (cipher, vault_id)
        } else {
            let mut magic = [0u8; 8];
            if size < 8 {
                return Err(AetherError::vault("truncated header"));
            }
            file.read_exact(&mut magic).map_err(AetherError::vault)?;
            let format = match &magic {
                m if m == MAGIC_V2 => Format::V2,
                m if m == MAGIC_V1 => Format::V1,
                _ => return Err(AetherError::vault("not an ÆTHER vault")),
            };
            if size < format.header_len() as u64 {
                return Err(AetherError::vault("truncated header"));
            }
            let mut rest = vec![0u8; format.header_len() - 8];
            file.read_exact(&mut rest).map_err(AetherError::vault)?;
            let vault_id: [u8; ID_LEN] = rest[..ID_LEN].try_into().expect("16 bytes");
            let nl = format.nonce_len();
            let cipher = Cipher::new(format, &key, &vault_id)?;
            cipher.open(&rest[ID_LEN..ID_LEN + nl], &rest[ID_LEN + nl..], &check_aad(&vault_id)).ok_or(AetherError::InvalidKey)?;
            (cipher, vault_id)
        };

        let (count, good_end) = Self::scan(&cipher, &vault_id, &mut file, None)?;
        if good_end < file.metadata().map_err(AetherError::vault)?.len() {
            file.set_len(good_end).map_err(AetherError::vault)?;
            file.sync_all().map_err(AetherError::vault)?;
        }
        Ok(Arc::new(Self { path, key, vault_id, state: Mutex::new(State { cipher, count }) }))
    }

    /// Seals and appends one record; returns its index. A legacy v1 vault is migrated to v2 first.
    pub fn append(&self, record: Vec<u8>) -> Result<u64, AetherError> {
        let record = Zeroizing::new(record);
        if record.len() > MAX_RECORD {
            return Err(AetherError::vault("record too large"));
        }
        let mut st = self.lock()?;
        self.migrate_locked(&mut st)?;
        let index = st.count;
        let f = frame(&st.cipher, &self.vault_id, index, &record)?;
        let mut file = OpenOptions::new().append(true).open(&self.path).map_err(AetherError::vault)?;
        file.write_all(&f).map_err(AetherError::vault)?;
        file.sync_data().map_err(AetherError::vault)?;
        st.count += 1;
        Ok(index)
    }

    /// Re-seals a legacy v1 vault as v2 now, without waiting for the next write. No-op on v2.
    pub fn migrate(&self) -> Result<(), AetherError> {
        let mut st = self.lock()?;
        self.migrate_locked(&mut st)
    }

    /// On-disk format: 2 (AES-256-GCM-SIV / HKDF-SHA512) or 1 (legacy XChaCha20-Poly1305).
    pub fn format_version(&self) -> u8 {
        match self.lock().map(|s| s.cipher.format()) {
            Ok(Format::V1) => 1,
            _ => 2,
        }
    }

    /// Decrypts and returns every record in order.
    pub fn read_all(&self) -> Result<Vec<Vec<u8>>, AetherError> {
        let st = self.lock()?;
        let mut file = File::open(&self.path).map_err(AetherError::vault)?;
        let mut out = Vec::new();
        Self::scan(&st.cipher, &self.vault_id, &mut file, Some(&mut out))?;
        Ok(out)
    }

    pub fn len(&self) -> u64 {
        self.lock().map(|s| s.count).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(dir: &tempfile::TempDir, name: &str) -> String {
        dir.path().join(name).to_string_lossy().into_owned()
    }

    #[test]
    fn persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "v");
        let key = vec![9u8; 32];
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
        Vault::open(p.clone(), vec![1u8; 32]).unwrap().append(b"x".to_vec()).unwrap();
        assert!(matches!(Vault::open(p, vec![2u8; 32]), Err(AetherError::InvalidKey)));
    }

    #[test]
    fn plaintext_not_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "v");
        Vault::open(p.clone(), vec![1u8; 32]).unwrap().append(b"top secret payload".to_vec()).unwrap();
        let raw = std::fs::read(&p).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"secret"));
    }

    #[test]
    fn tampering_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "v");
        let key = vec![1u8; 32];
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
        let key = vec![1u8; 32];
        let v = Vault::open(p.clone(), key.clone()).unwrap();
        v.append(b"AAAA".to_vec()).unwrap();
        v.append(b"BBBB".to_vec()).unwrap();
        drop(v);
        let raw = std::fs::read(&p).unwrap();
        let rec = 4 + Format::V2.nonce_len() + 4 + TAG_LEN;
        let (head, recs) = raw.split_at(Format::V2.header_len());
        let swapped = [head, &recs[rec..], &recs[..rec]].concat();
        std::fs::write(&p, swapped).unwrap();
        assert!(Vault::open(p, key).is_err());
    }

    #[test]
    fn torn_tail_is_recovered() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "v");
        let key = vec![1u8; 32];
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
    }

    /// Writes a legacy format-v1 (XChaCha20-Poly1305) vault exactly as the previous core did.
    fn write_v1(p: &str, key: &[u8], records: &[&[u8]]) {
        let mut vault_id = [0u8; ID_LEN];
        OsRng.fill_bytes(&mut vault_id);
        let c = Cipher::new(Format::V1, key, &vault_id).unwrap();
        let mut out = header(&c, &vault_id).unwrap();
        for (i, r) in records.iter().enumerate() {
            out.extend_from_slice(&frame(&c, &vault_id, i as u64, r).unwrap());
        }
        assert_eq!(&out[..8], b"AETHERV1");
        std::fs::write(p, out).unwrap();
    }

    #[test]
    fn new_vaults_are_format_v2() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "v");
        let v = Vault::open(p.clone(), vec![3u8; 32]).unwrap();
        assert_eq!(v.format_version(), 2);
        v.append(b"x".to_vec()).unwrap();
        assert_eq!(&std::fs::read(&p).unwrap()[..8], b"AETHERV2");
    }

    #[test]
    fn v1_vault_opens_reads_and_migrates_on_write() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "v");
        let key = vec![5u8; 32];
        write_v1(&p, &key, &[b"legacy one", b"legacy two"]);
        let v = Vault::open(p.clone(), key.clone()).unwrap();
        assert_eq!(v.format_version(), 1);
        assert_eq!(v.read_all().unwrap(), vec![b"legacy one".to_vec(), b"legacy two".to_vec()]);
        // Wrong key still refused on a v1 vault.
        assert!(matches!(Vault::open(p.clone(), vec![6u8; 32]), Err(AetherError::InvalidKey)));
        assert_eq!(v.append(b"new".to_vec()).unwrap(), 2);
        assert_eq!(v.format_version(), 2);
        let raw = std::fs::read(&p).unwrap();
        assert_eq!(&raw[..8], b"AETHERV2");
        assert!(!raw.windows(6).any(|w| w == b"legacy"));
        drop(v);
        let v = Vault::open(p.clone(), key).unwrap();
        assert_eq!(v.format_version(), 2);
        assert_eq!(v.read_all().unwrap(), vec![b"legacy one".to_vec(), b"legacy two".to_vec(), b"new".to_vec()]);
        assert!(!std::path::Path::new(&format!("{p}.migrating")).exists());
    }

    #[test]
    fn explicit_migrate_and_torn_v1_tail() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir, "v");
        let key = vec![8u8; 32];
        write_v1(&p, &key, &[b"kept", b"torn"]);
        let raw = std::fs::read(&p).unwrap();
        std::fs::write(&p, &raw[..raw.len() - 3]).unwrap();
        let v = Vault::open(p.clone(), key.clone()).unwrap();
        assert_eq!(v.len(), 1);
        v.migrate().unwrap();
        v.migrate().unwrap(); // idempotent
        assert_eq!(v.format_version(), 2);
        assert_eq!(Vault::open(p, key).unwrap().read_all().unwrap(), vec![b"kept".to_vec()]);
    }

    #[test]
    fn v2_records_move_between_vaults_fail() {
        // Same key, different vault ids: HKDF salts differ, so records don't transplant.
        let dir = tempfile::tempdir().unwrap();
        let (pa, pb) = (path(&dir, "a"), path(&dir, "b"));
        let key = vec![1u8; 32];
        Vault::open(pa.clone(), key.clone()).unwrap().append(b"AAAA".to_vec()).unwrap();
        Vault::open(pb.clone(), key.clone()).unwrap();
        let (a, b) = (std::fs::read(&pa).unwrap(), std::fs::read(&pb).unwrap());
        let h = Format::V2.header_len();
        std::fs::write(&pb, [&b[..h], &a[h..]].concat()).unwrap();
        assert!(Vault::open(pb, key).is_err());
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn kat_aes_256_gcm_siv_rfc8452() {
        // RFC 8452 Appendix C.2, first AEAD_AES_256_GCM_SIV vector (empty plaintext and AAD).
        let key = unhex("0100000000000000000000000000000000000000000000000000000000000000");
        let c = Aes256GcmSiv::new_from_slice(&key).unwrap();
        let n = unhex("030000000000000000000000");
        let out = c.encrypt(SivNonce::from_slice(&n), Payload { msg: &[], aad: &[] }).unwrap();
        assert_eq!(out, unhex("07f5f4169bbf55a8400cd47ea6fd400f"));
    }

    #[test]
    fn kat_hmac_sha512_rfc4231_via_hkdf_extract() {
        // HKDF-Extract(salt, ikm) = HMAC-SHA512(salt, ikm); RFC 4231 test case 2.
        let (prk, _) = Hkdf::<Sha512>::extract(Some(b"Jefe"), b"what do ya want for nothing?");
        assert_eq!(
            prk.to_vec(),
            unhex("164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737")
        );
    }

    #[test]
    fn kat_vault_v2_key_derivation_is_pinned() {
        // Pins the v2 record-key schedule so a change to it can't silently orphan vaults.
        let k = derive_v2_key(&[0x42; 32], &[0x07; ID_LEN]);
        assert_eq!(hex(k.as_ref()), V2_KDF_KAT);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    const V2_KDF_KAT: &str = "10fe10e031e2d0302e0159d60fb9c40c957fbfeff66ab47e836ca8c0f68eaa0a";
}
