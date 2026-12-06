//! inf512-v1 — 512-bit key material encryption (ÆTHER implementation).
//!
//! "512-bit key material" means: a 512-bit master key, AES-256-XTS (which consumes
//! the 512-bit key as two 256-bit halves), AES-256-GCM, HKDF-SHA-512 and HMAC-SHA-512.
//! **There is no "AES-512".**
//!
//! This module implements the frozen `inf512-v1` envelope exactly as specified by the
//! shared reference (`third_party/inf512-v1/`, upstream commit in `third_party/UPSTREAM.md`):
//!
//! ```text
//! header(8) = "INF5" | version=1 | alg | kdf=1(HKDF-SHA-512) | flags=0
//! alg 1 = GCM:  header | salt(32) | nonce(12) | ciphertext | tag(16)
//!               AAD = header || utf8(info);  key = HKDF-SHA-512(master, salt, info, 32)
//! alg 2 = XTS+HMAC: header | salt(32) | tweak(16) | ciphertext(len>=16) | mac(64)
//!               okm = HKDF-SHA-512(master, salt, info, 128): xtsKey=okm[0..64), macKey=okm[64..128)
//!               xtsKey halves must differ. mac = HMAC-SHA-512(macKey, header||salt||tweak||ct||utf8(info)),
//!               verified in constant time BEFORE decryption.
//! ```
//!
//! The envelope bytes are frozen; the vectors in `third_party/inf512-v1/vectors/`
//! are the contract ([`tests`] verify every field against them).

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha512;

/// Envelope magic: ASCII `"INF5"`.
pub const MAGIC: [u8; 4] = *b"INF5";
/// Envelope format version byte.
pub const VERSION: u8 = 1;
/// Algorithm id: AES-256-GCM.
pub const ALG_GCM: u8 = 1;
/// Algorithm id: AES-256-XTS (512-bit key) + HMAC-SHA-512.
pub const ALG_XTS: u8 = 2;
/// KDF id: HKDF-SHA-512.
pub const KDF_HKDF_SHA512: u8 = 1;
/// Length of the fixed envelope header.
pub const HEADER_LEN: usize = 8;
/// Length of the per-envelope random salt.
pub const SALT_LEN: usize = 32;
/// Length of the GCM nonce (96-bit random).
pub const GCM_NONCE_LEN: usize = 12;
/// Length of the GCM authentication tag.
pub const GCM_TAG_LEN: usize = 16;
/// Length of the XTS tweak (one data unit / sector number).
pub const XTS_TWEAK_LEN: usize = 16;
/// Minimum plaintext length for XTS (exactly one AES block).
pub const XTS_MIN_LEN: usize = 16;
/// Length of the XTS HMAC-SHA-512 authenticator.
pub const MAC_LEN: usize = 64;
/// Length of the master key: 64 bytes = 512 bits of key material.
pub const MASTER_LEN: usize = 64;
/// House format identifier used as the first info-string component.
pub const FORMAT_ID: &str = "inf512-v1";

type HmacSha512 = Hmac<Sha512>;

/// Everything that can go wrong while sealing or opening an inf512-v1 envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inf5Error {
    /// Master key is not exactly [`MASTER_LEN`] bytes.
    MasterLength,
    /// Bytes are not an inf512-v1 envelope at all (magic/version/kdf/flags/alg).
    Header,
    /// Envelope is too short for its declared algorithm.
    Short,
    /// Tag or MAC did not authenticate under this key/info (wrong key, wrong info, tamper).
    AuthFailed,
    /// XTS key halves are equal or the plaintext is below [`XTS_MIN_LEN`].
    Xts,
}

impl std::fmt::Display for Inf5Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::MasterLength => "master key must be 64 bytes",
            Self::Header => "not an inf512-v1 envelope",
            Self::Short => "short envelope",
            Self::AuthFailed => "authentication failed",
            Self::Xts => "XTS needs >= 16 bytes and unequal key halves",
        })
    }
}

impl std::error::Error for Inf5Error {}

/// Random source used for salts, nonces and [`random_master`]. Swappable in tests.
pub(crate) trait Rng {
    fn fill(&mut self, buf: &mut [u8]);
}

pub(crate) struct OsRng;

impl Rng for OsRng {
    fn fill(&mut self, buf: &mut [u8]) {
        use rand_core::RngCore;
        rand_core::OsRng.fill_bytes(buf);
    }
}

fn rng() -> impl Rng {
    OsRng
}

/// Generates a fresh 512-bit master key: 64 random bytes, one per user/org/device.
///
/// Store it in the platform keystore; never commit one anywhere.
pub fn random_master() -> Vec<u8> {
    let mut k = vec![0u8; MASTER_LEN];
    rng().fill(&mut k);
    k
}

/// Builds the bound info string `inf512-v1|<product>|<purpose>|<id>`.
///
/// Bind a record id, sector number or other locator into `id` so subkeys are
/// domain-separated per object. Components must not contain `|`.
pub fn info_string(product: &str, purpose: &str, id: &str) -> Result<String, Inf5Error> {
    if product.contains('|') || purpose.contains('|') || id.contains('|') {
        return Err(Inf5Error::Header);
    }
    Ok(format!("{FORMAT_ID}|{product}|{purpose}|{id}"))
}

fn check_master(master: &[u8]) -> Result<(), Inf5Error> {
    if master.len() != MASTER_LEN {
        return Err(Inf5Error::MasterLength);
    }
    Ok(())
}

fn header(alg: u8) -> [u8; HEADER_LEN] {
    [
        MAGIC[0], MAGIC[1], MAGIC[2], MAGIC[3], VERSION, alg, KDF_HKDF_SHA512, 0,
    ]
}

/// Validates the frozen 8-byte header. Returns the algorithm id.
pub fn parse_header(bytes: &[u8]) -> Result<u8, Inf5Error> {
    if bytes.len() < HEADER_LEN {
        return Err(Inf5Error::Short);
    }
    if bytes[..4] != MAGIC || bytes[4] != VERSION || bytes[6] != KDF_HKDF_SHA512 || bytes[7] != 0 {
        return Err(Inf5Error::Header);
    }
    if bytes[5] != ALG_GCM && bytes[5] != ALG_XTS {
        return Err(Inf5Error::Header);
    }
    Ok(bytes[5])
}

/// True when the bytes carry a valid inf512-v1 header (used to skip already-migrated data).
pub fn is_inf5(data: &[u8]) -> bool {
    parse_header(data).is_ok()
}

fn hkdf_sha512(master: &[u8], salt: &[u8], info: &str, len: usize) -> Vec<u8> {
    let hk = Hkdf::<Sha512>::new(Some(salt), master);
    let mut okm = vec![0u8; len];
    hk.expand(info.as_bytes(), &mut okm).expect("HKDF-SHA-512 supports 128-byte output");
    okm
}

fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> [u8; MAC_LEN] {
    let mut mac = <HmacSha512 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// Constant-time equality over full digests.
fn ct_equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Seals plaintext with AES-256-GCM under a fresh salt and nonce.
///
/// Records, messages, tokens and config values are sealed with this. The whole
/// info string is bound into the AAD together with the header.
pub fn seal_gcm(master: &[u8], info: &str, plaintext: &[u8]) -> Result<Vec<u8>, Inf5Error> {
    seal_gcm_with(master, info, plaintext, &mut rng())
}

pub(crate) fn seal_gcm_with(
    master: &[u8],
    info: &str,
    plaintext: &[u8],
    rng: &mut impl Rng,
) -> Result<Vec<u8>, Inf5Error> {
    check_master(master)?;
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; GCM_NONCE_LEN];
    rng.fill(&mut salt);
    rng.fill(&mut nonce);
    seal_gcm_deterministic(master, info, plaintext, &salt, &nonce)
}

/// Test/deterministic variant of [`seal_gcm`] with caller-provided salt and nonce
/// (mirrors the reference `TestOverrides`), producing byte-exact vector envelopes.
#[cfg(test)]
pub fn seal_gcm_known(
    master: &[u8],
    info: &str,
    plaintext: &[u8],
    salt: &[u8; SALT_LEN],
    nonce: &[u8; GCM_NONCE_LEN],
) -> Result<Vec<u8>, Inf5Error> {
    check_master(master)?;
    seal_gcm_deterministic(master, info, plaintext, salt, nonce)
}

fn seal_gcm_deterministic(
    master: &[u8],
    info: &str,
    plaintext: &[u8],
    salt: &[u8; SALT_LEN],
    nonce: &[u8; GCM_NONCE_LEN],
) -> Result<Vec<u8>, Inf5Error> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};

    let h = header(ALG_GCM);
    let key = hkdf_sha512(master, salt, info, 32);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| Inf5Error::MasterLength)?;
    let aad = [h.as_slice(), info.as_bytes()].concat();
    let ct = cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload { msg: plaintext, aad: &aad },
        )
        .map_err(|_| Inf5Error::AuthFailed)?;
    // aes-gcm appends the 16-byte tag to the ciphertext.
    let mut out = Vec::with_capacity(HEADER_LEN + SALT_LEN + GCM_NONCE_LEN + ct.len());
    out.extend_from_slice(&h);
    out.extend_from_slice(salt);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens a GCM envelope. Fails with [`Inf5Error::AuthFailed`] on any tampered
/// byte, wrong key or wrong info string.
pub fn open_gcm(master: &[u8], info: &str, env: &[u8]) -> Result<Vec<u8>, Inf5Error> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};

    check_master(master)?;
    let alg = parse_header(env)?;
    if alg != ALG_GCM {
        return Err(Inf5Error::Header);
    }
    let min = HEADER_LEN + SALT_LEN + GCM_NONCE_LEN + GCM_TAG_LEN;
    if env.len() < min {
        return Err(Inf5Error::Short);
    }
    let salt = &env[HEADER_LEN..HEADER_LEN + SALT_LEN];
    let nonce_start = HEADER_LEN + SALT_LEN;
    let nonce = &env[nonce_start..nonce_start + GCM_NONCE_LEN];
    // RustCrypto's AES-GCM `decrypt` consumes ciphertext with the 16-byte tag
    // appended, exactly how `seal_gcm` wrote it into the envelope.
    let ct_with_tag = &env[nonce_start + GCM_NONCE_LEN..];
    let key = hkdf_sha512(master, salt, info, 32);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| Inf5Error::MasterLength)?;
    let aad = [env[..HEADER_LEN].to_vec(), info.as_bytes().to_vec()].concat();
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct_with_tag, aad: &aad })
        .map_err(|_| Inf5Error::AuthFailed)
}

/// Builds the 16-byte little-endian tweak from a sector/offset number
/// (IEEE 1619 convention), matching the reference `tweakFromSector`.
pub fn tweak_from_sector(sector: u64) -> [u8; XTS_TWEAK_LEN] {
    let mut t = [0u8; XTS_TWEAK_LEN];
    t[..8].copy_from_slice(&sector.to_le_bytes());
    t
}

fn assert_xts_halves_differ(key: &[u8]) -> Result<(), Inf5Error> {
    if key.len() != 64 {
        return Err(Inf5Error::Xts);
    }
    if ct_equal(&key[..32], &key[32..]) {
        return Err(Inf5Error::Xts);
    }
    Ok(())
}

/// Raw IEEE 1619 XTS-AES with a 64-byte (two 256-bit half) key over one data unit.
pub fn xts_raw(key: &[u8], tweak: &[u8; XTS_TWEAK_LEN], data: &[u8], encrypt: bool) -> Result<Vec<u8>, Inf5Error> {
    use aes::cipher::KeyInit;
    use aes::Aes256;
    use xts_mode::{Xts128, get_tweak_default};

    assert_xts_halves_differ(key)?;
    if data.len() < XTS_MIN_LEN {
        return Err(Inf5Error::Xts);
    }
    let cipher_1 = Aes256::new_from_slice(&key[..32]).map_err(|_| Inf5Error::Xts)?;
    let cipher_2 = Aes256::new_from_slice(&key[32..]).map_err(|_| Inf5Error::Xts)?;
    let xts = Xts128::<Aes256>::new(cipher_1, cipher_2);
    let mut buf = data.to_vec();
    // `get_tweak_default` interprets the 16-byte tweak as a little-endian sector
    // index — the same IEEE 1619 convention as the reference `tweakFromSector`,
    // so passing the envelope's tweak bytes through reproduces the vectors.
    let _ = get_tweak_default;
    if encrypt {
        xts.encrypt_sector(&mut buf, *tweak);
    } else {
        xts.decrypt_sector(&mut buf, *tweak);
    }
    Ok(buf)
}

/// Seals one file/volume/local-DB data unit with AES-256-XTS plus HMAC-SHA-512
/// over header, salt, tweak, ciphertext and info, verified before decryption.
pub fn seal_xts(
    master: &[u8],
    info: &str,
    plaintext: &[u8],
    tweak: &[u8; XTS_TWEAK_LEN],
) -> Result<Vec<u8>, Inf5Error> {
    seal_xts_known(master, info, plaintext, tweak, &rng_salt())
}

fn rng_salt() -> [u8; SALT_LEN] {
    let mut s = [0u8; SALT_LEN];
    rng().fill(&mut s);
    s
}

/// Deterministic XTS seal with caller-provided salt (test/vector parity path).
pub fn seal_xts_known(
    master: &[u8],
    info: &str,
    plaintext: &[u8],
    tweak: &[u8; XTS_TWEAK_LEN],
    salt: &[u8; SALT_LEN],
) -> Result<Vec<u8>, Inf5Error> {
    check_master(master)?;
    let h = header(ALG_XTS);
    let okm = hkdf_sha512(master, salt, info, 128);
    let ct = xts_raw(&okm[..64], tweak, plaintext, true)?;
    let body = [h.as_slice(), salt.as_slice(), tweak.as_slice(), ct.as_slice()].concat();
    let mac = hmac_sha512(&okm[64..128], &[&body, info.as_bytes()]);
    let mut out = body;
    out.extend_from_slice(&mac);
    Ok(out)
}

/// Opens an XTS+HMAC envelope. The MAC is verified in constant time over the exact
/// envelope body BEFORE any decryption happens.
pub fn open_xts(master: &[u8], info: &str, env: &[u8]) -> Result<Vec<u8>, Inf5Error> {
    check_master(master)?;
    let alg = parse_header(env)?;
    if alg != ALG_XTS {
        return Err(Inf5Error::Header);
    }
    let min = HEADER_LEN + SALT_LEN + XTS_TWEAK_LEN + XTS_MIN_LEN + MAC_LEN;
    if env.len() < min {
        return Err(Inf5Error::Short);
    }
    let salt = &env[HEADER_LEN..HEADER_LEN + SALT_LEN];
    let okm = hkdf_sha512(master, salt, info, 128);
    let body = &env[..env.len() - MAC_LEN];
    let want = hmac_sha512(&okm[64..128], &[body, info.as_bytes()]);
    if !ct_equal(&want, &env[env.len() - MAC_LEN..]) {
        return Err(Inf5Error::AuthFailed);
    }
    let t0 = HEADER_LEN + SALT_LEN;
    let mut tweak = [0u8; XTS_TWEAK_LEN];
    tweak.copy_from_slice(&env[t0..t0 + XTS_TWEAK_LEN]);
    xts_raw(&okm[..64], &tweak, &body[t0 + XTS_TWEAK_LEN..], false)
}

/// Wraps legacy/plaintext data: returns `data` unchanged when it already carries a
/// valid INF5 header, otherwise seals it. Call only on data known to be legacy —
/// plaintext that begins with a valid INF5 header would be skipped.
pub fn migrate_to_gcm(master: &[u8], info: &str, data: &[u8]) -> Result<Vec<u8>, Inf5Error> {
    if is_inf5(data) {
        return Ok(data.to_vec());
    }
    seal_gcm(master, info, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0, "hex string must be even");
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn sha512_known_answer() {
        use sha2::{Digest, Sha512};
        let mut h = Sha512::new();
        h.update(unhex("616263"));
        assert_eq!(
            hex(&h.finalize()),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn hmac_sha512_known_answer() {
        let v = crate::inf512_vectors::load();
        let case = &v["hmacSha512"][0];
        let mac = hmac_sha512(&unhex(case["key"].as_str().unwrap()), &[&unhex(case["data"].as_str().unwrap())]);
        assert_eq!(hex(&mac), case["mac"].as_str().unwrap());
    }

    #[test]
    fn hkdf_sha512_known_answer() {
        let v = crate::inf512_vectors::load();
        for case in v["hkdfSha512"].as_array() {
            let okm = hkdf_sha512(
                &unhex(case["master"].as_str().unwrap()),
                &unhex(case["salt"].as_str().unwrap()),
                case["info"].as_str().unwrap(),
                case["length"].as_u64().unwrap() as usize,
            );
            assert_eq!(hex(&okm), case["okm"].as_str().unwrap(), "len {}", case["length"].as_u64().unwrap_or(0));
        }
    }

    #[test]
    fn gcm_envelopes_reproduce_the_frozen_vectors() {
        let v = crate::inf512_vectors::load();
        for case in v["gcm"].as_array() {
            let env = seal_gcm_known(
                &unhex(case["master"].as_str().unwrap()),
                case["info"].as_str().unwrap(),
                &unhex(case["plaintext"].as_str().unwrap()),
                &unhex(case["salt"].as_str().unwrap()).try_into().unwrap(),
                &unhex(case["nonce"].as_str().unwrap()).try_into().unwrap(),
            )
            .unwrap();
            assert_eq!(hex(&env), case["envelope"].as_str().unwrap(), "seal");
            let pt = open_gcm(
                &unhex(case["master"].as_str().unwrap()),
                case["info"].as_str().unwrap(),
                &env,
            )
            .unwrap();
            assert_eq!(pt, unhex(case["plaintext"].as_str().unwrap()), "open");
            // And the exact frozen bytes must open too.
            let pt = open_gcm(
                &unhex(case["master"].as_str().unwrap()),
                case["info"].as_str().unwrap(),
                &unhex(case["envelope"].as_str().unwrap()),
            )
            .unwrap();
            assert_eq!(pt, unhex(case["plaintext"].as_str().unwrap()));
        }
    }

    #[test]
    fn raw_xts_reproduces_the_vector() {
        let v = crate::inf512_vectors::load();
        for case in v["xtsRaw"].as_array() {
            let ct = xts_raw(
                &unhex(case["key"].as_str().unwrap()),
                &unhex(case["tweak"].as_str().unwrap()).try_into().unwrap(),
                &unhex(case["plaintext"].as_str().unwrap()),
                true,
            )
            .unwrap();
            assert_eq!(hex(&ct), case["ciphertext"].as_str().unwrap());
            let pt = xts_raw(
                &unhex(case["key"].as_str().unwrap()),
                &unhex(case["tweak"].as_str().unwrap()).try_into().unwrap(),
                &unhex(case["ciphertext"].as_str().unwrap()),
                false,
            )
            .unwrap();
            assert_eq!(pt, unhex(case["plaintext"].as_str().unwrap()));
        }
    }

    #[test]
    fn xts_envelopes_reproduce_the_frozen_vectors() {
        let v = crate::inf512_vectors::load();
        for case in v["xtsEnvelope"].as_array() {
            let env = seal_xts_known(
                &unhex(case["master"].as_str().unwrap()),
                case["info"].as_str().unwrap(),
                &unhex(case["plaintext"].as_str().unwrap()),
                &unhex(case["tweak"].as_str().unwrap()).try_into().unwrap(),
                &unhex(case["salt"].as_str().unwrap()).try_into().unwrap(),
            )
            .unwrap();
            assert_eq!(hex(&env), case["envelope"].as_str().unwrap(), "seal");
            let pt = open_xts(
                &unhex(case["master"].as_str().unwrap()),
                case["info"].as_str().unwrap(),
                &env,
            )
            .unwrap();
            assert_eq!(pt, unhex(case["plaintext"].as_str().unwrap()), "open");
            let pt = open_xts(
                &unhex(case["master"].as_str().unwrap()),
                case["info"].as_str().unwrap(),
                &unhex(case["envelope"].as_str().unwrap()),
            )
            .unwrap();
            assert_eq!(pt, unhex(case["plaintext"].as_str().unwrap()));
        }
    }

    #[test]
    fn wrong_info_and_wrong_key_fail_to_open() {
        let v = crate::inf512_vectors::load();
        let gcm_case = &v["gcm"][0];
        let master = unhex(gcm_case["master"].as_str().unwrap());
        let env = unhex(gcm_case["envelope"].as_str().unwrap());

        let wrong_info = info_string("demo", "other", "id-1").unwrap();
        assert!(matches!(open_gcm(&master, &wrong_info, &env), Err(Inf5Error::AuthFailed)));
        let mut wrong_master = master.clone();
        wrong_master[0] ^= 0xff;
        assert!(matches!(open_gcm(&wrong_master, gcm_case["info"].as_str().unwrap(), &env), Err(Inf5Error::AuthFailed)));

        let xts_case = &v["xtsEnvelope"][0];
        let xenv = unhex(xts_case["envelope"].as_str().unwrap());
        let wrong_info = info_string("demo", "other", "id-1").unwrap();
        assert!(matches!(open_xts(&master, &wrong_info, &xenv), Err(Inf5Error::AuthFailed)));
        assert!(matches!(open_xts(&wrong_master, xts_case["info"].as_str().unwrap(), &xenv), Err(Inf5Error::AuthFailed)));
    }

    #[test]
    fn one_flipped_ciphertext_byte_is_rejected_everywhere() {
        let master = vec![7u8; 64];
        let info = info_string("aether", "tamper-test", "rec-1").unwrap();

        let mut env = seal_gcm(&master, &info, b"attack at dawn").unwrap();
        let last_ct = env.len() - GCM_TAG_LEN - 1;
        env[last_ct] ^= 0x01;
        assert!(matches!(open_gcm(&master, &info, &env), Err(Inf5Error::AuthFailed)));

        let mut xenv = seal_xts(&master, &info, &[3u8; 64], &tweak_from_sector(9)).unwrap();
        let mid = xenv.len() - MAC_LEN - 3;
        xenv[mid] ^= 0x80;
        assert!(matches!(open_xts(&master, &info, &xenv), Err(Inf5Error::AuthFailed)));

        // Flipping a tag/MAC byte must also be caught.
        let mut tenv = seal_gcm(&master, &info, b"attack at dawn").unwrap();
        let last = tenv.len() - 1;
        tenv[last] ^= 0x01;
        assert!(matches!(open_gcm(&master, &info, &tenv), Err(Inf5Error::AuthFailed)));
    }

    #[test]
    fn negative_cases_from_the_vector_file_fail() {
        let v = crate::inf512_vectors::load();
        let neg = &v["negative"];
        let halves_equal = unhex(neg["xtsEqualHalvesKey"].as_str().unwrap());
        assert_eq!(halves_equal.len(), 64);
        assert!(matches!(
            xts_raw(&halves_equal, &[0u8; 16], &[0u8; 32], true),
            Err(Inf5Error::Xts)
        ));
    }

    #[test]
    fn header_validation_rejects_malformed_bytes() {
        assert!(!is_inf5(&[]));
        assert!(!is_inf5(b"INF5"));
        assert!(!is_inf5(b"XXXX\x01\x01\x01\x00"));
        assert!(!is_inf5(b"INF5\x02\x01\x01\x00")); // unsupported version
        assert!(!is_inf5(b"INF5\x01\x03\x01\x00")); // unsupported alg
        assert!(!is_inf5(b"INF5\x01\x01\x02\x00")); // unsupported kdf
        assert!(is_inf5(&header(ALG_GCM)));
        assert_eq!(parse_header(&header(ALG_XTS)).unwrap(), ALG_XTS);
    }

    #[test]
    fn master_length_is_enforced() {
        let short = vec![1u8; 63];
        let long = vec![1u8; 65];
        let info = info_string("p", "pp", "id").unwrap();
        assert_eq!(seal_gcm(&short, &info, b"x"), Err(Inf5Error::MasterLength));
        assert_eq!(open_gcm(&long, &info, &[0u8; 100]), Err(Inf5Error::MasterLength));
        assert_eq!(random_master().len(), 64);
    }

    #[test]
    fn xts_length_rules_hold() {
        let master = vec![2u8; 64];
        let info = info_string("p", "file", "unit-0").unwrap();
        assert!(matches!(seal_xts(&master, &info, &[0u8; 15], &[0u8; 16]), Err(Inf5Error::Xts)));
        assert!(seal_xts(&master, &info, &[0u8; 16], &[0u8; 16]).is_ok());
        assert!(seal_xts(&master, &info, &[0u8; 17], &[0u8; 16]).is_ok()); // cipherte remainder is fine
    }

    #[test]
    fn migration_wraps_plaintext_once_then_leaves_envelopes_alone() {
        let master = vec![3u8; 64];
        let info = info_string("p", "legacy", "row-7").unwrap();
        let legacy = b"old plaintext row".to_vec();
        let wrapped = migrate_to_gcm(&master, &info, &legacy).unwrap();
        assert_ne!(wrapped, legacy.to_vec());
        assert_eq!(open_gcm(&master, &info, &wrapped).unwrap(), legacy.to_vec());
        // Second migration must not double-wrap.
        let again = migrate_to_gcm(&master, &info, &wrapped).unwrap();
        assert_eq!(again, wrapped);
    }

    #[test]
    fn info_strings_are_domain_separated() {
        assert!(info_string("a", "b", "c").is_ok());
        assert!(info_string("a|b", "c", "d").is_err());
        assert_eq!(
            info_string("app", "notes", "42").unwrap(),
            "inf512-v1|app|notes|42"
        );
    }

    #[test]
    fn tweaks_match_the_reference_convention() {
        let expected: [u8; XTS_TWEAK_LEN] = unhex("05000000000000000000000000000000").try_into().unwrap();
        assert_eq!(tweak_from_sector(5), expected);
        assert_eq!(tweak_from_sector(u64::MAX), {
            let mut t = [0xffu8; 16];
            t[8..].fill(0);
            t
        });
    }
}
