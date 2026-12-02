use sha2::{Digest, Sha256, Sha512};

use crate::AetherError;

/// Legacy (v1) domains: iterated SHA-256. Still accepted by the `*_matches` checks.
const FP_DOMAIN: &[u8] = b"AETHER-FINGERPRINT-v1";
const SN_DOMAIN: &[u8] = b"AETHER-SAFETY-NUMBER-v1";
/// Current (v2) domains: iterated SHA-512.
const FP_DOMAIN_V2: &[u8] = b"AETHER-FINGERPRINT-v2/SHA-512";
const SN_DOMAIN_V2: &[u8] = b"AETHER-SAFETY-NUMBER-v2/SHA-512";
const GROUPS: usize = 12;

/// Renders 60 decimal digits (12 groups of 5) from a digest, Signal-style:
/// each group is 5 digest bytes taken as a big-endian integer mod 100000.
fn digits(digest: &[u8]) -> String {
    debug_assert!(digest.len() >= GROUPS * 5);
    (0..GROUPS)
        .map(|g| {
            let chunk = &digest[g * 5..g * 5 + 5];
            let n = chunk.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
            format!("{:05}", n % 100_000)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Iterated hash so that brute-forcing a colliding fingerprint is costly.
fn stretched(domain: &[u8], input: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new().chain_update(domain).chain_update(input).finalize();
    for _ in 0..1024 {
        h = Sha256::new().chain_update(h).chain_update(input).finalize();
    }
    // 60 bytes needed; extend with a second, domain-separated block.
    let tail = Sha256::new().chain_update(h).chain_update(b"tail").finalize();
    [h.as_slice(), tail.as_slice()].concat()
}

/// v2: iterated SHA-512 (one 64-byte digest already covers the 60 bytes needed).
fn stretched512(domain: &[u8], input: &[u8]) -> Vec<u8> {
    let mut h = Sha512::new().chain_update(domain).chain_update(input).finalize();
    for _ in 0..1024 {
        h = Sha512::new().chain_update(h).chain_update(input).finalize();
    }
    h.to_vec()
}

fn ordered(key_a: Vec<u8>, key_b: Vec<u8>) -> Vec<u8> {
    let (lo, hi) = if key_a <= key_b { (key_a, key_b) } else { (key_b, key_a) };
    [lo, hi].concat()
}

/// Digits only, so "12345 67890 …" and "1234567890…" compare equal.
fn normalized(s: &str) -> String {
    s.chars().filter(char::is_ascii_digit).collect()
}

pub(crate) fn check_key(key: &[u8]) -> Result<(), AetherError> {
    if key.len() == 32 {
        Ok(())
    } else {
        Err(AetherError::InvalidKey)
    }
}

/// Fingerprint of a single 32-byte public key (v2, iterated SHA-512).
#[uniffi::export]
pub fn fingerprint(public_key: Vec<u8>) -> Result<String, AetherError> {
    check_key(&public_key)?;
    Ok(digits(&stretched512(FP_DOMAIN_V2, &public_key)))
}

/// Legacy v1 fingerprint (iterated SHA-256), as shown by clients before the 512 suite.
#[uniffi::export]
pub fn fingerprint_v1(public_key: Vec<u8>) -> Result<String, AetherError> {
    check_key(&public_key)?;
    Ok(digits(&stretched(FP_DOMAIN, &public_key)))
}

/// Safety number for a pair of public keys (v2, iterated SHA-512). Symmetric: both peers
/// compute the same value regardless of who is "local", so users can compare it out loud.
#[uniffi::export]
pub fn safety_number(key_a: Vec<u8>, key_b: Vec<u8>) -> Result<String, AetherError> {
    check_key(&key_a)?;
    check_key(&key_b)?;
    Ok(digits(&stretched512(SN_DOMAIN_V2, &ordered(key_a, key_b))))
}

/// Legacy v1 safety number (iterated SHA-256).
#[uniffi::export]
pub fn safety_number_v1(key_a: Vec<u8>, key_b: Vec<u8>) -> Result<String, AetherError> {
    check_key(&key_a)?;
    check_key(&key_b)?;
    Ok(digits(&stretched(SN_DOMAIN, &ordered(key_a, key_b))))
}

/// True when `fingerprint` (spaces optional) is this key's v2 or legacy v1 fingerprint.
#[uniffi::export]
pub fn fingerprint_matches(public_key: Vec<u8>, fingerprint_text: String) -> bool {
    let want = normalized(&fingerprint_text);
    want.len() == GROUPS * 5
        && [fingerprint(public_key.clone()), fingerprint_v1(public_key)].into_iter().flatten().any(|f| normalized(&f) == want)
}

/// True when `number` (spaces optional) is the pair's v2 or legacy v1 safety number, so a
/// number read out by a peer still on an older client verifies.
#[uniffi::export]
pub fn safety_number_matches(key_a: Vec<u8>, key_b: Vec<u8>, number: String) -> bool {
    let want = normalized(&number);
    want.len() == GROUPS * 5
        && [safety_number(key_a.clone(), key_b.clone()), safety_number_v1(key_a, key_b)]
            .into_iter()
            .flatten()
            .any(|n| normalized(&n) == want)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_shape() {
        let fp = fingerprint(vec![7u8; 32]).unwrap();
        assert_eq!(fp.len(), 12 * 5 + 11);
        assert!(fp.split(' ').all(|g| g.len() == 5 && g.chars().all(|c| c.is_ascii_digit())));
    }

    #[test]
    fn safety_number_is_symmetric_and_key_dependent() {
        let a = vec![1u8; 32];
        let b = vec![2u8; 32];
        let c = vec![3u8; 32];
        assert_eq!(safety_number(a.clone(), b.clone()).unwrap(), safety_number(b.clone(), a.clone()).unwrap());
        assert_ne!(safety_number(a.clone(), b).unwrap(), safety_number(a, c).unwrap());
    }

    #[test]
    fn rejects_bad_lengths() {
        assert!(fingerprint(vec![0u8; 31]).is_err());
        assert!(safety_number(vec![0u8; 32], vec![0u8; 33]).is_err());
    }

    #[test]
    fn v2_differs_from_v1_and_both_verify() {
        let (a, b) = (vec![1u8; 32], vec![2u8; 32]);
        let (v2, v1) = (fingerprint(a.clone()).unwrap(), fingerprint_v1(a.clone()).unwrap());
        assert_ne!(v1, v2);
        assert!(fingerprint_matches(a.clone(), v2.clone()));
        assert!(fingerprint_matches(a.clone(), v1.replace(' ', "")));
        assert!(!fingerprint_matches(b.clone(), v2));
        let (n2, n1) = (safety_number(a.clone(), b.clone()).unwrap(), safety_number_v1(a.clone(), b.clone()).unwrap());
        assert_ne!(n1, n2);
        assert!(safety_number_matches(b.clone(), a.clone(), n2.clone()));
        assert!(safety_number_matches(a.clone(), b.clone(), n1));
        assert!(!safety_number_matches(a.clone(), vec![3u8; 32], n2.clone()));
        assert!(!safety_number_matches(a, b, n2[..20].to_owned()));
    }

    #[test]
    fn kat_sha512_abc() {
        // FIPS 180-4 example: SHA-512("abc").
        let d: String = Sha512::digest(b"abc").iter().map(|x| format!("{x:02x}")).collect();
        assert_eq!(d, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
    }

    #[test]
    fn kat_fingerprints_are_pinned() {
        assert_eq!(fingerprint(vec![7u8; 32]).unwrap(), "51849 99339 34352 53005 84301 82559 94465 68585 77873 34097 30153 21528");
        // v1 is byte-for-byte what clients showed before the 512 suite.
        assert_eq!(fingerprint_v1(vec![7u8; 32]).unwrap(), "51374 64768 61095 19748 19471 27450 68368 65253 28249 89643 78692 98679");
        assert_eq!(safety_number(vec![1u8; 32], vec![2u8; 32]).unwrap(), "06857 66315 83821 82832 21543 66651 16680 43109 15679 43852 95111 79153");
    }
}
