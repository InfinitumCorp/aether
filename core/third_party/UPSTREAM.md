# Upstream: infinitum-crypto (Inf512Corp)

Source repository: https://github.com/InfinitumCorp/infinitum-crypto
Branch: `feat/inf512-v1`
Upstream commit: `6d7b7751354059ee594cf3635e9cdf07780da371`

## What is vendored here

`inf512-v1/` holds the reference artifacts, byte-identical copies:

- `vectors/inf512-v1.json` — the frozen cross-language known-answer vectors.
  Envelope bytes are the contract: `INF5 | 1 | alg | kdf=1 | flags=0 …`.
- `README.md`, `SECURITY-ENCRYPTION.md` — upstream documentation of the envelope,
  worded by the inf512 work definition ("512-bit key material"; never "AES-512").

The Rust implementation of the same frozen envelope lives in `../src/inf512.rs`
(crate `aether-core`). It is written natively against RustCrypto crates
(`aes-gcm`, `xts-mode`, `hkdf`, `sha2`, `hmac`) because the upstream sources are
TypeScript/Kotlin/Swift; parity with the reference is enforced by the vendored
vectors, which the upstream generators produced from Node. Every platform test
consumes these exact bytes.
