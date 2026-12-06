# ÆTHER — Encryption at rest (inf512-v1)

This document describes what ÆTHER encrypts at rest, with which algorithms, how keys
are stored and rotated, what is migrated automatically, and — just as important —
what is **not** covered.

ÆTHER uses the [inf512-v1](core/third_party/inf512-v1/SECURITY-ENCRYPTION.md) envelope
format: **512-bit key material** (a 64-byte master key), never a claim of an "AES-512"
cipher. The primitives under the envelope are AES-256-GCM and AES-256-XTS, keyed through
HKDF-SHA-512. Nothing here is "FIPS validated".

## Envelope

Every sealed object starts with the frozen 8-byte header
`INF5 | version=1 | alg | kdf=1 | flags=0`, then carries fresh random salt and
nonce material per object:

| alg | name | layout | used for |
|-----|------|--------|----------|
| 1 | AES-256-GCM | `salt(32) \| nonce(12) \| ct \| tag(16)` | vault records, web at-rest records |
| 2 | AES-256-XTS + HMAC-SHA-512 | `salt(32) \| tweak(16) \| ct \| mac(64)` | file/volume crypto exposed by the core |

Subkeys are derived from the 64-byte master with HKDF-SHA-512 using a fresh random
32-byte salt per envelope. For GCM the AAD is `header || info`, where `info` is a
domain-separation string naming product, purpose and record id. For XTS the HMAC-SHA-512
tag covers `header‖salt‖tweak‖ct‖info` and is verified in constant time **before** any
decryption happens. Cross-language known-answer vectors live at
[`core/third_party/inf512-v1/vectors/inf512-v1.json`](core/third_party/inf512-v1/vectors/inf512-v1.json)
and are exercised byte-for-byte by every implementation's tests.

## What is encrypted where

### Android / iOS (Rust core `Vault`, format `AETHERV2`)

All device-sensitive data lives in append-only vault files opened through the Rust core:
identity secret + display name (`identity.vault`), contact and message events
(`messages.vault`), burner bundles and burn-code hash (`numbers.vault`), each burner's
own vault (`burners/<id>.vault`), and the Maps/Field/eidetic stores.

- Record sealing: inf512-v1 AES-256-GCM under the 64-byte device data key.
- Record binding: info string `inf512-v1|aether|vault|<vault-id-hex>/record/<index>`
  binds every record to its vault and position, so records cannot be swapped between
  vaults or reordered within one.
- Key check: a check block right after the vault id (GCM over the empty string) proves
  the master on open without reading records, so wrong-key failures are fast.
- Crash safety: a torn final append is detected and truncated on the next open.
- Key storage: the 64-byte data key is generated once and stored only wrapped by a
  non-exportable Android Keystore AES-256-GCM key (StrongBox where available);
  raw key bytes exist in memory only while opening a vault.
  See `android/.../security/KeyWrapper.kt`.

#### Migration from `AETHERV1`

Vaults written by the previous format (`AETHERV1`, XChaCha20-Poly1305, 32-byte key) are
detected by magic and migrated **in place** on first open: each record is decrypted with
the legacy key and resealed as an inf512-v1 GCM record under an HKDF-SHA-512 stretch of
that same key (`derive_master_from_legacy`). No second key needs to be stored and no
user action is required. After migration the file is `AETHERV2` and the raw 32-byte key
no longer opens it directly.

### Web client (`web/app`)

The identity secret, contacts and message logs were previously plaintext JSON in
`localStorage`. They are now sealed with inf512-v1 AES-256-GCM before being written:
each stored value is `{ v: 2, e: <hex INF5 envelope> }`, keyed by the storage-key name
in the info string.

- The 64-byte master is generated per browsing session (`randomMaster()`) and kept only
  in `sessionStorage`; it never rests in `localStorage`. Consequence, stated plainly:
  after the tab closes and a new session begins, previously written envelopes cannot be
  opened by that session's master — stored history is lost on tab close, the same
  lifetime as an unlocked memory-only identity. This is a deliberate trade for not
  persisting key material to disk in a pure browser app; revisit when a passphrase-based
  or synced key design lands.
- Records already present in the old plaintext format are read transparently once and
  resealed into envelopes on their next write.
- Operator preferences (bridge URL, certificate config, geo-routing flag) are not
  secrets and stay plaintext, so diagnostics work without the wasm core loaded.
- The browser path uses GCM only. XTS+HMAC exists in the core for file/volume use and
  is deliberately not faked over localStorage records.

### Server side

Supabase holds public material only: identity public keys, prekey bundles metadata,
device certificates — no message content, no private keys. RLS policies apply as before;
this document does not change the server threat model.

## Key management

- Master keys are 64 bytes of CSPRNG output (`random_master()`).
- `INF512_MASTER_KEY` (64 bytes hex/base64) may be used by tooling/tests to pin a master
  externally; production clients generate theirs locally. Keys must never be committed.
- Rotation: vault-level rotation today means migrating records to a new vault under a
  new master (append-new, then retire old); per-record salts and nonces make re-sealing
  safe. There is no automated key-rotation scheduler yet.
- Compromise of a device data key exposes that device's vault contents. Burning a burner
  number deletes its Keystore key and files, which crypto-shreds the burner's data even
  if ciphertext survives on flash.

## What is NOT covered (honest scope)

- **Transport security**: Noise XX (+ ML-KEM-768 hybrid) sessions protect messages in
  transit; that protocol is separate from at-rest encryption and documented elsewhere.
  The local bridge relay sees ciphertext but has no at-rest role here.
- **Searchable fields**: nothing finds content inside sealed records; anything that
  needs search reads full records first.
- **Third-party internals**: libraries (RustCrypto crates, wasm-bindgen, Supabase JS)
  are trusted as-is; we vendor only the inf512 reference artifacts
  (`core/third_party/`) and verify behavior via shared vectors.
- **Metadata**: record counts, sizes and timing remain visible from ciphertext lengths.
- **Web session lifetime**: see above — web at-rest data does not survive tab close
  because the master intentionally does not persist.
- Backups / OS-level storage beyond the files described here.
