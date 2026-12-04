# Release notes: ÆTHER MIL backend (branch `feat/aether-mil-backend-12h`)

Not released. Not merged to `main`, not deployed, not applied to a live Supabase project.
William approves merges and deploys. Details and the ship checklist: [docs/PROGRESS.md](docs/PROGRESS.md).

## Unreleased (3 Dec 2026)

### Added
- `aether-enc-v2` 512-bit key material for data at rest: AES-256-GCM then ChaCha20-Poly1305, keys derived
  with HKDF-SHA-512, fresh nonces, both tags verified. Claim: "512-bit key material (AES-256-GCM +
  ChaCha20-Poly1305 cascade, HKDF-SHA-512)". Not "AES-512".
- Vault v2 with migration from v1 (verified per record; v1 kept).
- `vault_v2::rekey`: re-keys a v2 vault to a new 64-byte master key. Records are re-sealed under a new vault id, verified by reopening, the old key is checked to be refused, and only then the file is replaced. A wrong old key leaves the file unchanged. Tested (3 tests).
- Hybrid X448 + ML-KEM-1024 key agreement, double ratchet with HKDF-SHA-512 chains, group epoch keys
  that re-key on membership change (core, tested).
- `aether-msg-v2` message format: hybrid capsule, cascade body, Ed25519 signature by the sender (core, tested).
- Database: key directory (`aether.key_bundles`, public keys only) and ciphertext-only message relay
  (`aether.envelopes`), both with RLS and service-role-only functions.
- `aether-ca revoke-device`, `retire-ca`, and `verify --snapshot`.
- Keyed audit chain (HMAC-SHA256) in the core.
- `aether-link-v2` mesh link frames (core, tested): cascade-sealed, per-channel HKDF-SHA-512 keys, replay window. Not yet wired into the transport.
- Key directory refuses bundles whose fingerprint is not SHA-512(X448 || ML-KEM) (migration `20261203170000`). Database suite 30 of 30.
- `aether-mail-v1` fan-out (`core/src/mail.rs`): one fresh message key per message, wrapped to each device, sender's own devices included.

- `GroupEpoch::rotate`: starts the next group epoch (number plus one, fresh root) sealed only to the remaining members, for a membership change or a lost device. Tested.

### Changed
- Group epoch receive copies the root straight into a zeroizing buffer (no unzeroized stack copy of the
  root), and a sealed root of the wrong length is refused by a test.
- Relay quota: one sender may hold at most 200 pending envelopes in one mailbox (`20261203180000`); posts are
  serialized per mailbox so the 1000-per-mailbox cap holds under concurrency.
- `zip` crate 2.3.0 → 9.x (archive inspection, non-wasm targets). Clears the Dependabot zip advisories
  once merged to `main`.
- `auto-deploy.yml` no longer runs on a schedule; it is a manual run only.
- Windows: the database test runner retries the temp-directory delete.

### Verified
- `cargo test` (core): 171 unit tests and 6 `aether-ca` tests pass (1 ignored).
- `cargo clippy --all-targets -D warnings`: clean with and without `--features registry`.
- `npm run test:local` (supabase/tests): 30 of 30 database tests pass on embedded PostgreSQL.

### Known gaps
- Migrations are not applied to any live project.
- Android and web clients still use the v1 vault and the existing session protocol.
- Recipient authentication for the relay and key directory waits for the Cumulus ID contract.
- Devices do not check certificate revocation during the handshake.
- X448-only and X25519 key agreement fallbacks exist in the core (`core/src/classical.rs`, tested) but are not yet
  wired into `aether-msg-v2`. Wiring needs a negotiated suite field, which old clients will refuse (awaiting approval).
- Nothing here has had an independent cryptographic review or FIPS validation.
