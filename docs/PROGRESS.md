# ÆTHER MIL progress log

William approves merges and deploys. Nothing in this file is a deploy, and no migration here has
been applied to a live Supabase project.

## Ship candidate 0.2.0 (13 Dec 2026)

Branch `feat/mil-ship-aether-2026-12-13`. The goal is a downloadable lab build of what is already
on `main`, plus the gaps that blocked handing that build to someone: a packed archive, a current
release note, a licence gate, and a CA tool that can create the device key it signs.

What was already on `main` before this branch (assessment):

| Area | State on `main` |
|---|---|
| Secure messaging design (PRs #10, #11) | Merged. Cycle A (wasm kinds 6 and 7, inbound store/discard, offline revocation snapshot) and cycle B (TAK fixture classifier, no socket) are in the tree. Cycles C–H were not authorized by that spec |
| Backend (PRs #14, #18) | Merged 8 Dec 2026. Cascade, vault v2, hybrid messages, ratchet, mail fan-out, link frames, key directory, ciphertext relay, outbox |
| TAK | `core/src/tak.rs` classifies XML, binary framing, and hostile zips. Production allowlist is empty. No ATAK source (that tree's notices include GPL/LGPL) |
| Clients | Android and the browser speak Noise and use the inf512 vault. They do not send `aether-msg-v2` |
| Download | There was no release archive, no checksum, and no licence gate in CI |

This branch adds the archive (`packaging/package-release.sh`), `docs/RELEASE.md`, `docs/REUSE.md`,
`deny.toml`, `aether-ca identity`, owner-only key files, and an unsigned Android release build
until a gitignored keystore is supplied. It does not add voice, a TAK socket, or collection.

Checks on this branch (13 Dec 2026, host Rust 1.100.1):

- `cargo test` (core): 200 library tests passed, 1 ignored; 8 `aether-ca` tests passed
- `cargo clippy --all-targets -D warnings`: clean with and without `--features registry`
- `cargo test --manifest-path web/wasm/Cargo.toml`: 1 passed
- `node --test web/app/inbound-kind.test.mjs`: 1 passed
- `cargo deny check licenses` on `core/` (all features) and `web/wasm`: passed
- `packaging/package-release.sh`: built `aether-mil-0.2.0-x86_64-unknown-linux-gnu.tar.gz` and its
  identity / sign / verify / snapshot smoke test passed. The archive is not committed (`dist/` is gitignored)
- `cd supabase/tests && npm run test:local`: 30 passed. The local runner now names `registry.test.mjs`,
  which is what Node 22 accepts. `node --test .` failed with "Could not find '.'"
- Browser bundle rebuilt with wasm-bindgen 0.2.100 against core 0.2.0. `strings` on
  `web/app/pkg/aether_web_bg.wasm` shows `0.2.0 (handshake v`. The glue script is unchanged

## Backend log (branch `feat/aether-mil-backend-12h`)

That branch's scope was the backend only: the shared Rust security core (`core/`), the Supabase
backend (`supabase/`) and server tools (`tools/`). It merged to `main` on 8 Dec 2026 (PRs #14 and
#18). The status table below is the 3 Dec record of that work.

## Status (3 Dec 2026)

| Area | State |
|---|---|
| `core/` security core | Builds; 171 unit tests and 6 `aether-ca` tests pass (1 ignored); `cargo clippy --all-targets -D warnings` passes with and without `--features registry` (re-run 3 Dec 2026, after the group epoch length test) |
| Archive inspection (`core/src/tak.rs`) | Uses `zip` 9.x (was pinned to 2.3.0). Clears the Dependabot zip advisories once this branch is merged to `main` |
| Certificate registry (`supabase/migrations`) | RLS on every table, service role only. Database suite: 30 tests pass on embedded PostgreSQL (`npm run test:local`); CI runs the same suite on PostgreSQL 17 |
| Key directory (`aether.key_bundles`) | Public key bundles only; publish, idempotent re-publish, fingerprint cannot be re-pointed, revoke, client roles denied. Tested |
| Message relay (`aether.envelopes`) | Ciphertext-only mailbox: post (1000 pending per mailbox, 200 pending per sender in a mailbox, 256 KiB max, posts serialized per mailbox), fetch without ack, ack for the owner only, purge of expired or long-acknowledged rows. Service role only. Tested |
| Device revocation | `aether_revoke_device` revokes a device key and every certificate bound to it; `aether_certificate_status` reports `revoked` for a revoked device even if a row was changed directly; issuance for a revoked device is refused |
| CA retirement | `aether_retire_ca` stops a CA issuing new certificates (existing ones keep their status); issuance under a retired CA is refused |
| `aether-ca` CLI | `revoke-device --device <64 hex>` and `retire-ca --key ca.key` (registry feature); `verify --snapshot` for offline checks |
| Local registry stand-in (`tools/registry-mock.py`) | Answers the same certificate RPCs, including revocation and retirement |
| Edge functions | None exist yet. None are needed for the current registry, key directory or relay |
| End-user sign-in | No backend sign-in yet. When one is added it must use Cumulus ID only, with no Amazon Cognito and no app-local passcode |

## How to run the checks

```bash
# Windows: put the MinGW toolchain on PATH first (see README, Prerequisites)
cd core && cargo test && cargo clippy --all-targets -- -D warnings
cd core && cargo clippy --features registry --all-targets -- -D warnings
cd supabase/tests && npm install && npm run test:local   # embedded PostgreSQL, no install needed
cd supabase/tests && AETHER_TEST_DATABASE_URL=postgres://... npm test     # any PostgreSQL you run
```

CI: `.github/workflows/test-supabase.yml` runs the database tests on a PostgreSQL 17 service
container. Jobs run on `ubuntu-latest` unless the repo sets `CI_RUNNER`. No scheduled workflows.
`.github/workflows/auto-deploy.yml` has no schedule any more: a person starts it by hand.

## Changes in this build

- Migrations: `20261203120000` device revocation and CA retirement; `20261203130000` issuance row
  locks (a concurrent revoke or retire cannot slip between the check and the insert);
  `20261203140000` revoke before enrol; `20261203150000` key directory; `20261203160000` message relay.
- Database tests: `supabase/tests/registry.test.mjs` creates `service_role` with `BYPASSRLS`, as Supabase
  does. `run-local.mjs` retries the temp-directory delete on Windows.
- `core/src/audit.rs`: keyed chain `audit_append_keyed` / `audit_verify_keyed` (HMAC-SHA256 under a key of
  at least 32 bytes that lives in the vault). The plain `audit_append` chain is unkeyed: anyone who can
  edit the file can rebuild it. Android eidetic and Field still call the unkeyed chain (Android change).
- `aether-ca verify --snapshot <file>`: offline check against a CA-signed revocation snapshot. Fails closed.
- `core/Cargo.toml`: `zip` 2.3.0 pinned → 9.x. `tak.rs` tests use `SimpleFileOptions` and `FileOptionsExt`.
- `.github/workflows/auto-deploy.yml`: scheduled deploys removed (William approves every deploy); both jobs
  use `runs-on: ${{ vars.CI_RUNNER || 'ubuntu-latest' }}` like the test workflows.

## 512-bit encryption (`aether-enc-v2` and the message stack)

Claim wording everywhere: "512-bit key material (AES-256-GCM + ChaCha20-Poly1305 cascade, HKDF-SHA-512)".
Never "AES-512". Nothing here has been independently reviewed or validated.

| Item | State |
|---|---|
| Cascade primitive (`core/src/cascade.rs`) | Built and tested: 64-byte master key, HKDF-SHA-512 per-object keys, AES-256-GCM then ChaCha20-Poly1305, fresh nonces, both tags verified. Round trip, every bit flip, wrong key or context, nonce and salt uniqueness |
| Vault v2 (`core/src/vault_v2.rs`) | Built and tested: records sealed with the cascade; migration copies v1 into v2 and verifies each record; v1 refused once v2 is open. Round trip, bit flips, reorder, torn tail, wrong key, migration |
| Hybrid key agreement (`core/src/hybrid.rs`) | X448 + ML-KEM-1024, combined with HKDF-SHA-512 over a transcript binding. Tested |
| Message format `aether-msg-v2` (`core/src/msg.rs`) | Hybrid capsule, cascade body, Ed25519 signature by the sender. Tested: wrong recipient, wrong sender, tampering, AAD binding, no plaintext in stored bytes |
| Double ratchet (`core/src/ratchet.rs`) | HKDF-SHA-512 chains, X448 DH ratchet, skipped keys up to 100, state unchanged on a failed decrypt. Tested |
| Mail fan-out (`core/src/mail.rs`, `aether-mail-v1`) | One fresh 64-byte message key per message, sealed once with the cascade and wrapped to each device (sender's own devices included in the list) via hybrid X448 + ML-KEM-1024. Ed25519 over the envelope. Tested: every listed device opens, unlisted device refused, body stored once, fresh key and id per message, wrong sender, tamper and AAD binding, list size limits |
| Mesh link frames (`core/src/link.rs`, `aether-link-v2`) | Each frame is cascade-sealed under a per-channel, per-direction 512-bit link key derived with HKDF-SHA-512 from the handshake secret. Sequence number bound into the AAD, 64-frame replay window, window advances only after authentication. Tested: round trip, reorder within window, duplicates and too-old frames refused, every bit flip fails, wrong channel, direction or secret refused, unique frames for identical payloads. Not yet wired into the Noise transport (Android and web unchanged) |
| Group epochs (`core/src/group.rs`) | HKDF-SHA-512 epoch keys; `rotate` re-keys to the remaining members on membership change or a lost device, with tests. No transport or backend revoke hook calls it yet |
| Key directory | See Status. Public keys only; the Cumulus ID subject is caller-supplied until the Cumulus ID contract exists |
| Message relay | See Status. Ciphertext only |
| Android and web clients | Not changed. Still on the v1 vault and the existing session protocol |

## Open items (need William)

These are written as one line each in `C:\Users\1\Documents\GitHub\_WILLIAM-6H-QUEUE.md`.

- Apply the migrations to the live Supabase project. Not done: no `supabase db push` without approval.
- Merge `feat/aether-mil-backend-12h` (not merged here) and decide the manual deploy path.
- Decide whether devices check revocation during the handshake. Today only `aether-ca verify --online` does.
- Cumulus ID contract for the key directory subject and for relay recipient authentication.
- Approve the protocol version for the hybrid message path in clients (old clients refuse it).

## Ship checklist (48-hour target)

Done and verified on this branch:

- [x] `cargo test` (core) and `cargo clippy -D warnings` with and without `registry`
- [x] Database suite: 30 of 30 on embedded PostgreSQL (re-run 3 Dec 2026, 10:57 MSK)
- [x] No secrets in git (scan of tracked files found only documentation placeholders such as `sb_secret_mock`)
- [x] Dependency fix that is not breaking: `zip` moved to 9.x
- [x] No scheduled deploy; no merge, deploy or force-push performed

Still open, and needs William or a machine this build cannot reach:

- [ ] Merge this branch to `main` (William) and confirm the Dependabot alerts close
- [ ] Apply migrations to the live project (William approves `supabase db push`)
- [ ] Android: unit tests (Google Maven TLS limit on this network), device walkthrough, release signing keystore (CI secret names needed)
- [ ] Web and Android clients on the new message format (protocol decision)
- [ ] Cloudflare and Vercel deploys (manual, William)

## Session note (3 Dec 2026, 09:50 MSK)

- Added `core/src/classical.rs`: X448-only and X25519 key agreement fallbacks. 7 tests pass; `cargo clippy --all-targets -D warnings` passes.
- `supabase/tests` database suite: 30 of 30 pass (3 Dec 2026, 10:57 MSK; 29 of 29 at 10:20 MSK before the relay sender-quota test was counted). Key directory now refuses a bundle whose fingerprint is not SHA-512(X448 || ML-KEM) (migration `20261203170000`). Earlier note: 28 of 28 pass on embedded PostgreSQL (3 Dec 2026, 09:56 MSK).
  The earlier "cannot bind 127.0.0.1" note is resolved. CI (`test-supabase.yml`) is still the check of record for the PR.
- Re-checked the `unwrap`/`expect` calls in non-test core code: each one follows a length or range check or a
  validated input (`nav.rs` MGRS parsing, `ratchet.rs`, `msg.rs`, `mail.rs`, `hybrid.rs`). No panic is reachable
  from attacker-controlled bytes that a length check has not already covered.

## Session note (4 Dec 2026, Haiku session on `feat/aether-mil-backend-12h`)

- Committed `226d311`: the key-bundle fingerprint now covers the Ed25519 signing key too, `SHA-512("AETHER-BUNDLE-v2" || X448 || ML-KEM-1024 || Ed25519)`, in both `core/src/bundle.rs` and `aether_publish_key_bundle` (migration `20261203190000`). Migration `20261203170000`'s two-key formula is superseded by this one.
- Verified before the commit: `cargo test --lib` 176 passed (1 ignored), `cargo clippy --lib --tests -D warnings` clean, `node run-local.mjs` 30 of 30 pass on embedded PostgreSQL. Two stale test calls still used the two-key fingerprint; they were updated.
- Not done in this session, still open for the 512-bit and ship-readiness priorities: the AES-256-GCM + ChaCha20-Poly1305 cascade (`core/src/cascade.rs`) has not been re-audited against the migration and nonce-uniqueness tests in the brief; the hybrid X448 + ML-KEM-1024 message key via HKDF-SHA-512 needs a check against the cascade format id; ARCHITECTURE.md security claims need updating; RELEASE-NOTES.md and the ship checklist are not current; GitHub reports 6 Dependabot alerts on the default branch (2 critical, 2 high, 2 moderate).

## Session note (4 Dec 2026, backend build, 12-hour window)

- Baseline re-run before changes: `cargo test --lib` 176 passed (1 ignored); `cargo clippy --all-targets -D warnings` clean; `node run-local.mjs` 30 of 30 on embedded PostgreSQL.
- Added `vault_v2::rekey(path, old_key, new_key)`: re-seals every record under a new master key, verifies the copy, checks the old key is refused, then replaces the file. Tests: rekey moves records, a wrong old key leaves the file byte-identical, identical keys refused. `cargo test --lib vault_v2` 13 passed; clippy clean.
- Still open: wire `classical.rs` fallbacks into `aether-msg-v2` with a negotiated suite; device-side revocation checks; Cumulus ID contract for key directory subject and relay recipient authentication; Signatures are Ed25519 (`ed25519-dalek`). Ed448 has not been evaluated for this build yet; it stays an open item.
