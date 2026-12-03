# ÆTHER MIL backend: progress log

Branch `feat/aether-mil-backend-12h`. Scope is the backend only: the shared Rust security core
(`core/`), the Supabase backend (`supabase/`) and server tools (`tools/`). Android and web UIs are
unchanged. Nothing here is merged, deployed or pushed to a live Supabase project; William approves
merges and deploys.

## Status (3 Dec 2026)

| Area | State |
|---|---|
| `core/` security core | Builds; 97 unit tests and 5 `aether-ca` tests pass; `cargo clippy -D warnings` passes with and without `--features registry` |
| Certificate registry (`supabase/migrations`) | RLS on every table, service role only; 13 database tests pass against PostgreSQL 18.7 locally and run in CI against PostgreSQL 17 |
| Device revocation | `aether_revoke_device` revokes a device key and every certificate bound to it; `aether_certificate_status` reports `revoked` for a revoked device even if a row was changed directly; issuance for a revoked device is refused |
| CA retirement | `aether_retire_ca` stops a CA issuing new certificates (existing ones keep their status); issuance under a retired CA is refused |
| `aether-ca` CLI | New `revoke-device --device <64 hex>` and `retire-ca --key ca.key` (registry feature); `verify --snapshot` for offline checks |
| Local registry stand-in (`tools/registry-mock.py`) | Answers the same RPCs, including the two new ones and the refusal rules |
| Edge functions | None exist yet. None are needed for the current registry |
| End-user sign-in | No backend sign-in yet. When one is added it must use Cumulus ID only, with no Amazon Cognito and no app-local passcode |

## How to run the checks

```bash
cd core && cargo test && cargo clippy --all-targets -- -D warnings
cd core && cargo clippy --features registry --all-targets -- -D warnings   # needs MinGW on PATH on Windows
cd supabase/tests && npm install && npm run test:local   # embedded PostgreSQL, no install needed
cd supabase/tests && AETHER_TEST_DATABASE_URL=postgres://... npm test     # any PostgreSQL you run
```

CI: `.github/workflows/test-supabase.yml` runs the database tests on a PostgreSQL 17 service
container. Runs on `ubuntu-latest` unless the repo sets `CI_RUNNER`. No schedules.

## Changes this session

- Added migration `20261203120000_aether_device_revocation.sql` (revocation and CA retirement).
- Added migration `20261203130000_aether_issue_row_locks.sql`: certificate issuance now takes the CA row
  `FOR SHARE` and reads the device row from its own upsert, so a concurrent revoke or retire cannot slip
  between the check and the insert. Verified by the 13 database tests; two concurrent tests in `registry.test.mjs` hold the revoke or the issuance open and check the other side waits, in both orders (13 database tests pass).
- Database tests: `supabase/tests/registry.test.mjs` now creates `service_role` with `BYPASSRLS`,
  as Supabase does. Before this, every write through the service role was refused by RLS.
- Added `supabase/tests/run-local.mjs` (`npm run test:local`) and `test-supabase.yml`.
- `aether-ca`: `revoke-device` and `retire-ca` commands.
- `core/src/audit.rs`: new keyed chain `audit_append_keyed` / `audit_verify_keyed`. Each link is HMAC-SHA256
  under a key of at least 32 bytes that lives in the vault. The plain `audit_append` chain is unkeyed: anyone who can
  edit the file can rebuild it. Android eidetic and Field still call the unkeyed chain; switching them is an Android change,
  so it is not done here. HMAC checked against RFC 4231 case 1. 5 new tests.
- `aether-ca verify --snapshot <file>`: offline check against a CA-signed revocation snapshot. Fails closed:
  only `not revoked` passes; malformed, untrusted, badly signed or expired snapshots refuse the device. 1 new test.
- `tools/registry-mock.py`: `aether_revoke_device` and `aether_retire_ca`.
- `.gitignore`: `supabase/tests/node_modules/`, `__pycache__/`.
- CI: `test-foundation.yml` and `test-tak.yml` use `runs-on: ${{ vars.CI_RUNNER || 'ubuntu-latest' }}` (standing rule).

## Open items (need William)

See `C:\Users\1\Documents\GitHub\_WILLIAM-6H-QUEUE.md` for the lines that were written for him.

- Apply the migrations to the live Supabase project. Not done: no `supabase db push` without approval.
- Decide whether devices should check revocation during the handshake. Today only `aether-ca verify --online` does.

## 512-bit encryption (3 Dec 2026)

| Item | State |
|---|---|
| `aether-enc-v2` primitive (`core/src/cascade.rs`) | Built and tested: 64-byte master key, HKDF-SHA-512 per-object keys, AES-256-GCM then ChaCha20-Poly1305, fresh nonces, both tags verified. 8 tests (round trip, every bit flip fails, wrong key/context fails, nonce and salt uniqueness) |
| Vault data migration to v2 | Not done. The vault is still XChaCha20-Poly1305 (`AETHERV1`). Plan: migrate on write, with a reader that accepts both versions |
| AETHER Talk, mesh frames, Vault in Android/web | Not done. Android and web UIs are out of scope for this backend build |
| Hybrid X448 + ML-KEM-1024 key agreement | Not started. Needs the X448 and ML-KEM-1024 crates added and reviewed |
| Double ratchet with HKDF-SHA-512 chains | Not started |
| Key directory via Cumulus ID | Not started; needs the Cumulus ID service contract |

Claim wording: "512-bit key material (AES-256-GCM + ChaCha20-Poly1305 cascade, HKDF-SHA-512)". Never "AES-512".
