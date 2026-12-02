# ÆTHER progress (branch feat/aether-maps)

Timestamps are Europe/Moscow (UTC+3). MIL layer is out of scope (William, 2 Dec 2026): untouched.

## Done
- 512 suite (v3): Noise_XXpsk3_25519_AESGCM_SHA512 + ML-KEM-1024, protected negotiation, vault v2
  (AES-256-GCM-SIV, HKDF-SHA512), SHA-512 fingerprints. Core, WASM and Android wired.
- Web durable offline queue for direct chats.
- 2026-12-03 00:30: Web "Sign in with Cumulus ID" (OIDC code + PKCE, "Create a Cumulus ID", Russia
  mirror, ID-token verification, no local password). Web tests pass (`node --test web/test/`).
  Android already has cid/CumulusId.kt.

- 2026-12-03 (MSK): merged origin/main (geo routing, TAK, revocation, outbox) and
  origin/feat/aether-outbox-ack-ttl (items stay until ACK or TTL). Conflicts resolved keeping v3/vault v2/Talk/voice.

## Test gate (latest)
- After both merges: core `cargo test` 137 passed; wasm release build + wasm-bindgen ok; web node tests pass;
  Android assembleDebug + testDebugUnitTest + lintDebug pass; APK installed on device, launches, no FATAL EXCEPTION.
- core: `cargo test` 114 + 3 passed.
- web/wasm: `cargo build --release --target wasm32-unknown-unknown` ok.
- Android: see the entry below once the run finishes.

## Resume here
1. Record Android gate result (assembleDebug, testDebugUnitTest, lint, device launch + logcat).
2. Remaining FabriC gaps: read/delivery receipts check in Android and web, voice/video calls,
   attachments polish, bots / on-device AI.
3. Review remaining origin feat branches (unified-app-shell and conjure-mentions touch MIL / Conjure; check scope before merging).
4. Hybrid Ed25519 + ML-DSA-87 device certificates (old certs must still verify).
