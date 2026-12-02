# ÆTHER MIL™ architecture

ÆTHER MIL™ keeps units talking, navigating and sharing data when networks are jammed, damaged
or absent. Every device is managed by the customer, every message is end-to-end encrypted, and
every server and gateway belongs to the military organization that runs it. It is the
communications layer of ODIN°™ and has no commercial edition.

## One security core, accredited for the field

All cryptography lives in `core/` (Rust). ÆTHER Mobile MIL™ (Android now, iOS on managed devices
later) is a thin shell that moves opaque byte buffers between transports, the UI and the core.

```
 ┌──────────────── ÆTHER Mobile MIL™ (Kotlin / Compose) ───────────┐
 │  UI ── AetherNode ── PeerLink ── Wi-Fi/LAN · (planned) mesh,    │
 │              │            │        approved radio, gateway      │
 │            Store       framing (u16 length prefix)              │
 │              │            │                                     │
 │  KeyWrapper (Android Keystore AES-GCM, StrongBox / TEE)         │
 └──────────────┼────────────┼─────────────────────────────────────┘
                │  UniFFI    │
 ┌──────────────▼────────────▼──── aether-core (Rust) ─────────────┐
 │  Identity   Handshake/Session (Noise XX)   ChatMessage   Vault  │
 └─────────────────────────────────────────────────────────────────┘
```

## The ten systems: status in this repository

| System | Function (product page) | Status |
|---|---|---|
| ÆTHER Mobile MIL™ | Hardened, organization-controlled Android application | **Built**: app shell, hardening, diagnostics. Organization enrollment and managed-device policy not yet. A browser client (ÆTHER MIL™ Web, `web/`) runs the same core as WebAssembly and reaches nodes through a local frame bridge |
| ÆTHER Talk™ | Encrypted messaging, voice, video, files, push-to-talk, on-device AI | **Partial**: 1:1 encrypted text, Key Drop, burner numbers (text). Groups, PTT, voice/video, files, on-device AI not yet |
| ÆTHER Maps™ | Offline GPS, topographic maps, waypoints, routes | **Partial**: core (`core/src/nav.rs`, `gpx.rs`) has DD/DMS/DDM/UTM/MGRS, Vincenty distance/bearing/projection, area, track stats, elevation profile, simplification, MBTiles tile math, GPX/KML and encrypted position sharing. Android: map with offline MBTiles packs, GPS and compass, track recording service, waypoints, routes, measuring, team positions, GPX/KML files. Not yet tested on a device |
| ÆTHER Field™ | Field reporting and tasking (from HRVST) | **Partial**: core (`core/src/field.rs`) has capture → redaction → sealed packet, protected places kept on the device, and the mission lifecycle, shared over Talk. Android: capture, packets, missions, received items and a verified audit view. Not yet tested on a device |
| ÆTHER eidetic MIL™ | Identity verification for force protection (from eidetic) | **Partial**: core (`core/src/eidetic.rs`, `audit.rs`) has the policy gate (checkpoint, access, personnel recovery, casualty ID only), roster-only 1:N matching, mandatory review by someone other than the searcher, and a hash-chained audit that refuses biometric data. No on-device face model; templates come from an approved capture station. Android desk: enroll, search, result, review and audit. Review by a second person runs across devices: the searcher sends a review request (search, scores, evidence and probe digest; never the probe or a template) to a reviewer's device over the encrypted ÆTHER Talk mesh (`MessageKind::Eidetic`, `AETHER-EIDETIC/1`), the reviewer decides it there through `eidetic_decide`, and the decision comes back and is applied only to the matching pending review, after the core re-checks that the reviewer is not the searcher; every send, receipt, application and refusal is audited. Per-person sign-in on one device is not built yet |
| ÆTHER Radio™ | Interfaces for approved military digital radios | Not started |
| ÆTHER Mesh™ | Authenticated peer-to-peer and multi-hop field networking | **Partial**: authenticated single-hop over Wi-Fi/LAN with mDNS discovery. Multi-hop relay not yet |
| ÆTHER Node™ | Portable relays and ruggedized network appliances | Not started (the Rust core is designed to run on nodes) |
| ÆTHER Mail™ | Internal encrypted email on organization domains | Not started |
| ÆTHER Vault™ | Encrypted local storage and digital identity | **Built**: AES-256-GCM-SIV vault (HKDF-SHA512 keys; legacy XChaCha20-Poly1305 vaults migrate on write), hardware-wrapped key, device identity |
| ÆTHER Command™ | Central device administration and communications management | Not started |
| ÆTHER Cloud™ | Sync via Cumulus://Cloud MIL™ in government regions or air-gapped | Not started |

## Protocol (v3, the 512 suite; v2 and v1 fallbacks)

| Layer | Choice | Why |
|---|---|---|
| Identity | X25519 static key per device | Same key authenticates Noise sessions |
| Session (v3, default) | `Noise_XXpsk3_25519_AESGCM_SHA512`, prologue `AETHER/3`, plus ML-KEM-1024 (FIPS 203, NIST category 5) as `psk3` | AES-256-GCM transport encryption; SHA-512 transcript hashing and HKDF-SHA512 (HMAC-SHA512) key derivation; transport keys depend on both the X25519 exchanges and an ML-KEM-1024 secret, so recorded traffic stays safe unless X25519 *and* ML-KEM-1024 are both broken |
| Session (v2, fallback) | `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s`, prologue `AETHER/2`, plus ML-KEM-768 | For peers that predate v3 |
| Session (v1, fallback) | `Noise_XX_25519_ChaChaPoly_BLAKE2s`, prologue `AETHER/1` | For peers that predate v2 |
| Device certificates | Ed25519 CA signs `serial ‖ device key ‖ profile ‖ validity ‖ label` (`core/src/devicecert.rs`, `aether-ca` CLI) | Organization-issued trust in device keys; cfssl-style profiles (node 1 y, relay 1 y, operator 90 d) and serials for revocation |
| Framing | `len:u16be ‖ bytes` | Matches Noise's 65 535-byte message limit |
| Envelope | `version:u8 ‖ kind:u8 ‖ sent_at_ms:u64be ‖ utf8 body` | Versioned; kinds Text / Receipt / Ping / KeyDrop / Burn |
| Burner numbers | One X25519 identity per number; number = 10 digits from `SHA-256("AETHER-NUMBER-v1" ‖ key)` | Self-authenticating; the dialer checks the responder's key after message 2 and hangs up before revealing itself. See [BURNER_NUMBERS.md](BURNER_NUMBERS.md) |
| Key Drop | body `AETHER-DROP/1 ⏎ codename ⏎ name ⏎ key hex ⏎ addr,addr` | Validated in Rust (`core/src/keydrop.rs`); sent only inside a session, so it inherits the session's confidentiality and authenticity |
| Verification | 60-digit safety number from both keys (iterated SHA-512, domain `AETHER-SAFETY-NUMBER-v2/SHA-512`); `safety_number_matches` / `fingerprint_matches` also accept the older iterated-SHA-256 values | Out-of-band MITM detection. A peer still on an older client shows the v1 number; the two only match when both run the same version |

Handshake v3: `→ e (+ML-KEM-1024 encapsulation key, 1568 bytes, fresh per session)`,
`← e, ee, s, es (+ML-KEM-1024 ciphertext, 1568 bytes, display name)`, `→ s, se, psk (+display name)`.
It is v2 with every primitive raised; all primitives come from audited crates (`snow` with its
AES-GCM and SHA-512 resolvers, `ml-kem` `MlKem1024`), nothing is hand-rolled.

Handshake v2: `→ e (+ML-KEM-768 encapsulation key, fresh per session)`,
`← e, ee, s, es (+ML-KEM ciphertext, display name)`, `→ s, se, psk (+display name)`, where the
`psk` is the ML-KEM shared secret. In a psk handshake Noise keys the cipher from `e`, so the
encapsulation key in message 1 is already AEAD-protected and bound to the transcript.
Handshake v1 is the same without the ML-KEM payloads and the psk.
Display names are sent only after the peer's static key is authenticated and encrypted.

**Version negotiation and downgrade protection.** A responder reads the version from the length of
message 1 (32 bytes = v1, 1232 = v2, 1616 = v3) and answers in kind; `Handshake::responder_min`
refuses any dialer below a floor before answering. A dialer tries v3 first and walks down only
through `next_fallback_version(failed, peer_floor)`, which never returns a version below the
highest one that contact has completed with us. Clients remember that version on the contact
(Android `handshakeVersion`, web `v`; a legacy `pq` flag counts as v2) and `downgrade_refused`
rejects a lower session with that key in either direction: a dialer hangs up after message 2,
before revealing itself; a responder drops the finished session. A v3 node and a v2-only node
therefore meet at v2 only when the v3 node has never completed v3 with that key. The distinct
protocol names, prologues and message-1 lengths stop a transcript of one version from being
accepted as another; a v3 message 1 cut to v2 length fails authentication.

**Device certificates.** `aether-ca init --key ca.key` creates an organization CA (keep the key
offline); `aether-ca sign --key ca.key --device <key hex> --label NAME [--profile node|relay|operator]
[--expiry 8760h]` issues a certificate as JSON; `aether-ca verify` checks one. The core exports
`verify_device_certificate` to Android and the browser. The registry of CAs and issued serials
lives in `aether.certificate_authorities` / `aether.device_certificates`
(`supabase/migrations/20261108120000_aether_device_certificates.sql`, applied 2026-11-08 with the base `aether` schema).
Built with `--features registry`, `aether-ca` keeps that registry current: `init --register` and
`register-ca` record a CA, `sign --register` records the certificate and enrols the device in
`aether.devices`, `revoke` and `status` manage serials, and `verify --online` also fails on a
revoked serial. It calls service-role-only RPC functions in `public`
(`supabase/migrations/20261108130000_aether_registry_functions.sql`, applied 2026-11-08; the `aether` schema itself is
not exposed to the API) and reads the key from `AETHER_SUPABASE_SERVICE_KEY`.

**Certificates in the handshake.** The encrypted payloads of messages 2 and 3 carry a hello
(`core/src/hello.rs`): `0x00 "AH1"` ‖ name_len u8 ‖ name ‖ cert_len u16 BE ‖ certificate. A
payload without the magic is a bare name from an older client and decodes with no certificate.
`check_peer_certificate` checks the certificate against the trusted CA keys and the key the
handshake authenticated, so a certificate replayed by another device is `Invalid`; the result is
`Absent`, `Valid`, `Untrusted` or `Invalid`. With "require" on, the dialer checks before sending
message 3 (its identity is never revealed to a refused peer) and the responder drops the link
after message 3. Burner sessions never send a certificate and aren't subject to "require".
Revocation is checked by `aether-ca verify --online`, not yet by devices during the handshake.

**Offline revocation snapshots.** `aether-ca snapshot` writes a raw `AETHER-CRL/1` file signed by the CA Ed25519 key with `verify_strict`. `revocation_status` answers whether a 16-byte serial is in that file. It does not replace `verify_device_certificate`. Devices do not load the file. A later switch would verify the certificate first and refuse every snapshot status other than not-revoked. The snapshot is not a FIPS validation and not an accreditation.

## Storage (ÆTHER Vault™)

`Vault` is an append-only file: `MAGIC ‖ vault_id ‖ key-check ‖ records`, each record sealed
with AAD `vault_id ‖ index`, so records can't be moved between vaults or reordered. A torn final
write is truncated on open; any other corruption is an error.

- Format v2 (`AETHERV2`, all new vaults): AES-256-GCM-SIV with 96-bit random nonces, under a
  record key derived as HKDF-SHA512(salt = vault_id, ikm = vault key, info =
  `AETHER-VAULT-v2 AES-256-GCM-SIV record key`). GCM-SIV stays safe even if a nonce repeats.
- Format v1 (`AETHERV1`, legacy): XChaCha20-Poly1305 under the raw key. It still opens and
  reads; the first write (or `Vault::migrate`) re-seals every record as v2 into a temporary file
  and atomically renames it over the old one.

Known-answer tests pin RFC 8452 (AES-256-GCM-SIV), RFC 4231 (HMAC-SHA512 via HKDF-Extract),
FIPS 180-4 (SHA-512), a deterministic ML-KEM-1024 vector, the vault key schedule and the
fingerprint outputs.

The vault key is 32 random bytes, wrapped by a non-exportable Android Keystore AES-256-GCM key
and stored in `noBackupFilesDir`. Two vaults exist: `identity.vault` and `messages.vault`.

## Gaps against the product page (deliberate, for this first build)

- **Organization-controlled identity.** Users create their own key today. The CA and device
  certificates now exist (`aether-ca`) and are exchanged and optionally required in the
  handshake, but certificates are pasted in by hand and devices don't check revocation live; an
  enrollment flow tied to Cumulus://ID MIL™ is next.
- **Trust on first use.** A new peer is accepted and shown unverified until safety numbers are
  compared, or until its key is pinned from a Key Drop (a drop is as trustworthy as the teammate
  who sent it; dialing a pinned contact rejects any other key). With organization-signed keys this becomes automatic; key-change warnings come first.
- **Interactive sessions only.** Offline delivery when connectivity returns needs asynchronous
  sessions (prekeys + Double Ratchet, or MLS for groups and PTT channels).
- **Single hop.** Multi-hop relay over ÆTHER Mesh™ and approved radios are not built yet.
- **Truncation.** An attacker with file access can drop the newest vault records (not forge or
  reorder them). A monotonic counter in the Keystore would close this.
- **Mission records.** Tamper-evident chain of custody on Firmament Network MIL™ is not integrated.
- **Accreditation.** Not yet independently evaluated; the cryptography does not run in a
  FIPS 140-3 validated module. Each deployment requires independent evaluation, accreditation
  and operational testing with the customer before operational use.

ÆTHER MIL™ has no connection to commercial data monetization, advertising or public AI inference.
