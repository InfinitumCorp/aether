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
| ÆTHER Talk™ | Encrypted messaging, voice, video, files, push-to-talk, on-device AI | **Partial**: 1:1 encrypted text, Key Drop, burner numbers (text). Core also has end-to-end message format `aether-msg-v2` (hybrid X448 + ML-KEM-1024, signed), a double ratchet and group epoch keys, with tests; not yet used by the Android or web clients. Groups, PTT, voice/video, files, on-device AI not yet |
| ÆTHER Maps™ | Offline GPS, topographic maps, waypoints, routes | **Partial**: core (`core/src/nav.rs`, `gpx.rs`) has DD/DMS/DDM/UTM/MGRS, Vincenty distance/bearing/projection, area, track stats, elevation profile, simplification, MBTiles tile math, GPX/KML and encrypted position sharing. Android: map with offline MBTiles packs, GPS and compass, track recording service, waypoints, routes, measuring, team positions, GPX/KML files. Not yet tested on a device |
| ÆTHER Field™ | Field reporting and tasking (from HRVST) | **Partial**: core (`core/src/field.rs`) has capture → redaction → sealed packet, protected places kept on the device, and the mission lifecycle, shared over Talk. Android: capture, packets, missions, received items and a verified audit view. Not yet tested on a device |
| ÆTHER eidetic MIL™ | Identity verification for force protection (from eidetic) | **Partial**: core (`core/src/eidetic.rs`, `audit.rs`) has the policy gate (checkpoint, access, personnel recovery, casualty ID only), roster-only 1:N matching, mandatory review by someone other than the searcher, and a hash-chained audit that refuses biometric data. No on-device face model; templates come from an approved capture station. Android desk: enroll, search, result, review and audit. Review by a second person needs a second device or per-person sign-in (not built yet) |
| ÆTHER Radio™ | Interfaces for approved military digital radios | Not started |
| ÆTHER Mesh™ | Authenticated peer-to-peer and multi-hop field networking | **Partial**: authenticated single-hop over Wi-Fi/LAN with mDNS discovery. Multi-hop relay not yet |
| ÆTHER Node™ | Portable relays and ruggedized network appliances | Not started (the Rust core is designed to run on nodes) |
| ÆTHER Mail™ | Internal encrypted email on organization domains | **Core only**: `aether-mail-v1` fan-out in `core/src/mail.rs` (one message key, wrapped to each device). No organization mail product and no client |
| ÆTHER Vault™ | Encrypted local storage and digital identity | **Built**: XChaCha20-Poly1305 vault (v1, used by Android), hardware-wrapped key, device identity. **Core v2** (`core/src/vault_v2.rs`): records sealed with the `aether-enc-v2` cascade, with a migration that copies v1 into v2 and keeps the source, and `rekey` to move a vault to a new 512-bit master key (verify before replace; wrong old key leaves the file unchanged) |
| ÆTHER Command™ | Central device administration and communications management | Not started |
| ÆTHER Cloud™ | Sync via Cumulus://Cloud MIL™ in government regions or air-gapped | Not started |

## Protocol (v2, hybrid post-quantum; v1 fallback)

| Layer | Choice | Why |
|---|---|---|
| Identity | X25519 static key per device | Same key authenticates Noise sessions |
| Session (v2, default) | `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s`, prologue `AETHER/2`, plus ML-KEM-768 (FIPS 203) | Everything v1 gives, and transport keys also depend on an ML-KEM secret: recorded traffic stays safe unless X25519 *and* ML-KEM-768 are both broken |
| Session (v1, fallback) | `Noise_XX_25519_ChaChaPoly_BLAKE2s`, prologue `AETHER/1` | For peers that predate v2 |
| Device certificates | Ed25519 CA signs `serial ‖ device key ‖ profile ‖ validity ‖ label` (`core/src/devicecert.rs`, `aether-ca` CLI) | Organization-issued trust in device keys; cfssl-style profiles (node 1 y, relay 1 y, operator 90 d) and serials for revocation |
| Framing | `len:u16be ‖ bytes` | Matches Noise's 65 535-byte message limit |
| Envelope | `version:u8 ‖ kind:u8 ‖ sent_at_ms:u64be ‖ utf8 body` | Versioned; kinds Text / Receipt / Ping / KeyDrop / Burn |
| Burner numbers | One X25519 identity per number; number = 10 digits from `SHA-256("AETHER-NUMBER-v1" ‖ key)` | Self-authenticating; the dialer checks the responder's key after message 2 and hangs up before revealing itself. See [BURNER_NUMBERS.md](BURNER_NUMBERS.md) |
| Key Drop | body `AETHER-DROP/1 ⏎ codename ⏎ name ⏎ key hex ⏎ addr,addr` | Validated in Rust (`core/src/keydrop.rs`); sent only inside a session, so it inherits the session's confidentiality and authenticity |
| Verification | 60-digit safety number from both keys (iterated SHA-256) | Out-of-band MITM detection |

Handshake v2: `→ e (+ML-KEM-768 encapsulation key, fresh per session)`,
`← e, ee, s, es (+ML-KEM ciphertext, display name)`, `→ s, se, psk (+display name)`, where the
`psk` is the ML-KEM shared secret. In a psk handshake Noise keys the cipher from `e`, so the
encapsulation key in message 1 is already AEAD-protected and bound to the transcript.
Handshake v1 is the same without the ML-KEM payloads and the psk.
Display names are sent only after the peer's static key is authenticated and encrypted.

**Version negotiation and downgrade protection.** A responder reads the version from the length of
message 1 (32 bytes = v1, 1232 = v2) and answers in kind. A dialer tries v2 first and retries with
v1 only if the v2 handshake fails. Once a contact has completed v2, clients remember it
(`pq` on the contact) and refuse v1 with that key in either direction: a dialer hangs up after
message 2, before revealing itself; a responder drops the finished session. The distinct protocol
name and prologue stop a v1 transcript from being accepted as v2.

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

## Encryption format `aether-enc-v2` (512-bit key material)

There is no standard "AES-512" cipher, and this product does not claim one. The format is
**512-bit key material (AES-256-GCM + ChaCha20-Poly1305 cascade, HKDF-SHA-512)**, implemented in
`core/src/cascade.rs` from audited RustCrypto crates only:

- A 64-byte master key per user, organization or unit, from the platform key store (never in git).
- Each object gets a random 32-byte salt; two independent 256-bit keys are derived from the master with
  HKDF-SHA-512, each with a distinct label (layer, purpose and context), so keys never repeat across
  objects, purposes or units.
- Inner layer AES-256-GCM, outer layer ChaCha20-Poly1305, each with a fresh random 96-bit nonce.
- Blob: `0x02 ‖ salt[32] ‖ nonce_aes[12] ‖ nonce_chacha[12] ‖ ciphertext`. The header and caller AAD
  are authenticated by both layers; both tags must verify before any plaintext is returned.
- Tests cover round trip, every single-bit flip failing, wrong key, wrong purpose/context/AAD, and
  nonce and salt uniqueness.

Status (3 Dec 2026):

| Component | Module | State |
|---|---|---|
| Cascade primitive | `core/src/cascade.rs` | Built, tested (round trip, every bit flip, wrong key/context, nonce and salt uniqueness) |
| Vault v2 | `core/src/vault_v2.rs` | Built, tested (round trip, bit flips, reorder, torn tail, wrong key, v1 refused, migration with verification) |
| Hybrid key agreement | `core/src/hybrid.rs` | X448 + ML-KEM-1024, combined with HKDF-SHA-512 over a transcript binding. Tested |
| Classical fallbacks | `core/src/classical.rs` | X448-only (platform without ML-KEM) and X25519 (platform without X448), each with its own HKDF-SHA-512 label and transcript binding. Tested: round trip, wrong recipient, low-order peer refused, suite domain separation. Not yet wired into the message format: a suite field must be negotiated so a PQ-capable peer is never downgraded (see open items) |
| Message format `aether-msg-v2` | `core/src/msg.rs` | Hybrid capsule, cascade body, Ed25519 signature by sender. Tested (wrong recipient, wrong sender, tampering, AAD binding, no plaintext in stored bytes) |
| Double ratchet | `core/src/ratchet.rs` | HKDF-SHA-512 chains, X448 DH ratchet, skipped keys up to 100, rollback on failed decrypt. Tested |
| Group epochs | `core/src/group.rs` | HKDF-SHA-512 epoch keys. `rotate` starts the next epoch (number plus one, fresh root), sealed only to the remaining members after a membership change or a lost device; refuses an empty membership and epoch overflow. Tested. No transport or backend revoke hook calls it yet |
| Key directory | `supabase/migrations/20261203150000_aether_key_directory.sql`, fingerprint check in `20261203170000`, signing key in `20261203190000` | Public keys only, RLS on, service-role RPCs. A bundle fingerprint is SHA-512("AETHER-BUNDLE-v2" ‖ X448 ‖ ML-KEM-1024 ‖ Ed25519). The two-key formula in `20261203170000` is superseded. Database tests pass locally |
| Message relay | `supabase/migrations/20261203160000_aether_message_relay.sql`, quotas in `20261203180000` | Ciphertext-only mailbox keyed by bundle fingerprint: no plaintext column, fetch does not acknowledge, ack only for the owner, 256 KiB per envelope, 14-day expiry. Posts are serialized per mailbox with a transaction advisory lock, so the caps hold under concurrency. Caps: 1000 pending per mailbox and 200 pending from one sender in one mailbox (a routing hint, so a brake on flooding, not a defence against a forged sender). Service role only; recipient authentication (Cumulus ID) is not built yet |
| Android and web clients | vault format moved to inf512-v1 | Vault files are `AETHERV2` (64-byte master, AES-256-GCM). The live session is still the Noise handshake. `aether-msg-v2`, the double ratchet, and group epochs are tested in the core and are not what the clients send |

Honest scope: the claim is "512-bit key material (AES-256-GCM + ChaCha20-Poly1305 cascade, HKDF-SHA-512)".
Nothing here is "AES-512" and nothing has been independently reviewed or validated (FIPS or otherwise).

Open items: wire the classical fallbacks into the message format with a negotiated suite field; Cumulus ID binding for the key directory subject;
device-side revocation checks in the handshake, the ratchet, and the group path. The vault format itself is already v2 (below).

Status note (13 Dec 2026): a host archive is built by `packaging/package-release.sh`. See [RELEASE.md](RELEASE.md). TAK support is still the lab classifier in `core/src/tak.rs`: no socket, no allowlist, no claim that an ATAK or iTAK build is compatible.

## Storage (ÆTHER Vault™)

`Vault` is an append-only file: `AETHERV2 ‖ vault_id ‖ key-check ‖ records`. Each record is an
inf512-v1 AES-256-GCM envelope under a 64-byte master, bound to `vault_id` and the record index,
so records can't be moved between vaults or reordered. A torn final write is truncated on open;
any other corruption is an error. A file that still starts with `AETHERV1` (XChaCha20-Poly1305,
32-byte key) is migrated in place on open. The claim is "512-bit key material", not "AES-512".
Details and the limits of that claim are in [SECURITY-ENCRYPTION.md](../SECURITY-ENCRYPTION.md).

On Android the 64-byte data key is wrapped by a non-exportable Android Keystore AES-256-GCM key
(StrongBox when present, TEE otherwise) and stored in `noBackupFilesDir`. Vault files include
`identity.vault` and `messages.vault`.

## Gaps against the product page (deliberate, for this first build)

- **Organization-controlled identity.** Users create their own key today. The CA and device
  certificates now exist (`aether-ca`) and are exchanged and optionally required in the
  handshake, but certificates are pasted in by hand and devices don't check revocation live; an
  enrollment flow tied to Cumulus://ID MIL™ is next.
- **Trust on first use.** A new peer is accepted and shown unverified until safety numbers are
  compared, or until its key is pinned from a Key Drop (a drop is as trustworthy as the teammate
  who sent it; dialing a pinned contact rejects any other key). With organization-signed keys this becomes automatic; key-change warnings come first.
- **Live sessions are still interactive.** A device-local outbox (`core/src/outbox.rs`) holds text
  until the peer ACKs it or the TTL passes. The core also has a double ratchet and group epochs.
  Android and the browser still send on a live Noise session. Prekeys and MLS are not on the wire.
- **Single hop.** Multi-hop relay over ÆTHER Mesh™ and approved radios are not built yet.
- **Truncation.** An attacker with file access can drop the newest vault records (not forge or
  reorder them). A monotonic counter in the Keystore would close this.
- **Mission records.** Tamper-evident chain of custody on Firmament Network MIL™ is not integrated.
- **Accreditation.** Not yet independently evaluated; the cryptography does not run in a
  FIPS 140-3 validated module. Each deployment requires independent evaluation, accreditation
  and operational testing with the customer before operational use.

ÆTHER MIL™ has no connection to commercial data monetization, advertising or public AI inference.
