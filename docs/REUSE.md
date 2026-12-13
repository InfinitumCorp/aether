# Reuse record

ÆTHER MIL reuses open-source components only under Apache-2.0, MIT, BSD, or a
licence already listed below as compatible. GPL and AGPL code is not vendored
and is not added as a dependency. `deny.toml` is the check: `cargo deny check
licenses` on `core/Cargo.toml` and `web/wasm/Cargo.toml`. The package workflow
runs that check before it builds the archive.

Checked for the 0.2.0 package (13 Dec 2026). Component versions and the notice
text that has to travel with a binary are in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

## Compatible licences the gate allows

| Licence | Why it is on the list |
|---|---|
| Apache-2.0, MIT | Direct dependencies (RustCrypto, snow, thiserror, quick-xml, zip, ureq, ws) |
| BSD-2-Clause, BSD-3-Clause | dalek crates (X25519, Ed25519). cfssl was a design reference only; no cfssl code is copied |
| ISC, Zlib, Unicode-3.0, Unicode-DFS-2016, CC0-1.0, BSL-1.0 | Transitive crates that use these permissive terms |
| MPL-2.0 | UniFFI, used unmodified to generate Kotlin bindings. File-level copyleft. Already in the 2026-11-08 notices. No MPL source is copied into this tree |
| CDLA-Permissive-2.0 | webpki-roots, pulled in only by the optional `registry` feature of `aether-ca` |

A crate whose licence is `Apache-2.0 OR MIT` is used under MIT, which is one of the allowed choices.

## Not code in this archive

| Item | Licence | Treatment |
|---|---|---|
| v2fly `geoip.dat` | CC-BY-SA-4.0 | Fetched on demand by `fetch-geo` into gitignored `data/geo/`. Not in the release archive. Loyalsoldier and sing-box lists are GPL-3 and are not used |
| `core/tests/fixtures/geoip.dat` and `geosite.dat` | test stubs, about 100 bytes each | Unit-test fixtures. Not the v2fly datasets. Not copied into the release archive |
| inf512-v1 vectors and notes under `core/third_party/inf512-v1/` | Infinitum Corporation, same product | Byte-identical reference from InfinitumCorp/infinitum-crypto. Not a third-party licence |

## Refused

- ATAK / AndroidTacticalAssaultKit-CIV is not vendored. Its third-party notice includes GPL and LGPL components. TAK support in this repository is a structural classifier for synthetic fixtures (`core/src/tak.rs`), with an empty production allowlist and no socket.
- No advertising SDK. The open AdMob pull request is not part of this release.
