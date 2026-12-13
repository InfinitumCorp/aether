# ÆTHER MIL release

Version **0.2.0** (13 Dec 2026) is a lab and field-preparation build. It is the
communications core: secure text over a live session, device certificates, an
encrypted vault, and a browser client of that same core. It is not an accredited
system and not a FIPS 140-3 validated module. It does not collect signals.

## What you can download

The `package` workflow on a pull request or on `main` uploads one Linux archive:

`aether-mil-0.2.0-<host>.tar.gz`

with a sibling `.sha256` file. Check the checksum, unpack, then check every file:

```bash
sha256sum -c aether-mil-0.2.0-x86_64-unknown-linux-gnu.tar.gz.sha256
tar -xzf aether-mil-0.2.0-x86_64-unknown-linux-gnu.tar.gz
cd aether-mil-0.2.0-x86_64-unknown-linux-gnu
sha256sum -c SHA256SUMS
```

Build the same archive locally (Rust 1.100.1, pinned by `rust-toolchain.toml`):

```bash
packaging/package-release.sh
```

The script builds `aether-ca`, runs an identity / sign / verify / snapshot smoke
test in a temporary directory, and refuses to pack a file that looks like a
private key or a Supabase service key.

## What is in the archive

| Path | Use |
|---|---|
| `bin/aether-ca` | Organization CA and a device key file |
| `bin/aether-web.sh` | Browser client plus the loopback bridge |
| `web/` | The page and the bridge sources |
| `supabase/migrations/` | Registry, key directory, and ciphertext relay. Not applied by this package |
| `docs/` | Architecture, burner numbers, this file, licence reuse |

Android is not in the archive. The signed field application is built from this
repository with the toolchain in the README, and only after an organization
keystore exists. `assembleRelease` is unsigned until `android/keystore.properties`
is present on the build machine. That file is gitignored. It is never put in the
archive.

```properties
storeFile=/path/to/aether-release.jks
storePassword=
keyAlias=aether
keyPassword=
```

## Using the CA

```bash
bin/aether-ca identity --out device.key
bin/aether-ca init --key ca.key
bin/aether-ca sign --key ca.key --device <public key hex from identity> --label NAME
bin/aether-ca verify --ca <ca public key hex> --device <public key hex> --cert <cert hex>
```

`identity` and `init` write 64 hex characters, mode `0600`, and print the public
key only. `device.key` is the secret. The value after `--device` is the public key
from the identity JSON, not the contents of `device.key`. Keep `ca.key` offline.
Registry commands (`--register`, `revoke`, `retire-ca`) need
`AETHER_SUPABASE_SERVICE_KEY` in the environment. Do not put that key in a file
in git or in this archive.

## Using the browser

```bash
bin/aether-web.sh
```

The page is `http://127.0.0.1:8737`. The bridge is `ws://127.0.0.1:7340`. The
bridge accepts loopback pages only unless `AETHER_ORIGINS` names another origin,
and it dials only private-network or loopback addresses. It forwards ciphertext.
It does not see plaintext.

## What this release does not do

- No voice, video, push-to-talk, or file transfer.
- No multi-hop mesh and no approved-radio interface.
- No TAK server connection, no ATAK or iTAK embedding, and no claim that a TAK
  client version is compatible. `core/src/tak.rs` classifies fixture bytes and
  rejects position-bearing XML. There is no send function.
- No live revocation check inside the handshake. `verify --snapshot` and
  `verify --online` are operator commands.
- The Android and browser session is still the Noise handshake. `aether-msg-v2`,
  the double ratchet, and group epochs are in the core and covered by tests.
  They are not what the clients send today.
- Migrations are not applied to a live database by this package.
