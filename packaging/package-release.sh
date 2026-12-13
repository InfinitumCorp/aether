#!/bin/sh
# Build a host release archive of ÆTHER MIL.
# The archive contains aether-ca, the browser client, migrations, and docs.
# It does not contain private keys, a signing keystore, or a TAK client.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"

# Identity, certificate, and empty revocation snapshot. Keys stay in a temp directory.
smoke() {
  bin=$1
  tmp=$(mktemp -d)
  # shellcheck disable=SC2064
  trap 'rm -rf "$tmp"' EXIT INT TERM
  id_json=$("$bin" identity --out "$tmp/device.key")
  secret=$(cat "$tmp/device.key")
  mode=$(stat -c %a "$tmp/device.key")
  if [ "$mode" != "600" ]; then
    echo "package-release: device key mode is $mode, expected 600" >&2
    exit 1
  fi
  if printf '%s' "$id_json" | grep -q -F "$secret"; then
    echo "package-release: identity stdout contained the secret" >&2
    exit 1
  fi
  pub=$(printf '%s' "$id_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["device_public_key"])')
  ca_json=$("$bin" init --key "$tmp/ca.key")
  ca_mode=$(stat -c %a "$tmp/ca.key")
  if [ "$ca_mode" != "600" ]; then
    echo "package-release: CA key mode is $ca_mode, expected 600" >&2
    exit 1
  fi
  ca=$(printf '%s' "$ca_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ca_public_key"])')
  cert_json=$("$bin" sign --key "$tmp/ca.key" --device "$pub" --label LAB --expiry 1h)
  cert=$(printf '%s' "$cert_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["cert"])')
  "$bin" verify --ca "$ca" --device "$pub" --cert "$cert" >/dev/null
  : > "$tmp/serials.txt"
  "$bin" snapshot --key "$tmp/ca.key" --serials "$tmp/serials.txt" --issued-at 1000 --expires-at 9000000000000 --out "$tmp/snap.bin" >/dev/null
  "$bin" verify --ca "$ca" --device "$pub" --cert "$cert" --snapshot "$tmp/snap.bin" >/dev/null
  rm -rf "$tmp"
  trap - EXIT INT TERM
}

VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' core/Cargo.toml | head -n 1)
if [ -z "$VERSION" ]; then
  echo "package-release: could not read the core version" >&2
  exit 1
fi

TARGET=$(rustc -vV | awk '/^host:/ { print $2 }')
NAME="aether-mil-${VERSION}-${TARGET}"
DIST="$ROOT/dist"
STAGE="$DIST/$NAME"

rm -rf "$STAGE"
mkdir -p "$STAGE/bin" "$STAGE/docs" "$STAGE/web/bridge" "$STAGE/web/app" "$STAGE/supabase/migrations"

echo "package-release: building aether-ca ${VERSION} for ${TARGET}"
cargo build --release --manifest-path core/Cargo.toml --bin aether-ca
cp core/target/release/aether-ca "$STAGE/bin/aether-ca"
chmod 755 "$STAGE/bin/aether-ca"

cp packaging/aether-web.sh "$STAGE/bin/aether-web.sh"
chmod 755 "$STAGE/bin/aether-web.sh"

cp README.md RELEASE-NOTES.md SECURITY-ENCRYPTION.md THIRD_PARTY_NOTICES.md "$STAGE/"
cp docs/ARCHITECTURE.md docs/BURNER_NUMBERS.md docs/RELEASE.md docs/REUSE.md "$STAGE/docs/"
cp web/bridge/bridge.mjs web/bridge/package.json web/bridge/package-lock.json "$STAGE/web/bridge/"
cp -a web/app/. "$STAGE/web/app/"
find "$STAGE/web/app" -name '.gitignore' -delete
cp supabase/migrations/*.sql "$STAGE/supabase/migrations/"

node -e '
const p = require("./web/bridge/package.json");
const lock = require("./web/bridge/package-lock.json");
const ws = lock.packages && lock.packages["node_modules/ws"];
if (!ws || ws.license !== "MIT") {
  console.error("package-release: web/bridge ws must stay MIT");
  process.exit(1);
}
if (p.dependencies.ws !== "8.23.0") {
  console.error("package-release: expected ws 8.23.0, found " + p.dependencies.ws);
  process.exit(1);
}
'

smoke "$STAGE/bin/aether-ca"

if grep -R -n -E 'sb_secret_[A-Za-z0-9]|BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY' "$STAGE" >/dev/null; then
  echo "package-release: refusing to pack a file that looks like a secret" >&2
  exit 1
fi

BUILT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
cat > "$STAGE/PACKAGE.txt" <<EOF
ÆTHER MIL ${VERSION}
Host: ${TARGET}
Built: ${BUILT}

This archive is a lab and field-preparation build of the communications core.
It is not an accredited release and not a FIPS 140-3 validated module.
It is not a TAK, ATAK, or iTAK client. The repository's TAK code classifies
fixture bytes. It does not open a socket and it does not send Cursor on Target.

Contents:
  bin/aether-ca      certificate authority and device-key tool
  bin/aether-web.sh  local browser client and loopback bridge
  web/               browser files (the bridge needs Node and npm ci)
  supabase/migrations
                     schema for an organization-run registry (not applied here)
  docs/              architecture, release steps, and licence reuse

Verify from this directory:
  sha256sum -c SHA256SUMS

No private keys, service-role keys, or Android signing keystores are in this archive.
The copy of aether-ca in bin/ passed an identity, sign, verify, and snapshot smoke
test on the build machine before this archive was packed. That smoke test used a
temporary directory and did not leave a key in this archive.
EOF

(
  cd "$STAGE"
  find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
  sha256sum -c SHA256SUMS
)

mkdir -p "$DIST"
tar -C "$DIST" -czf "$DIST/${NAME}.tar.gz" "$NAME"
sha256sum "$DIST/${NAME}.tar.gz" > "$DIST/${NAME}.tar.gz.sha256"
echo "package-release: $DIST/${NAME}.tar.gz"
cat "$DIST/${NAME}.tar.gz.sha256"
