#!/bin/sh
# Start the local ÆTHER browser client and its loopback bridge.
# The bridge listens on 127.0.0.1 only and dials private addresses only.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
BRIDGE_PORT=${AETHER_BRIDGE_PORT:-7340}
WEB_PORT=${AETHER_WEB_PORT:-8737}

cd "$ROOT/web/bridge"
if [ ! -d node_modules/ws ]; then
  npm ci --omit=dev
fi

echo "Bridge  ws://127.0.0.1:${BRIDGE_PORT}"
echo "Page    http://127.0.0.1:${WEB_PORT}"

node "$ROOT/web/bridge/bridge.mjs" &
bridge_pid=$!
trap 'kill "$bridge_pid" 2>/dev/null || true' EXIT INT TERM
python3 -m http.server "$WEB_PORT" --directory "$ROOT/web/app"
