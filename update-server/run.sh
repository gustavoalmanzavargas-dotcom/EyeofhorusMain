#!/bin/sh
# One-click-ish local run (no Docker): generates an admin token if unset,
# keeps state in ./data, prints the public key to pin in the console.
set -eu
cd "$(dirname "$0")"
command -v node >/dev/null || { echo "Node >= 18 required"; exit 1; }
if [ -z "${UPDATE_ADMIN_TOKEN:-}" ]; then
  if [ -f data/admin-token ]; then
    UPDATE_ADMIN_TOKEN=$(cat data/admin-token)
  else
    mkdir -p data
    UPDATE_ADMIN_TOKEN=$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")
    printf '%s' "$UPDATE_ADMIN_TOKEN" > data/admin-token
    chmod 600 data/admin-token
    echo "Generated admin token -> data/admin-token (keep secret)"
  fi
  export UPDATE_ADMIN_TOKEN
fi
export PORT="${PORT:-8919}" UPDATE_DATA_DIR="${UPDATE_DATA_DIR:-$PWD/data}"
echo "Admin UI: http://127.0.0.1:$PORT/admin"
exec node server.mjs
