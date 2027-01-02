#!/bin/sh
# Restore an Cyverax Horus Shield PostgreSQL backup made by backup-postgres.sh.
#
# Usage:
#   DATABASE_URL=postgres://eyeofhorus:secret@db-host:5432/eyeofhorus \
#     ./scripts/restore-postgres.sh backups/eyeofhorus-YYYYMMDD-HHMMSS.dump [--yes]
#
# WARNING: this REPLACES the current Cyverax Horus Shield tables in the target
# database. Stop the app first (docker compose stop app), take a fresh
# backup of the current state if it might matter, then restore and start
# the app again. Migrations re-apply automatically on boot, so restoring
# an older backup into a newer release is safe; restoring a newer backup
# into an older release is not supported.
set -eu

DUMP_FILE="${1:-}"
if [ -z "$DUMP_FILE" ] || [ ! -f "$DUMP_FILE" ]; then
  echo "Usage: $0 <backup.dump> [--yes]" >&2
  exit 1
fi

if [ "${2:-}" != "--yes" ]; then
  printf 'This will replace the Cyverax Horus Shield data in the target database with %s.\n' "$DUMP_FILE"
  printf 'Is the app stopped? Type "restore" to continue: '
  read -r answer
  if [ "$answer" != "restore" ]; then
    echo "Aborted."
    exit 1
  fi
fi

if [ -n "${DATABASE_URL:-}" ]; then
  pg_restore --clean --if-exists --no-owner --dbname="$DATABASE_URL" "$DUMP_FILE"
else
  pg_restore --clean --if-exists --no-owner --dbname="${PGDATABASE:-eyeofhorus}" "$DUMP_FILE"
fi

echo "Restore complete. Start the app and check GET /api/ready."
