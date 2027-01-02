#!/bin/sh
# Back up the Cyverax Horus Shield PostgreSQL database (custom format, compressed).
#
# Usage:
#   DATABASE_URL=postgres://eyeofhorus:secret@db-host:5432/eyeofhorus \
#     ./scripts/backup-postgres.sh [output-directory]
#
# Without DATABASE_URL, the standard libpq variables are used
# (PGHOST / PGPORT / PGDATABASE / PGUSER / PGPASSWORD).
# Requires pg_dump on PATH (PostgreSQL client tools). For the Docker
# Compose deployment you can instead run pg_dump inside the container:
#   docker compose exec -T postgres pg_dump -U eyeofhorus -Fc eyeofhorus \
#     > backups/eyeofhorus-$(date +%Y%m%d-%H%M%S).dump
#
# The dump contains operator password hashes, API-key hashes, and (if
# JWT_SECRET is not set in the environment) the session signing secret:
# store backups encrypted / access-controlled, like the database itself.
set -eu

OUT_DIR="${1:-backups}"
mkdir -p "$OUT_DIR"
OUT_FILE="$OUT_DIR/eyeofhorus-$(date +%Y%m%d-%H%M%S).dump"

if [ -n "${DATABASE_URL:-}" ]; then
  pg_dump --format=custom --no-owner --dbname="$DATABASE_URL" --file="$OUT_FILE"
else
  pg_dump --format=custom --no-owner --file="$OUT_FILE"
fi

echo "Backup written: $OUT_FILE"
# Verify the archive is readable before relying on it.
pg_restore --list "$OUT_FILE" >/dev/null
echo "Archive verified with pg_restore --list."
