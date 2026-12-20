#!/usr/bin/env bash
# Restore a dump produced by backup.sh into an EMPTY database.
# Usage: DATABASE_URL=postgres://... deploy/scripts/restore.sh backup.dump
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL must be set}"
FILE="${1:?usage: restore.sh <file.dump>}"
if [[ -f "$FILE.sha256" ]]; then
  sha256sum --check "$FILE.sha256"
fi
tables=$(psql "$DATABASE_URL" -Atc "SELECT count(*) FROM information_schema.tables WHERE table_schema='public'")
if [[ "$tables" != "0" ]]; then
  echo "refusing to restore: target database is not empty ($tables tables)" >&2
  exit 1
fi
pg_restore --no-owner --exit-on-error --dbname="$DATABASE_URL" "$FILE"
echo "restore complete"
