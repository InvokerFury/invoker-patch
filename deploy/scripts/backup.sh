#!/usr/bin/env bash
# Back up the Invoker Patch database to a compressed custom-format dump.
# Usage: DATABASE_URL=postgres://... deploy/scripts/backup.sh [output-dir]
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL must be set}"
OUT_DIR="${1:-./backups}"
mkdir -p "$OUT_DIR"
umask 077
FILE="$OUT_DIR/invoker-$(date -u +%Y%m%dT%H%M%SZ).dump"
pg_dump --format=custom --no-owner --dbname="$DATABASE_URL" --file="$FILE"
sha256sum "$FILE" > "$FILE.sha256"
echo "backup written: $FILE"
