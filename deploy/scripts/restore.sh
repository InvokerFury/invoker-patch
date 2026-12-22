#!/usr/bin/env bash
# Restore a backup made by backup.sh.
#
# Database into an EMPTY database:
#   DATABASE_URL=postgres://... deploy/scripts/restore.sh invoker-<ts>.dump
# State files (agent PKI, secrets key) into a state directory, refusing to
# overwrite files that already exist there:
#   deploy/scripts/restore.sh --state /var/lib/invoker invoker-state-<ts>.tar.gz
set -euo pipefail
if [[ "${1:-}" == "--state" ]]; then
  STATE="${2:?--state needs a directory}"
  FILE="${3:?usage: restore.sh --state <dir> <invoker-state.tar.gz>}"
  if [[ -f "$FILE.sha256" ]]; then
    (cd "$(dirname "$FILE")" && sha256sum --check "$(basename "$FILE").sha256")
  fi
  # Only pki/ and secrets/ entries, no absolute paths or parent references.
  if tar -tzf "$FILE" | grep -vqE '^(pki|secrets)(/[^/]+)*/?$'; then
    echo "refusing: archive has entries outside pki/ and secrets/" >&2
    exit 1
  fi
  if tar -tzf "$FILE" | grep -E '(^|/)\.\.(/|$)' >/dev/null; then
    echo "refusing: archive has '..' entries" >&2
    exit 1
  fi
  mkdir -p "$STATE"
  umask 077
  tar -C "$STATE" --no-same-owner --keep-old-files -xzf "$FILE"
  echo "state restored into $STATE (check ownership: the services' user must own pki/ and secrets/)"
  exit 0
fi
: "${DATABASE_URL:?DATABASE_URL must be set}"
FILE="${1:?usage: restore.sh <file.dump>}"
if [[ -f "$FILE.sha256" ]]; then
  (cd "$(dirname "$FILE")" && sha256sum --check "$(basename "$FILE").sha256")
fi
tables=$(psql "$DATABASE_URL" -Atc "SELECT count(*) FROM information_schema.tables WHERE table_schema='public'")
if [[ "$tables" != "0" ]]; then
  echo "refusing to restore: target database is not empty ($tables tables)" >&2
  exit 1
fi
pg_restore --no-owner --exit-on-error --dbname="$DATABASE_URL" "$FILE"
echo "restore complete"
