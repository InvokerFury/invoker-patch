#!/usr/bin/env bash
# Back up Invoker Patch: the database (compressed custom-format dump) and,
# with --state, the files the database cannot be used without:
#   <state>/pki      agent CA and job-signing keys (losing them means every
#                    agent must enroll again and cannot verify jobs)
#   <state>/secrets  master key file sealing stored credentials
#
# Usage: DATABASE_URL=postgres://... deploy/scripts/backup.sh [--state /var/lib/invoker] [output-dir]
#
# The state archive holds private keys. It is written with mode 0600; store it
# encrypted and apart from the database dump if you can.
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL must be set}"
STATE=""
if [[ "${1:-}" == "--state" ]]; then
  STATE="${2:?--state needs a directory}"
  shift 2
fi
OUT_DIR="${1:-./backups}"
mkdir -p "$OUT_DIR"
umask 077
TS=$(date -u +%Y%m%dT%H%M%SZ)
FILE="$OUT_DIR/invoker-$TS.dump"
pg_dump --format=custom --no-owner --dbname="$DATABASE_URL" --file="$FILE"
(cd "$OUT_DIR" && sha256sum "$(basename "$FILE")" > "$(basename "$FILE").sha256")
echo "database backup: $FILE"
if [[ -n "$STATE" ]]; then
  parts=()
  for d in pki secrets; do
    [[ -d "$STATE/$d" ]] && parts+=("$d")
  done
  if [[ ${#parts[@]} -eq 0 ]]; then
    echo "no pki/ or secrets/ under $STATE; nothing to archive" >&2
    exit 1
  fi
  SFILE="$OUT_DIR/invoker-state-$TS.tar.gz"
  tar -C "$STATE" -czf "$SFILE" "${parts[@]}"
  (cd "$OUT_DIR" && sha256sum "$(basename "$SFILE")" > "$(basename "$SFILE").sha256")
  echo "state backup ($(IFS=,; echo "${parts[*]}")): $SFILE"
fi
