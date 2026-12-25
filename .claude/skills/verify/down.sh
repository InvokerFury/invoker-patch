#!/usr/bin/env bash
# Stop what up.sh started and delete its database. Screenshots are kept.
set -euo pipefail
RUN=/tmp/invoker-verify
[ -d "$RUN" ] || exit 0
for name in hosts worker api; do
  [ -f "$RUN/$name.pid" ] || continue
  pid=$(cat "$RUN/$name.pid")
  # The number may belong to another program by now.
  if [[ "$(readlink "/proc/$pid/exe" 2>/dev/null)" == */invoker-* ]]; then
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 40); do kill -0 "$pid" 2>/dev/null || break; sleep 0.25; done
  fi
done
if [ -f "$RUN/pg/data/postmaster.pid" ]; then
  kill -INT "$(head -1 "$RUN/pg/data/postmaster.pid")" 2>/dev/null || true
  for _ in $(seq 40); do [ -f "$RUN/pg/data/postmaster.pid" ] || break; sleep 0.25; done
fi
find "$RUN" -mindepth 1 -maxdepth 1 ! -name shots -exec rm -rf {} +
