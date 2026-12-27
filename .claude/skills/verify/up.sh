#!/usr/bin/env bash
# Start a throwaway Invoker Patch for verification: its own PostgreSQL cluster,
# API, worker, dashboard and simulated hosts, all on 127.0.0.1.
# usage: up.sh [--hosts N] [--no-web] [--intel]
#   --no-web  skip the dashboard build (API checks only)
#   --intel   load the real Rocky Linux advisories and give the hosts outdated
#             packages, so there are real findings
# Every run starts with an empty database. Stop it with down.sh.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
RUN=/tmp/invoker-verify
HOSTS=5 WEB=1 INTEL=0
while [ $# -gt 0 ]; do
  case "$1" in
    --hosts) HOSTS="${2:?--hosts needs a number}"; shift ;;
    --no-web) WEB=0 ;;
    --intel) INTEL=1 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done
[[ "$HOSTS" =~ ^[0-9]+$ ]] || { echo "--hosts needs a number" >&2; exit 2; }

"$HERE/down.sh"
cd "$ROOT"
mkdir -p "$RUN/pg" "$RUN/shots"
echo "== build (the first one takes about 6 minutes)"
cargo build --locked -q -p invoker-api-server -p invoker-worker -p invoker-loadgen
if [ "$WEB" = 1 ]; then
  want=$(awk '/^name = "wasm-bindgen"$/{getline; gsub(/version = |"/,""); print; exit}' Cargo.lock)
  TOOLS="$ROOT/target/verify-tools"
  export PATH="$TOOLS/bin:$PATH"
  if [ "$(wasm-bindgen --version 2>/dev/null | awk '{print $2}')" != "$want" ]; then
    cargo install -q --locked --root "$TOOLS" wasm-bindgen-cli --version "$want"
  fi
  ./deploy/scripts/build-frontend.sh "$ROOT/dist/web" > "$RUN/web-build.log" 2>&1 || { tail -40 "$RUN/web-build.log" >&2; exit 1; }
fi

echo "== database"
PGBIN=$(dirname "$(find /usr/lib/postgresql /usr/pgsql-* -path '*/bin/initdb' 2>/dev/null | sort -V | tail -1)")
[ -x "$PGBIN/initdb" ] || PGBIN=$(dirname "$(command -v initdb || true)")
[ -x "$PGBIN/initdb" ] || { echo "PostgreSQL server binaries (initdb) not found; install PostgreSQL 15 or newer" >&2; exit 1; }
# PostgreSQL refuses to run as root.
AS=()
if [ "$(id -u)" = 0 ]; then chown postgres "$RUN/pg"; AS=(runuser -u postgres --); fi
(cd "$RUN/pg"
 "${AS[@]}" "$PGBIN/initdb" -D "$RUN/pg/data" -U invoker -A trust >/dev/null
 "${AS[@]}" "$PGBIN/pg_ctl" -D "$RUN/pg/data" -w -l "$RUN/pg/log" \
   -o "-p 25432 -c listen_addresses=127.0.0.1 -c unix_socket_directories=$RUN/pg -c fsync=off" start >/dev/null)

cat > "$RUN/env.sh" <<ENV
export INVOKER_DATABASE__URL=postgres://invoker@127.0.0.1:25432/postgres
export INVOKER_SERVER__BIND=127.0.0.1:28080
export INVOKER_SERVER__FRONTEND_DIR=$ROOT/dist/web
export INVOKER_AUTH__COOKIE_SECURE=false
export INVOKER_AGENT__ENABLED=true
export INVOKER_AGENT__BIND=127.0.0.1:28443
export INVOKER_AGENT__PUBLIC_ENDPOINT=https://127.0.0.1:28443
export INVOKER_AGENT__SERVER_NAMES='["127.0.0.1"]'
export INVOKER_AGENT__PKI_DIR=$RUN/pki
export INVOKER_SECRETS__KEY_FILE=$RUN/master.key
export INVOKER_INTEL__WORKER_BIND=127.0.0.1:29091
export INVOKER_INTEL__KEV__ENABLED=false INVOKER_INTEL__EPSS__ENABLED=false
export INVOKER_INTEL__NVD__ENABLED=false INVOKER_INTEL__ORACLE__ENABLED=false
export INVOKER_INTEL__OSV__ECOSYSTEMS='["rocky"]'
export INVOKER_LOG__FORMAT=pretty
ENV
[ "$INTEL" = 1 ] || echo 'export INVOKER_INTEL__OSV__ENABLED=false' >> "$RUN/env.sh"
# shellcheck disable=SC1091
source "$RUN/env.sh"

BIN="$ROOT/target/debug"
"$BIN/invoker-api" migrate > "$RUN/migrate.log" 2>&1 || { cat "$RUN/migrate.log" >&2; exit 1; }
# A patch job needs a second person to approve it, so there are two administrators.
for u in alice bob; do
  head -c 12 /dev/urandom | od -An -tx1 | tr -d " \n" > "$RUN/$u.pw"
  "$BIN/invoker-api" create-admin --username "$u" < "$RUN/$u.pw" > "$RUN/create-$u.log" 2>&1 \
    || { cat "$RUN/create-$u.log" >&2; exit 1; }
done
if [ "$INTEL" = 1 ]; then
  echo "== Rocky Linux advisories"
  "$BIN/invoker-worker" sync osv_rocky > "$RUN/sync.log" 2>&1 || { tail -5 "$RUN/sync.log" >&2; exit 1; }
fi

echo "== services"
start() { # name command...
  local name=$1; shift
  setsid nohup "$@" > "$RUN/$name.log" 2>&1 < /dev/null &
  echo $! > "$RUN/$name.pid"
}
start api "$BIN/invoker-api" serve
start worker "$BIN/invoker-worker" run
for _ in $(seq 60); do
  curl -sf -o /dev/null http://127.0.0.1:28080/api/v1/auth/methods && break
  kill -0 "$(cat "$RUN/api.pid")" 2>/dev/null || { tail -20 "$RUN/api.log" >&2; exit 1; }
  sleep 0.5
done
curl -sf -o /dev/null http://127.0.0.1:28080/api/v1/auth/methods || { tail -20 "$RUN/api.log" >&2; exit 1; }

INVENTORY=()
[ "$INTEL" = 0 ] || INVENTORY=(--packages-from "$HERE/rocky-9.4-packages.json")
if [ "$HOSTS" -gt 0 ]; then
  INVOKER_LOADGEN_TOKEN=$(python3 "$HERE/api.py" alice POST /enrollment-tokens \
    "{\"name\":\"verify\",\"max_uses\":$HOSTS}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["secret"])')
  export INVOKER_LOADGEN_TOKEN
  start hosts "$BIN/invoker-loadgen" --server http://127.0.0.1:28080 --agents "$HOSTS" \
    --duration-secs 86400 --heartbeat-secs 30 --prefix verify "${INVENTORY[@]}"
  for _ in $(seq 60); do
    n=$(psql -qAt "$INVOKER_DATABASE__URL" -c 'select count(distinct agent_id) from package_inventory')
    [ "$n" -ge "$HOSTS" ] && break
    kill -0 "$(cat "$RUN/hosts.pid")" 2>/dev/null || { tail -20 "$RUN/hosts.log" >&2; exit 1; }
    sleep 1
  done
  [ "$n" -ge "$HOSTS" ] || { echo "only $n of $HOSTS hosts reported" >&2; exit 1; }
fi
kill -0 "$(cat "$RUN/worker.pid")" 2>/dev/null || { tail -20 "$RUN/worker.log" >&2; exit 1; }
echo "ready: http://127.0.0.1:28080 with $HOSTS hosts; users alice and bob, passwords and logs in $RUN"
