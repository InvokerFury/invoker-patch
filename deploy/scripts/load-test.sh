#!/bin/bash
# Capacity test on a THROWAWAY database. Drops and recreates $LOAD_DB.
# usage: load-test.sh NAME AGENTS DURATION_SECS HEARTBEAT_SECS INVENTORY_SECS
# Needs: release builds of invoker-api, invoker-worker, invoker-loadgen in $BIN,
# an env file $LOAD_ENV (see docs/operations/capacity.md) and psql.
# Never point this at a production database or server.
set -euo pipefail
: "${BIN:=target/release}" "${LOAD_ENV:=/tmp/load/env.sh}" "${LOAD_DIR:=/tmp/load}"
: "${LOAD_PG:=postgres://invoker:invoker@localhost}" "${LOAD_DB:=invoker_load}"
case "$LOAD_DB" in *load*) ;; *) echo "LOAD_DB must contain 'load' (refusing to drop $LOAD_DB)"; exit 1;; esac
BIN=$(realpath "$BIN")
mkdir -p "$LOAD_DIR"; cd "$LOAD_DIR"; source "$LOAD_ENV"; B=$BIN
NAME=$1; N=$2; D=$3; HB=$4; INV=$5
pkill -f "$B/invoker-(api|worker)" || true; sleep 1
psql -q $LOAD_PG/postgres -c "DROP DATABASE IF EXISTS $LOAD_DB" -c "CREATE DATABASE $LOAD_DB"
rm -rf pki master.key
$B/invoker-api migrate >/dev/null
echo '${LOAD_ADMIN_PW:-Load-Admin-Passw0rd-1}' | $B/invoker-api create-admin --username loadadmin >/dev/null
export INVOKER_AGENT__HEARTBEAT_INTERVAL_SECS=$HB INVOKER_AGENT__INVENTORY_INTERVAL_SECS=$INV
nohup $B/invoker-api serve > api-$NAME.log 2>&1 & API=$!
nohup $B/invoker-worker run > worker-$NAME.log 2>&1 & WRK=$!
sleep 2
curl -s -c jar -H 'content-type: application/json' -d '{"username":"loadadmin","password":"${LOAD_ADMIN_PW:-Load-Admin-Passw0rd-1}"}' 127.0.0.1:28080/api/v1/auth/login > login.json
CSRF=$(python3 -c 'import json;print(json.load(open("login.json"))["csrf_token"])')
curl -s -b jar -H "x-csrf-token: $CSRF" -H 'content-type: application/json' -d "{\"name\":\"load\",\"max_uses\":$N}" 127.0.0.1:28080/api/v1/enrollment-tokens | python3 -c 'import sys,json;open("token","w").write(json.load(sys.stdin)["secret"])'
export INVOKER_LOADGEN_TOKEN=$(cat token)
( while kill -0 $API 2>/dev/null; do ps -o pid=,pcpu=,rss= -p $API,$WRK | tr '\n' ' '; echo; sleep 5; done ) > ps-$NAME.txt &
SAMP=$!
$B/invoker-loadgen --server http://127.0.0.1:28080 --agents $N --duration-secs $D --heartbeat-secs $HB --inventory-secs $INV --out result-$NAME.json > /dev/null 2> loadgen-$NAME.err
psql -qAt $LOAD_PG/$LOAD_DB -c "select 'agents', count(*) from agents" -c "select 'packages', count(*) from package_inventory" -c "select 'db_size', pg_size_pretty(pg_database_size(current_database()))" > db-$NAME.txt
T=$(getconf CLK_TCK)
for P in $API $WRK; do awk -v t=$T '{printf "%s cpu_s %.1f\n", $2, ($14+$15)/t}' /proc/$P/stat; done >> db-$NAME.txt
kill $SAMP 2>/dev/null || true
echo done $NAME
kill $API $WRK 2>/dev/null || true
