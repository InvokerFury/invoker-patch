#!/bin/bash
# Starts deploy/docker/docker-compose.yml from a released image, then upgrades
# the same volumes to a newer image. Only for throwaway machines.
#   compose.sh <released image:tag> <new image:tag>
set -euo pipefail
OLD=$1 NEW=$2
ROOT=$(realpath "$(dirname "$0")/../..")
TMP=$(mktemp -d)
sed -e "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(openssl rand -hex 24)/" \
    -e 's/^INVOKER_COOKIE_SECURE=.*/INVOKER_COOKIE_SECURE=false/' "$ROOT/deploy/docker/.env.example" > "$TMP/env"
FILES=(-f "$ROOT/deploy/docker/docker-compose.yml")
dc() { INVOKER_IMAGE=${IMG%:*} INVOKER_VERSION=${IMG##*:} docker compose "${FILES[@]}" --env-file "$TMP/env" "$@"; }
trap 'rc=$?; [ $rc = 0 ] || { IMG=$NEW dc ps -a; IMG=$NEW dc logs --tail 60; }; IMG=$NEW dc down -v >/dev/null 2>&1; rm -rf "$TMP"; exit $rc' EXIT

up() {
    IMG=$1
    dc up -d --no-build --wait --wait-timeout 180
    test "$(docker inspect -f '{{.Config.Image}}' "$(dc ps -q api)")" = "$IMG"
    test "$(docker inspect -f '{{.Config.Image}}' "$(dc ps -q worker)")" = "$IMG"
}
login() {
    curl -fsS -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$(cat "$TMP/pw")\"}" \
        http://127.0.0.1:8080/api/v1/auth/login | grep -q "${1:-\"csrf_token\"}"
}
key() { docker run --rm -v invoker-patch_secrets:/s:ro -v invoker-patch_pki:/p:ro --entrypoint sh -u 0 "$NEW" -c 'cat /s/* /p/* | sha256sum'; }

echo "== start $OLD"
up "$OLD"
openssl rand -base64 24 | tr -d '\n' > "$TMP/pw"
dc exec -T api invoker-api create-admin --username admin < "$TMP/pw"
login
curl -fsS http://127.0.0.1:8080/ | grep -qi '<html'
before=$(key)

echo "== upgrade to $NEW"
up "$NEW"
login
test "$(key)" = "$before" || { echo "keys changed during the upgrade" >&2; exit 1; }

echo "== optional login settings"
FILES+=(-f "$ROOT/deploy/docker/docker-compose.login.yml")
echo 'INVOKER_REQUIRE_TWO_FACTOR=true' >> "$TMP/env"
up "$NEW"
login '"two_factor_setup_required":true'
echo "compose test passed: the account and keys survived the upgrade"
