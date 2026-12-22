#!/bin/bash
# Follows docs/deployment/install.md on a throwaway machine: installs the
# latest release with install-server.sh, enrolls the machine itself as the
# first host, repeats the installation and removes it.
#   installer.sh <base image> <docker|systemd>    boots a container as the machine
#   installer.sh inside <docker|systemd>          runs the steps on this machine
set -euo pipefail
ROOT=$(realpath "$(dirname "$0")/../..")

if [ "$1" != inside ]; then
    base=$1 method=$2 name=installer-test
    docker build -q -t installer-machine - <<DOCKERFILE
FROM $base
RUN if command -v apt-get >/dev/null; then apt-get update -qq && apt-get install -y -qq systemd systemd-sysv dbus jq curl; \
    else dnf install -y -q systemd procps-ng jq; fi >/dev/null && : > /etc/machine-id
ENV container=docker
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
DOCKERFILE
    trap 'docker rm -fv $name >/dev/null' EXIT
    # Volumes for the inner Docker: overlay file systems do not nest.
    docker run -d --name $name --hostname patch-server --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp \
        -v /var/lib/docker -v /var/lib/containerd -v "$ROOT:/src:ro" installer-machine >/dev/null
    for _ in $(seq 30); do
        case "$(docker exec $name systemctl is-system-running 2>/dev/null || true)" in running|degraded) break ;; esac
        sleep 1
    done
    docker exec $name /src/tests/install/installer.sh inside "$method" || {
        docker exec $name journalctl --no-pager -n 150 -u 'invoker-*' -u nginx -u docker || true
        exit 1
    }
    exit
fi

METHOD=$2
NAME=patch.invoker.test
INSTALL=("$ROOT/deploy/scripts/install-server.sh")
OPTIONS=(--domain "$NAME")
[ "$METHOD" = systemd ] || OPTIONS+=(--install-docker)
grep -q " $NAME\$" /etc/hosts || echo "127.0.0.1 $NAME" >> /etc/hosts
api() { # method, path, [body]
    curl -fsS --noproxy '*' --cacert /etc/invoker/tls/ca.pem -b /run/jar -c /run/jar -X "$1" ${CSRF:+-H "X-CSRF-Token: $CSRF"} \
        -H 'Content-Type: application/json' ${3:+-d "$3"} "https://$NAME/api/v1$2"
}
wait_for() { # seconds, description, command...
    local limit=$1 what=$2; shift 2
    for ((i = 0; i < limit; i += 3)); do "$@" && { echo "ok: $what (${i} s)"; return; }; sleep 3; done
    echo "timed out after $limit s waiting for: $what" >&2; return 1
}

echo "=== install"
"${INSTALL[@]}" "$METHOD" "${OPTIONS[@]}"
CSRF=$(api POST /auth/login "$(jq -n --arg p "$(cat /root/invoker-admin-password.txt)" '{username: "admin", password: $p}')" | jq -er .csrf_token)
curl -fsS --noproxy '*' --cacert /etc/invoker/tls/ca.pem "https://$NAME/" | grep -i '<html' >/dev/null

echo "=== enroll this machine as the first host"
version=$(sed -n 's/^VERSION=//p' /etc/invoker/install.state)
agent=invoker-agent-$version-x86_64-linux-musl
(cd /root && curl -fsSLO "https://github.com/InvokerFury/invoker-patch/releases/download/v$version/$agent" && chmod +x "$agent")
token=$(api POST /enrollment-tokens '{"name": "installer test", "max_uses": 1, "expires_in_hours": 1}')
INVOKER_ENROLL_TOKEN=$(jq -er .secret <<<"$token") "$ROOT/deploy/scripts/install-agent.sh" --binary "/root/$agent" \
    --server "https://$NAME" --ca-fingerprint "$(jq -er .ca_fingerprint <<<"$token")" --api-ca-file /etc/invoker/tls/ca.pem
online() { api GET '/hosts?limit=5' | jq -e '.items | length == 1 and .[0].online' >/dev/null; }
wait_for 90 "the host is online" online

echo "=== the worker stores vendor advisories (needs a writable temporary directory)"
vendor() { api GET "$SOURCES" | jq -e '[.. | objects | select((.provider? // "") | test("^(osv_|oracle_)")) | select(.status == "ok")] | length > 0' >/dev/null; }
SOURCES=/intel/sources
wait_for 420 "a vendor advisory source is synchronised" vendor

echo "=== run it again: nothing may be lost"
kept() { { cat /etc/invoker/{invoker.env,config.toml,tls/ca.pem} /opt/invoker-patch/deploy/docker/.env 2>/dev/null || true; } | sort | sha256sum; }
before=$(kept)
"${INSTALL[@]}" "$METHOD" > /dev/null
[ "$before" = "$(kept)" ] || { echo "the second run changed the configuration" >&2; exit 1; }
api GET /auth/me >/dev/null
wait_for 90 "the host is online again" online

echo "=== remove, install again on the kept data, then purge"
"${INSTALL[@]}" uninstall
if curl -fsS --noproxy '*' -o /dev/null http://127.0.0.1:8080/health/live 2>/dev/null; then echo "the API still runs" >&2; exit 1; fi
"${INSTALL[@]}" "$METHOD" >/dev/null
api GET /auth/me >/dev/null
"${INSTALL[@]}" uninstall --purge --yes
for left in /etc/invoker /var/lib/invoker /opt/invoker-patch /root/invoker-admin-password.txt; do
    [ ! -e $left ] || { echo "$left is left after the purge" >&2; exit 1; }
done
if [ "$METHOD" = systemd ]; then
    [ -z "$(cd / && runuser -u postgres -- psql -tAc "SELECT 1 FROM pg_database WHERE datname = 'invoker'")" ]
else
    [ -z "$(docker volume ls -q --filter name=invoker-patch_)" ]
fi
echo "installer test passed: $METHOD"
