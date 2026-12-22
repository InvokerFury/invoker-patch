#!/bin/bash
# Installs Invoker Patch on this machine the way docs/deployment/README.md
# describes: PostgreSQL, invoker-api and invoker-worker as systemd services,
# nginx with TLS. Then boots a second, Rocky Linux host as a container.
#
# It replaces system configuration and downgrades packages, so it refuses to
# run unless the machine is declared throwaway (a CI runner or a fresh VM).
#
# Expects in $ART: invoker-api, invoker-worker, invoker-agent, web/
set -euo pipefail
[ "${THROWAWAY_MACHINE:-}" = yes ] || { echo "refusing: set THROWAWAY_MACHINE=yes on a disposable machine" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
ART=$(realpath "${ART:?directory with the built files}")
ROOT=$(realpath "$(dirname "$0")/../..")
NAME=patch.invoker.test
WORK=/opt/invoker-install-test
install -d -m 0700 "$WORK"
chmod +x "$ART"/invoker-*

echo "== database"
command -v pg_lsclusters >/dev/null || { apt-get update -qq; apt-get install -y -qq postgresql; }
systemctl start postgresql
DB_PW=$(openssl rand -hex 24)
sudo -u postgres psql -qv ON_ERROR_STOP=1 -c "CREATE ROLE invoker LOGIN PASSWORD '$DB_PW'" -c "CREATE DATABASE invoker OWNER invoker"

echo "== server files"
install -m 0755 "$ART/invoker-api" "$ART/invoker-worker" /usr/local/bin/
install -d /usr/share/invoker
cp -r "$ART/web" /usr/share/invoker/web
chmod -R a+rX /usr/share/invoker
useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin invoker
install -d /etc/invoker
RELEASE_PUB=$(invoker-api agent-release keygen --out "$WORK/release.key" 2>/dev/null)
echo "$RELEASE_PUB" > "$WORK/release.pub"
# The shipped example, with the values an administrator changes. Only the
# feeds this test needs stay enabled.
python3 - "$ROOT/deploy/config.example.toml" /etc/invoker/config.toml "$NAME" "$RELEASE_PUB" <<'PY'
import sys
src, dst, name, key = sys.argv[1:]
s = open(src).read()
def sub(old, new, count=1):
    global s
    assert s.count(old) >= 1, f"{old!r} is not in the example configuration"
    s = s.replace(old, new, count)
sub("https://patch.example.com:8443", f"https://{name}:8443")
sub('server_names = ["patch.example.com"]', f'server_names = ["{name}"]')
sub("heartbeat_interval_secs = 60", "heartbeat_interval_secs = 15")
sub("idle_timeout_secs = 30", "idle_timeout_secs = 10")
sub("release_keys = []", f'release_keys = ["{key}"]')
sub('ecosystems = ["debian", "ubuntu", "redhat", "rocky", "almalinux"]', 'ecosystems = ["rocky"]')
for section in ("nvd", "oracle"):
    head, tail = s.split(f"[intel.{section}]")
    s = head + f"[intel.{section}]" + tail.replace("enabled = true", "enabled = false", 1)
open(dst, "w").write(s)
PY
(umask 077; echo "INVOKER_DATABASE__URL=postgres://invoker:$DB_PW@localhost/invoker" > /etc/invoker/invoker.env)
install -m 0644 "$ROOT"/deploy/systemd/invoker-{api,worker}.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now invoker-api
for _ in $(seq 30); do curl -fsS -o /dev/null http://127.0.0.1:8080/health/ready 2>/dev/null && break; sleep 1; done
curl -fsS http://127.0.0.1:8080/health/ready; echo

echo "== administrators"
for u in admin approver; do
    openssl rand -base64 24 | tr -d '\n' > "$WORK/$u.pw"
    set -a; . /etc/invoker/invoker.env; set +a
    invoker-api --config /etc/invoker/config.toml create-admin --username "$u" < "$WORK/$u.pw"
done
systemctl enable --now invoker-worker

echo "== TLS proxy"
command -v nginx >/dev/null || { apt-get update -qq; apt-get install -y -qq nginx; }
install -d -m 0700 /etc/ssl/invoker
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=Install test CA" \
    -keyout "$WORK/ca.key" -out "$WORK/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$NAME" \
    -keyout /etc/ssl/invoker/privkey.pem -out "$WORK/tls.csr" 2>/dev/null
openssl x509 -req -in "$WORK/tls.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -days 2 \
    -extfile <(printf 'subjectAltName=DNS:%s\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth' "$NAME") \
    -out /etc/ssl/invoker/fullchain.pem 2>/dev/null
rm -f /etc/nginx/sites-enabled/default
# GitHub's runners may have a proxy of their own on 127.0.0.2:443, so listen
# only where this machine and the container connect, not on every address.
GATEWAY=$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}')
sed -e "s/patch\.example\.com/$NAME/g" \
    -e "s/^    listen 443 ssl http2;/    listen 127.0.0.1:443 ssl http2;\n    listen ${GATEWAY:?no docker bridge}:443 ssl http2;/" \
    "$ROOT/deploy/nginx/invoker-patch.conf" > /etc/nginx/conf.d/invoker-patch.conf
grep -c ':443 ssl' /etc/nginx/conf.d/invoker-patch.conf
nginx -t
systemctl restart nginx || {
    journalctl -u nginx -n 30 --no-pager
    ss -ltnp
    exit 1
}
grep -q " $NAME\$" /etc/hosts || echo "127.0.0.1 $NAME" >> /etc/hosts

echo "== second host: Rocky Linux with its own systemd"
docker build -q -t invoker-rocky-host -f "$ROOT/tests/install/rocky.Dockerfile" "$ROOT/tests/install"
docker run -d --name rocky-host --hostname rocky-host --privileged --cgroupns=private \
    --tmpfs /run --tmpfs /tmp --add-host "$NAME:host-gateway" invoker-rocky-host >/dev/null
for _ in $(seq 30); do
    state=$(docker exec rocky-host systemctl is-system-running 2>/dev/null || true)
    case "$state" in running|degraded) break ;; esac
    sleep 1
done
echo "rocky-host: $state"
docker exec rocky-host install -d /opt/invoker
docker cp -q "$ROOT/deploy" rocky-host:/opt/invoker/deploy
docker cp -q "$ART/invoker-agent" rocky-host:/opt/invoker/invoker-agent
docker cp -q "$WORK/ca.pem" rocky-host:/opt/invoker/ca.pem

echo "== first host: an outdated package on this machine"
apt-get update -qq
old=$(apt-cache madison jq | awk '{print $3}' | tail -1)
apt-get install -y -qq --allow-downgrades "jq=$old" "libjq1=$old"
dpkg-query -W jq libjq1
