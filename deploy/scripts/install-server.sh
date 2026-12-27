#!/usr/bin/env bash
# Install, upgrade or remove the Invoker Patch server on one Linux machine.
#
#   sudo deploy/scripts/install-server.sh docker  --domain patch.example.com [options]
#   sudo deploy/scripts/install-server.sh systemd --domain patch.example.com [options]
#   sudo deploy/scripts/install-server.sh uninstall [--purge --yes]
#
# Run the same command again to repair an installation, or with --version to
# upgrade it. Passwords, configuration and data are kept. Tutorial:
# docs/deployment/install.md. Run with --help for the options.
# shellcheck disable=SC1091
set -Eeuo pipefail
trap 'echo "ERROR: stopped at line $LINENO: $BASH_COMMAND" >&2' ERR

REPO=InvokerFury/invoker-patch
IMAGE=ghcr.io/invokerfury/invoker-patch
ETC=/etc/invoker
STATE=$ETC/install.state
APP=/opt/invoker-patch
COMPOSE_DIR=$APP/deploy/docker
TLS=/etc/ssl/invoker
NGINX_CONF=/etc/nginx/conf.d/invoker-patch.conf
BACKUPS=/var/backups/invoker
DEPLOY=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

usage() {
    cat <<'TXT'
Usage: install-server.sh docker|systemd --domain NAME [options]
       install-server.sh uninstall [--purge --yes]

  --domain NAME           DNS name or IPv4 address that browsers and agents use
  --version X.Y.Z         release to install (default: the latest release)
  --tls-cert FILE         certificate chain and key for the dashboard; without
  --tls-key FILE          them a private CA and certificate are created
  --no-nginx              do not install nginx; you run your own TLS proxy
  --open-firewall         open 80, 443 and 8443/tcp in an active ufw or firewalld
  --admin-user NAME       first administrator (default: admin)
  --admin-password-file F password of the first administrator; without it one is
                          generated and saved in /root/invoker-admin-password.txt
  --install-docker        docker: install Docker Engine from download.docker.com
  --artifacts DIR         systemd: use release files from DIR, do not download
  --no-backup             do not back up before an upgrade
  --skip-checks           continue below the minimum memory and disk

  uninstall keeps the configuration, database and backups. With --purge --yes
  it also deletes the configuration and database, but not the backups.

Environment:
  INVOKER_DATABASE_URL    systemd: use this PostgreSQL 15+ database instead of
                          installing PostgreSQL on this machine
  HTTPS_PROXY             used for downloads and saved for the worker's feeds
TXT
}

say() { printf '\n==> %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
state() { if [ -f "$STATE" ]; then sed -n "s/^$1=//p" "$STATE" | tail -1; fi; }
set_state() {
    touch "$STATE"
    sed -i "/^$1=/d" "$STATE"
    printf '%s=%s\n' "$1" "$2" >> "$STATE"
}

METHOD=${1:-}
case "$METHOD" in
    docker|systemd|uninstall) shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
esac

DOMAIN='' VERSION='' TLS_CERT='' TLS_KEY='' ADMIN=admin ADMIN_PW_FILE='' ARTIFACTS=''
NGINX=yes FIREWALL=no INSTALL_DOCKER=no BACKUP=yes CHECKS=yes PURGE=no YES=no
while [ $# -gt 0 ]; do
    case "$1" in
        --domain|--version|--tls-cert|--tls-key|--admin-user|--admin-password-file|--artifacts)
            [ $# -ge 2 ] || die "$1 needs a value" ;;
    esac
    case "$1" in
        --domain) DOMAIN=$2; shift 2 ;;
        --version) VERSION=${2#v}; shift 2 ;;
        --tls-cert) TLS_CERT=$(realpath -e "$2"); shift 2 ;;
        --tls-key) TLS_KEY=$(realpath -e "$2"); shift 2 ;;
        --admin-user) ADMIN=$2; shift 2 ;;
        --admin-password-file) ADMIN_PW_FILE=$(realpath -e "$2"); shift 2 ;;
        --artifacts) ARTIFACTS=$(realpath -e "$2"); shift 2 ;;
        --no-nginx) NGINX=no; shift ;;
        --open-firewall) FIREWALL=yes; shift ;;
        --install-docker) INSTALL_DOCKER=yes; shift ;;
        --no-backup) BACKUP=no; shift ;;
        --skip-checks) CHECKS=no; shift ;;
        --purge) PURGE=yes; shift ;;
        --yes) YES=yes; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (see --help)" ;;
    esac
done
[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
cd /

as_postgres() { runuser -u postgres -- "$@"; }
compose() { (cd "$COMPOSE_DIR" && docker compose "$@"); }

# ---------------------------------------------------------------- uninstall

if [ "$METHOD" = uninstall ]; then
    installed=$(state METHOD)
    [ -n "$installed" ] || die "no installation made by this script was found ($STATE is missing)"
    if [ "$PURGE" = yes ] && [ "$YES" != yes ]; then
        die "--purge deletes the database, agent CA and configuration for good. Add --yes to confirm."
    fi
    say "Removing the $installed installation"
    if [ "$installed" = docker ]; then
        if [ "$PURGE" = yes ]; then compose down -v; else compose down; fi
        [ "$PURGE" = no ] || rm -rf "$APP"
    else
        systemctl disable --now invoker-worker invoker-api 2>/dev/null || true
        rm -f /etc/systemd/system/invoker-{api,worker}.service /usr/local/bin/invoker-{api,worker}
        rm -rf /usr/share/invoker
        systemctl daemon-reload
        if [ "$PURGE" = yes ]; then
            if [ "$(state DATABASE)" = local ]; then
                as_postgres dropdb --if-exists invoker
                as_postgres dropuser --if-exists invoker
            else
                note "the external database was left alone"
            fi
            hba=$(as_postgres psql -qtAc 'SHOW hba_file' 2>/dev/null || true)
            if [ -f "$hba" ]; then
                sed -i -e '/^# Added by the Invoker Patch installer$/d' -e '/^host invoker invoker 127\.0\.0\.1\/32 scram-sha-256$/d' "$hba"
            fi
            rm -rf /var/lib/invoker
            userdel invoker 2>/dev/null || true
        fi
    fi
    if [ -f "$NGINX_CONF" ]; then
        rm -f "$NGINX_CONF"
        systemctl reload nginx 2>/dev/null || true
    fi
    if [ "$PURGE" = yes ]; then
        # Only the certificate made here; one passed with --tls-cert stays.
        [ -n "$(state TLS_CERT)" ] || rm -f "$TLS/fullchain.pem" "$TLS/privkey.pem"
        rm -rf "$ETC" /root/invoker-admin-password.txt
        note "deleted the database, configuration and keys; backups stay in $BACKUPS"
    else
        note "kept the database, $ETC and backups; install again to continue with them"
    fi
    note "nginx, PostgreSQL and Docker packages were not removed"
    exit 0
fi

# ---------------------------------------------------------------- preflight

[ "$PURGE$YES" = nono ] || die "--purge and --yes belong to uninstall"
OLD_METHOD=$(state METHOD)
OLD_VERSION=$(state VERSION)
# Seconds until the server must answer. An upgrade first brings the database up to
# date, which takes minutes when it is large.
WAIT=240
[ -z "$OLD_VERSION" ] || WAIT=900
OLD_DOMAIN=$(state DOMAIN)
[ -z "$OLD_METHOD" ] || [ "$OLD_METHOD" = "$METHOD" ] \
    || die "this machine already has a $OLD_METHOD installation; remove it first: $0 uninstall --purge --yes"
if [ -z "$OLD_METHOD" ] && { [ -e "$ETC/config.toml" ] || [ -e /etc/systemd/system/invoker-api.service ]; }; then
    die "found an installation that was not made by this script; upgrade it by hand (docs/deployment/README.md)"
fi
DOMAIN=${DOMAIN:-$OLD_DOMAIN}
[ -n "$DOMAIN" ] || die "--domain is required"
if [[ $DOMAIN =~ ^[0-9.]+$ ]]; then
    [[ $DOMAIN =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || die "not an IPv4 address: $DOMAIN"
    SAN=IP:$DOMAIN
else
    [[ $DOMAIN =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$ ]] \
        || die "not a host name: $DOMAIN (no https:// and no port)"
    SAN=DNS:$DOMAIN
fi
[ -z "$OLD_DOMAIN" ] || [ "$OLD_DOMAIN" = "$DOMAIN" ] \
    || die "installed for $OLD_DOMAIN; changing the name means updating the configuration and every agent by hand"
[[ $ADMIN =~ ^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$ ]] || die "--admin-user: 3 to 64 letters, digits, dots, dashes or underscores"
{ [ -z "$TLS_CERT" ] && [ -z "$TLS_KEY" ]; } || { [ -n "$TLS_CERT" ] && [ -n "$TLS_KEY" ]; } \
    || die "--tls-cert and --tls-key belong together"

[ -r /etc/os-release ] || die "/etc/os-release is missing"
OS_ID=$(. /etc/os-release; echo "$ID")
OS_LIKE=$(. /etc/os-release; echo "$ID ${ID_LIKE:-}")
OS_VERSION=$(. /etc/os-release; echo "${VERSION_ID:-0}")
OS_CODENAME=$(. /etc/os-release; echo "${VERSION_CODENAME:-}")
case " $OS_LIKE " in
    *" debian "*) PKG=apt ;;
    *" rhel "*|*" fedora "*|*" centos "*) PKG=dnf ;;
    *) die "unsupported distribution: $OS_ID" ;;
esac
[ "$(uname -m)" = x86_64 ] || die "released servers are x86_64 only, this machine is $(uname -m)"
[ -d /run/systemd/system ] || die "systemd is not running on this machine"

say "Checking this machine"
mem_mb=$(( $(awk '/^MemTotal:/ {print $2}' /proc/meminfo) / 1024 ))
disk_gb=$(df -Pk /var/lib | awk 'NR == 2 {print int($4 / 1048576)}')
note "$OS_ID $OS_VERSION, $(nproc) CPU, $mem_mb MB memory, $disk_gb GB free in /var/lib"
if [ "$CHECKS" = yes ] && [ -z "$OLD_METHOD" ]; then
    # 1800: a "2 GB" machine reports a little less than 2048.
    [ "$mem_mb" -ge 1800 ] || die "at least 2 GB of memory is needed (--skip-checks to continue anyway)"
    [ "$disk_gb" -ge 15 ] || die "at least 15 GB free in /var/lib is needed (--skip-checks to continue anyway)"
    [ "$(nproc)" -ge 2 ] || warn "2 CPUs are recommended"
fi

pkg_install() {
    local log; log=$(mktemp)
    note "installing packages: $*"
    if [ "$PKG" = apt ]; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$@" > "$log" 2>&1
    else
        dnf install -y "$@" > "$log" 2>&1
    fi || { tail -30 "$log" >&2; rm -f "$log"; die "could not install: $*"; }
    rm -f "$log"
}
if [ "$PKG" = apt ]; then apt-get update -qq; fi
missing=()
have curl || missing+=(curl)
have openssl || missing+=(openssl)
have ss || { if [ "$PKG" = apt ]; then missing+=(iproute2); else missing+=(iproute); fi; }
have tar || missing+=(tar)
[ "$PKG" = dnf ] || [ -e /etc/ssl/certs/ca-certificates.crt ] || missing+=(ca-certificates)
[ ${#missing[@]} -eq 0 ] || pkg_install "${missing[@]}"

if [ -z "$OLD_METHOD" ]; then
    ports=(8080 8443)
    [ "$METHOD" = docker ] || ports+=(9091)
    { [ "$NGINX" = no ] || systemctl is-active -q nginx; } || ports+=(80 443)
    for p in "${ports[@]}"; do
        [ -z "$(ss -Hltn "sport = :$p")" ] || die "port $p is already in use: $(ss -Hltnp "sport = :$p" | head -1)"
    done
fi

if [ -z "$VERSION" ]; then
    # Repeating the command repairs the installed version; only --version upgrades.
    VERSION=$OLD_VERSION
fi
if [ -z "$VERSION" ]; then
    url=$(curl -fsSLI --retry 3 -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest") \
        || die "cannot reach github.com to find the latest release; pass --version"
    VERSION=${url##*/v}
fi
[[ $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "not a version: $VERSION"
if [ -n "$OLD_VERSION" ] && [ "$OLD_VERSION" != "$VERSION" ]; then
    [ "$(printf '%s\n%s\n' "$OLD_VERSION" "$VERSION" | sort -V | tail -1)" = "$VERSION" ] \
        || die "$OLD_VERSION is installed; going back to $VERSION is not possible, because the database only migrates forward"
fi
note "Invoker Patch $VERSION with $METHOD for https://$DOMAIN"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
umask 022
install -d -m 0755 "$ETC"

# ----------------------------------------------------------------- backup

backup() {
    [ -n "$OLD_VERSION" ] && [ "$OLD_VERSION" != "$VERSION" ] || return 0
    if [ "$BACKUP" = no ]; then warn "no backup before the upgrade (--no-backup)"; return 0; fi
    say "Backing up before the upgrade from $OLD_VERSION"
    install -d -m 0700 "$BACKUPS"
    if [ "$METHOD" = docker ]; then
        local ts; ts=$(date -u +%Y%m%dT%H%M%SZ)
        (
            umask 077
            compose exec -T db pg_dump -U invoker --format=custom --no-owner invoker > "$BACKUPS/invoker-$ts.dump"
            compose exec -T api tar -C /var/lib/invoker -czf - pki secrets > "$BACKUPS/invoker-state-$ts.tar.gz"
            cd "$BACKUPS"
            for f in "invoker-$ts.dump" "invoker-state-$ts.tar.gz"; do sha256sum "$f" > "$f.sha256"; done
        )
        note "$BACKUPS/invoker-$ts.dump and invoker-state-$ts.tar.gz"
    else
        have pg_dump || die "pg_dump is missing; install the PostgreSQL client or pass --no-backup"
        (
            set -a; . "$ETC/invoker.env"; set +a
            DATABASE_URL=$INVOKER_DATABASE__URL "$DEPLOY/scripts/backup.sh" --state /var/lib/invoker "$BACKUPS"
        )
    fi
}

# ------------------------------------------------------------------ docker

install_docker_engine() {
    if have docker && docker compose version >/dev/null 2>&1; then return; fi
    [ "$INSTALL_DOCKER" = yes ] \
        || die "Docker Engine with the Compose plugin is missing; add --install-docker, or see https://docs.docker.com/engine/install/"
    say "Installing Docker Engine from download.docker.com"
    local repo=$OS_ID
    if [ "$PKG" = apt ]; then
        case "$OS_ID" in ubuntu|debian) ;; *) die "install Docker Engine yourself on $OS_ID" ;; esac
        install -d -m 0755 /etc/apt/keyrings
        curl -fsSL --retry 3 "https://download.docker.com/linux/$repo/gpg" -o /etc/apt/keyrings/docker.asc
        chmod 0644 /etc/apt/keyrings/docker.asc
        echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$repo $OS_CODENAME stable" \
            > /etc/apt/sources.list.d/docker.list
        apt-get update -qq
    else
        # Rocky, Alma and Oracle Linux use Docker's CentOS packages.
        [ "$OS_ID" = rhel ] || repo=centos
        curl -fsSL --retry 3 "https://download.docker.com/linux/$repo/docker-ce.repo" -o /etc/yum.repos.d/docker-ce.repo
    fi
    pkg_install docker-ce docker-ce-cli containerd.io docker-compose-plugin
    systemctl enable -q --now docker
}

set_env() {
    sed -i "/^$1=/d" "$COMPOSE_DIR/.env"
    printf '%s=%s\n' "$1" "$2" >> "$COMPOSE_DIR/.env"
}

install_docker_method() {
    install_docker_engine
    if [ ! -f "$COMPOSE_DIR/.env" ] && docker volume inspect invoker-patch_pgdata >/dev/null 2>&1; then
        die "found the database volume of an earlier Compose installation (invoker-patch_pgdata), whose password this script does not know. Keep using that installation, or delete its volumes first."
    fi
    docker info >/dev/null 2>&1 || systemctl start docker || die "the Docker service does not start"
    docker image inspect "$IMAGE:v$VERSION" >/dev/null 2>&1 || {
        say "Pulling $IMAGE:v$VERSION"
        docker pull -q "$IMAGE:v$VERSION"
    }
    backup
    say "Starting PostgreSQL, API and worker with Compose"
    install -d -m 0755 "$APP/deploy"
    # Same layout as the repository, so the documented commands work here.
    if ! [ "$DEPLOY" -ef "$APP/deploy" ]; then
        tar -C "$DEPLOY" --exclude=.env -cf - . | tar -C "$APP/deploy" --no-same-owner -xf -
    fi
    if [ ! -f "$COMPOSE_DIR/.env" ]; then
        (
            umask 077
            cat > "$COMPOSE_DIR/.env" <<ENV
# Written by install-server.sh. Contains the database password: keep it 0600.
# Every variable is explained in .env.example.
INVOKER_IMAGE=$IMAGE
POSTGRES_PASSWORD=$(openssl rand -hex 24)
INVOKER_COOKIE_SECURE=true
INVOKER_TRUSTED_PROXY_HOPS=1
INVOKER_HTTP_BIND=127.0.0.1:8080
INVOKER_AGENT_ENDPOINT=https://$DOMAIN:8443
INVOKER_AGENT_SERVER_NAMES='["$DOMAIN"]'
INVOKER_AGENT_BIND=0.0.0.0:8443
INVOKER_PUBLIC_URL=https://$DOMAIN
ENV
        )
        [ -z "${HTTPS_PROXY:-}" ] || set_env HTTPS_PROXY "$HTTPS_PROXY"
        # Not a finished installation yet, but .env must survive a second try.
        set_state METHOD docker
        set_state DOMAIN "$DOMAIN"
    fi
    set_env INVOKER_VERSION "v$VERSION"
    compose up -d --no-build --quiet-pull --wait --wait-timeout "$WAIT" || {
        compose ps -a
        compose logs --tail 40
        die "the containers did not become healthy, see the log above"
    }
}

create_admin_docker() { compose exec -T api invoker-api create-admin --username "$ADMIN"; }

# ----------------------------------------------------------------- systemd

fetch_release() {
    local base=https://github.com/$REPO/releases/download/v$VERSION f
    SERVER_TAR=invoker-server-$VERSION-x86_64-linux-gnu.tar.gz
    WEB_TAR=invoker-web-$VERSION.tar.gz
    if [ -n "$ARTIFACTS" ]; then
        say "Using release files from $ARTIFACTS"
        cp "$ARTIFACTS"/{"$SERVER_TAR","$WEB_TAR",SHA256SUMS} "$WORK/"
    else
        say "Downloading release $VERSION"
        for f in SHA256SUMS SHA256SUMS.sigstore.json "$SERVER_TAR" "$WEB_TAR"; do
            curl -fsSL --retry 3 -o "$WORK/$f" "$base/$f" || die "cannot download $base/$f"
        done
        if have cosign; then
            (cd "$WORK" && cosign verify-blob --bundle SHA256SUMS.sigstore.json \
                --certificate-identity "https://github.com/$REPO/.github/workflows/release.yml@refs/tags/v$VERSION" \
                --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS) \
                || die "the signature of SHA256SUMS does not verify"
        fi
    fi
    for f in "$SERVER_TAR" "$WEB_TAR"; do
        grep -qF "  $f" "$WORK/SHA256SUMS" || die "$f is not listed in SHA256SUMS"
    done
    (cd "$WORK" && sha256sum --check --quiet --ignore-missing SHA256SUMS) || die "a checksum does not match"
    note "checksums match"
    tar -C "$WORK" --no-same-owner -xzf "$WORK/$SERVER_TAR" invoker-api invoker-worker
    tar -C "$WORK" --no-same-owner -xzf "$WORK/$WEB_TAR" web
}

local_database() {
    say "Setting up PostgreSQL"
    if [ "$PKG" = apt ]; then
        if ! have pg_lsclusters; then
            local candidate
            candidate=$(apt-cache policy postgresql | sed -n 's/.*Candidate: \([0-9]*\).*/\1/p')
            [ "${candidate:-0}" -ge 15 ] || die "$OS_ID $OS_VERSION offers PostgreSQL ${candidate:-none}, but 15 or newer is needed. Use the docker method, or set INVOKER_DATABASE_URL."
        fi
        if ! have pg_lsclusters || ! have pg_dump; then pkg_install postgresql; fi
    elif ! have postgresql-setup; then
        [ "${OS_VERSION%%.*}" != 9 ] || dnf module enable -y -q postgresql:16 >/dev/null
        pkg_install postgresql-server
    fi
    if [ "$PKG" = dnf ] && [ ! -s /var/lib/pgsql/data/PG_VERSION ]; then
        postgresql-setup --initdb >/dev/null
    fi
    systemctl enable -q --now postgresql
    for _ in $(seq 30); do as_postgres psql -qtAc 'SELECT 1' >/dev/null 2>&1 && break; sleep 1; done
    local v port pw url
    v=$(as_postgres psql -qtAc 'SHOW server_version_num') || die "PostgreSQL does not answer"
    [ "$v" -ge 150000 ] || die "PostgreSQL 15 or newer is needed, this machine runs $(as_postgres psql -qtAc 'SHOW server_version')"
    port=$(as_postgres psql -qtAc 'SHOW port')
    pw=$(openssl rand -hex 24)
    # The password goes through stdin, not the command line.
    as_postgres psql -qv ON_ERROR_STOP=1 <<SQL
SET password_encryption = 'scram-sha-256';
SELECT 'CREATE ROLE invoker LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'invoker') \gexec
ALTER ROLE invoker PASSWORD '$pw';
-- Keeps the data of customers apart, see docs/operations/tenants.md.
SELECT 'CREATE ROLE invoker_tenant NOLOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'invoker_tenant') \gexec
GRANT invoker_tenant TO invoker;
SELECT 'CREATE DATABASE invoker OWNER invoker' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'invoker') \gexec
SQL
    url="postgres://invoker:$pw@127.0.0.1:$port/invoker"
    if ! PGPASSWORD=$pw psql -h 127.0.0.1 -p "$port" -U invoker -d invoker -qtAc 'SELECT 1' >/dev/null 2>&1; then
        # RHEL-family defaults ask an ident server for local TCP logins.
        local hba; hba=$(as_postgres psql -qtAc 'SHOW hba_file')
        cp -p "$hba" "$hba.before-invoker"
        sed -i '1i # Added by the Invoker Patch installer\nhost invoker invoker 127.0.0.1/32 scram-sha-256' "$hba"
        as_postgres psql -qtAc 'SELECT pg_reload_conf()' >/dev/null
        sleep 1
        PGPASSWORD=$pw psql -h 127.0.0.1 -p "$port" -U invoker -d invoker -qtAc 'SELECT 1' >/dev/null \
            || die "the invoker role cannot log in to PostgreSQL on 127.0.0.1:$port, check $hba"
    fi
    DATABASE_URL_NEW=$url
}

wait_ready() {
    for _ in $(seq "$WAIT"); do
        curl -fsS --noproxy '*' -o /dev/null "http://127.0.0.1:$1/health/ready" 2>/dev/null && return 0
        sleep 1
    done
    return 1
}

install_systemd_method() {
    local glibc
    glibc=$(getconf GNU_LIBC_VERSION | awk '{print $2}')
    [ "$(printf '%s\n2.34\n' "$glibc" | sort -V | head -1)" = 2.34 ] \
        || die "glibc 2.34 or newer is needed, this system has $glibc; use the docker method"
    fetch_release
    if [ ! -f "$ETC/invoker.env" ]; then
        local kind=external
        DATABASE_URL_NEW=${INVOKER_DATABASE_URL:-}
        if [ -z "$DATABASE_URL_NEW" ]; then kind=local; local_database; fi
        (
            umask 077
            {
                echo "# Written by install-server.sh. Root only: contains the database password."
                echo "INVOKER_DATABASE__URL=$DATABASE_URL_NEW"
                [ -z "${HTTPS_PROXY:-}" ] || echo "HTTPS_PROXY=$HTTPS_PROXY"
            } > "$ETC/invoker.env"
        )
        set_state DATABASE "$kind"
        set_state METHOD systemd
        set_state DOMAIN "$DOMAIN"
    fi
    backup

    say "Installing binaries, dashboard and services"
    id invoker >/dev/null 2>&1 || useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin invoker
    # Tried out next to the old one: /tmp may be mounted noexec.
    install -m 0755 "$WORK/invoker-api" /usr/local/bin/invoker-api.new
    /usr/local/bin/invoker-api.new --version >/dev/null \
        || { rm -f /usr/local/bin/invoker-api.new; die "the released invoker-api does not run on this system"; }
    mv /usr/local/bin/invoker-api.new /usr/local/bin/invoker-api
    install -m 0755 "$WORK/invoker-worker" /usr/local/bin/invoker-worker
    install -d -m 0755 /usr/share/invoker
    rm -rf /usr/share/invoker/web.new
    cp -R "$WORK/web" /usr/share/invoker/web.new
    chmod -R u=rwX,go=rX /usr/share/invoker/web.new
    rm -rf /usr/share/invoker/web
    mv /usr/share/invoker/web.new /usr/share/invoker/web
    if [ ! -f "$ETC/config.toml" ]; then
        cat > "$ETC/config.toml" <<TOML
# Written by install-server.sh. Every key that is not here has the default
# shown in deploy/config.example.toml. Secrets belong in invoker.env.
[server]
bind = "127.0.0.1:8080"
frontend_dir = "/usr/share/invoker/web"
trusted_proxy_hops = 1

[agent]
enabled = true
bind = "0.0.0.0:8443"
public_endpoint = "https://$DOMAIN:8443"
server_names = ["$DOMAIN"]

[notifications]
public_url = "https://$DOMAIN"
TOML
    fi
    install -m 0644 "$DEPLOY"/systemd/invoker-{api,worker}.service /etc/systemd/system/
    if have restorecon; then restorecon -R /usr/local/bin/invoker-{api,worker} /usr/share/invoker "$ETC" || true; fi
    systemctl daemon-reload
    systemctl enable -q invoker-api invoker-worker
    # The API applies database migrations, so it goes first.
    systemctl restart invoker-api || true
    wait_ready 8080 || { journalctl -u invoker-api -n 40 --no-pager; die "invoker-api did not become ready, see the log above"; }
    systemctl restart invoker-worker || true
    wait_ready 9091 || { journalctl -u invoker-worker -n 40 --no-pager; die "invoker-worker did not become ready, see the log above"; }
    note "invoker-api and invoker-worker are running"
}

create_admin_systemd() {
    (
        set -a; . "$ETC/invoker.env"; set +a
        /usr/local/bin/invoker-api --config "$ETC/config.toml" create-admin --username "$ADMIN"
    )
}

# ------------------------------------------------------------------ common

create_admin() {
    [ -z "$(state ADMIN)" ] || return 0
    say "Creating the first administrator"
    local file=$ADMIN_PW_FILE
    if [ -z "$file" ]; then
        file=/root/invoker-admin-password.txt
        (umask 077; openssl rand -base64 18 > "$file")
    fi
    "create_admin_$METHOD" < "$file" 2> "$WORK/admin.err" || { cat "$WORK/admin.err" >&2; die "could not create the administrator"; }
    set_state ADMIN "$ADMIN"
}

make_certificate() {
    local ca=$ETC/tls
    if [ -f "$TLS/fullchain.pem" ] && [ -f "$ca/ca.pem" ] \
        && openssl x509 -checkend 2592000 -noout -in "$TLS/fullchain.pem" >/dev/null; then
        return
    fi
    note "creating a private CA and a certificate for $DOMAIN"
    install -d -m 0755 "$ca" "$TLS"
    if [ ! -f "$ca/ca.key" ]; then
        (umask 077; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
            -subj "/CN=Invoker Patch private CA" -keyout "$ca/ca.key" -out "$ca/ca.pem" 2>/dev/null)
        chmod 0644 "$ca/ca.pem"
    fi
    (umask 077; openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -subj "/CN=Invoker Patch server" -keyout "$TLS/privkey.pem" -out "$WORK/tls.csr" 2>/dev/null)
    printf 'subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n' "$SAN" > "$WORK/tls.ext"
    # Browsers refuse server certificates that are valid for longer than 825 days.
    openssl x509 -req -in "$WORK/tls.csr" -CA "$ca/ca.pem" -CAkey "$ca/ca.key" -set_serial "0x$(openssl rand -hex 16)" \
        -days 825 -extfile "$WORK/tls.ext" -out "$TLS/fullchain.pem" 2>/dev/null
    chmod 0644 "$TLS/fullchain.pem"
}

setup_nginx() {
    say "Setting up nginx with TLS"
    if ! have nginx && [ "$PKG" = apt ] && [ ! -e /proc/net/if_inet6 ]; then
        # Without IPv6 in the kernel, the packaged default site stops nginx
        # from starting, and with it the installation of the package.
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q nginx >/dev/null 2>&1 || true
        sed -i 's/^\([[:space:]]*\)listen \[::\]/\1# listen [::]/' /etc/nginx/sites-available/default
        dpkg --configure -a >/dev/null
    fi
    have nginx || pkg_install nginx
    local cert=$TLS_CERT key=$TLS_KEY
    if [ -z "$cert" ]; then
        cert=$(state TLS_CERT) key=$(state TLS_KEY)
    fi
    if [ -n "$cert" ]; then
        # nginx reads the files where they are, so a renewal only needs a reload.
        set_state TLS_CERT "$cert"
        set_state TLS_KEY "$key"
    else
        make_certificate
        cert=$TLS/fullchain.pem key=$TLS/privkey.pem
    fi
    sed -e "s/patch\.example\.com/$DOMAIN/g" -e "s|/etc/ssl/invoker/fullchain.pem|$cert|" -e "s|/etc/ssl/invoker/privkey.pem|$key|" \
        "$DEPLOY/nginx/invoker-patch.conf" > "$WORK/nginx.conf"
    if [ -f "$NGINX_CONF" ] && [ -z "$TLS_CERT" ] && ! cmp -s "$WORK/nginx.conf" "$NGINX_CONF"; then
        install -m 0644 "$WORK/nginx.conf" "$NGINX_CONF.new"
        warn "$NGINX_CONF differs from the shipped example and was kept; compare it with $NGINX_CONF.new"
    else
        install -m 0644 "$WORK/nginx.conf" "$NGINX_CONF"
    fi
    if have getenforce && [ "$(getenforce)" = Enforcing ]; then
        # SELinux: let nginx connect to the API on 127.0.0.1:8080.
        setsebool -P httpd_can_network_connect 1
    fi
    if have restorecon && [ -d "$TLS" ]; then restorecon -R "$TLS" || true; fi
    nginx -t 2> "$WORK/nginx.err" || { cat "$WORK/nginx.err" >&2; die "nginx refuses the configuration"; }
    systemctl enable -q nginx
    systemctl reload-or-restart nginx
    for _ in $(seq 15); do
        curl -fsSk --noproxy '*' --resolve "$DOMAIN:443:127.0.0.1" -o /dev/null "https://$DOMAIN/health/ready" 2>/dev/null && return
        sleep 1
    done
    die "https://$DOMAIN does not answer on this machine; see /var/log/nginx/error.log"
}

setup_firewall() {
    local ports=(8443) p tool=''
    [ "$NGINX" = no ] || ports+=(80 443)
    if have ufw && [[ $(ufw status) == *"Status: active"* ]]; then tool=ufw
    elif have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then tool=firewalld
    else return 0; fi
    if [ "$FIREWALL" = no ]; then
        warn "$tool is active: make sure TCP ${ports[*]} can be reached, or run this again with --open-firewall"
        return 0
    fi
    say "Opening TCP ${ports[*]} in $tool"
    for p in "${ports[@]}"; do
        if [ "$tool" = ufw ]; then ufw allow "$p/tcp" >/dev/null
        else firewall-cmd -q --permanent --add-port="$p/tcp"; fi
    done
    [ "$tool" = ufw ] || firewall-cmd -q --reload
}

"install_${METHOD}_method"
create_admin
[ "$NGINX" = no ] || setup_nginx
setup_firewall
set_state VERSION "$VERSION"

say "Invoker Patch $VERSION is installed"
note "Dashboard:   https://$DOMAIN"
note "User:        $(state ADMIN)"
if [ -z "$ADMIN_PW_FILE" ] && [ -f /root/invoker-admin-password.txt ]; then
    note "Password:    sudo cat /root/invoker-admin-password.txt   (delete the file after you change it)"
fi
if [ "$NGINX" = no ]; then
    note "Proxy:       send HTTPS for $DOMAIN to http://127.0.0.1:8080 (see deploy/nginx/invoker-patch.conf)"
elif [ -z "$(state TLS_CERT)" ]; then
    note "Private CA:  $ETC/tls/ca.pem   (copy it to every host for --api-ca-file)"
fi
note "Agents:      TCP 8443 on this machine must be reachable from every managed host"
if [ "$METHOD" = docker ]; then
    note "Logs:        cd $COMPOSE_DIR && sudo docker compose logs -f api worker"
else
    note "Logs:        sudo journalctl -fu invoker-api -u invoker-worker"
fi
note "Next step:   docs/deployment/install.md, \"Add the first host\""
