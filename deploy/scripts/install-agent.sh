#!/bin/sh
# Install the Invoker Patch agent from a local binary and enroll this host.
#
#   sudo INVOKER_ENROLL_TOKEN=ipe_... ./install-agent.sh \
#       --binary ./invoker-agent --server https://patch.example.com \
#       --ca-fingerprint <sha256 shown when the token was created> \
#       [--release-key <base64 public release key>]   # enables self-update
#
# Replace the program and the systemd units of an enrolled host, which keeps
# its identity and configuration:
#
#   sudo ./install-agent.sh --upgrade --binary ./invoker-agent
#
# Enroll a host again, for example after it was revoked: the first command with
# a new token and --reenroll. The host keeps its history on the server. A clone
# of an enrolled machine becomes its own host; add --new-identity if the original
# is switched off.
#
# A host behind a proxy, with either of the first two commands (--upgrade can
# also change or, with an empty value, remove it):
#
#   --proxy http://proxy.example.com:3128          # to the Invoker Patch server
#   --package-proxy http://proxy.example.com:3128  # for dnf, yum and apt-get
#   --no-proxy localhost,mirror.example.com        # reached without a proxy
#
# With a password in the address, set INVOKER_AGENT_PROXY and
# INVOKER_PACKAGE_PROXY instead of the options.
#
# The token is read from the environment so it does not show up in `ps`
# or shell history. Nothing is downloaded by this script.
set -eu

BINARY=""
SERVER=""
FINGERPRINT=""
API_CA=""
RELEASE_KEYS=""
UPGRADE=""
REENROLL=""
NEW_IDENTITY=""
# "keep" leaves agent.toml as it is.
PROXY="${INVOKER_AGENT_PROXY-keep}"
PACKAGE_PROXY="${INVOKER_PACKAGE_PROXY-keep}"
NO_PROXY_LIST="keep"
while [ $# -gt 0 ]; do
    case "$1" in
        --binary) BINARY="$2"; shift 2 ;;
        --server) SERVER="$2"; shift 2 ;;
        --ca-fingerprint) FINGERPRINT="$2"; shift 2 ;;
        --api-ca-file) API_CA="$2"; shift 2 ;;
        --upgrade) UPGRADE=yes; shift ;;
        --reenroll) REENROLL=yes; shift ;;
        --new-identity) REENROLL=yes; NEW_IDENTITY=yes; shift ;;
        --proxy) PROXY="$2"; shift 2 ;;
        --package-proxy) PACKAGE_PROXY="$2"; shift 2 ;;
        --no-proxy) NO_PROXY_LIST="$2"; shift 2 ;;
        --release-key) RELEASE_KEYS="$RELEASE_KEYS $2"; shift 2 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
[ -n "$BINARY" ] && [ -x "$BINARY" ] || { echo "--binary must point to the invoker-agent executable" >&2; exit 2; }
"$BINARY" --version >/dev/null 2>&1 || { echo "$BINARY does not run on this host ($(uname -m)); use the invoker-agent build for this processor" >&2; exit 1; }
if [ -n "$UPGRADE" ]; then
    [ -z "$SERVER$FINGERPRINT$API_CA$REENROLL" ] || { echo "--upgrade keeps the enrollment; leave out --server, --ca-fingerprint, --api-ca-file and --reenroll" >&2; exit 2; }
    [ -f /etc/invoker-agent/agent.toml ] || { echo "no agent is installed on this host; run without --upgrade" >&2; exit 2; }
else
    [ -n "$SERVER" ] || { echo "--server is required" >&2; exit 2; }
    [ -n "$FINGERPRINT" ] || { echo "--ca-fingerprint is required" >&2; exit 2; }
    [ -n "${INVOKER_ENROLL_TOKEN:-}" ] || { echo "set INVOKER_ENROLL_TOKEN" >&2; exit 2; }
    STATE_DIR=$(sed -n 's/^state_dir *= *"\(.*\)".*/\1/p' /etc/invoker-agent/agent.toml 2>/dev/null || true)
    if [ -z "$REENROLL" ] && [ -f "${STATE_DIR:-/var/lib/invoker-agent}/identity.json" ]; then
        echo "this host is already enrolled; nothing was changed. Add --reenroll to enroll it again, or use --upgrade to replace only the program" >&2
        exit 2
    fi
fi
for k in $RELEASE_KEYS; do
    printf '%s' "$k" | grep -Eq '^[A-Za-z0-9+/]{43}=$' || { echo "--release-key must be a base64 Ed25519 public key" >&2; exit 2; }
done

for p in "$PROXY" "$PACKAGE_PROXY"; do
    case "$p" in keep|"") continue ;; esac
    printf '%s' "$p" | grep -Eq '^https?://[A-Za-z0-9._~:@%+-]+/?$' || { echo "a proxy must look like http://proxy.example.com:3128 (encode special characters in a password, for example %40 for @)" >&2; exit 2; }
done
case "$NO_PROXY_LIST" in keep) ;; *)
    printf '%s' "$NO_PROXY_LIST" | grep -Eq '^[][A-Za-z0-9.,:/_*-]*$' || { echo "--no-proxy is a list of names and addresses with commas" >&2; exit 2; } ;;
esac

SRC_DIR=$(dirname "$0")
install -d -m 0755 /etc/invoker-agent
TOML=/etc/invoker-agent/agent.toml
[ -f "$TOML" ] || install -m 0644 "$SRC_DIR/../agent/agent.example.toml" "$TOML"

# Changes go into a copy, which must be valid before anything is replaced.
NEW=$(mktemp "$TOML.XXXXXX")
trap 'rm -f "$NEW"' EXIT
cat "$TOML" > "$NEW"
[ -z "$(tail -c1 "$NEW")" ] || echo >> "$NEW"

# set_key NAME VALUE: replace, add or (with an empty value) remove a setting,
# also a list over several lines.
set_key() {
    awk -v key="$1" '
        skip { if ($0 ~ /\]/) skip = 0; next }
        $0 ~ "^[ \t]*" key "[ \t]*=" { if ($0 ~ /=[ \t]*\[/ && $0 !~ /\]/) skip = 1; next }
        { print }' "$NEW" > "$NEW.2"
    cat "$NEW.2" > "$NEW"
    rm -f "$NEW.2"
    [ -z "$2" ] || printf '%s = %s\n' "$1" "$2" >> "$NEW"
}

if [ -n "$RELEASE_KEYS" ]; then
    list=""
    for k in $RELEASE_KEYS; do list="$list${list:+, }\"$k\""; done
    set_key release_keys "[$list]"
fi
[ "$PROXY" = keep ] || set_key proxy "${PROXY:+\"$PROXY\"}"
[ "$PACKAGE_PROXY" = keep ] || set_key package_proxy "${PACKAGE_PROXY:+\"$PACKAGE_PROXY\"}"
if [ "$NO_PROXY_LIST" != keep ]; then
    list=$(printf '%s' "$NO_PROXY_LIST" | tr ',' '\n' | sed '/^$/d; s/.*/"&"/' | paste -sd, -)
    set_key no_proxy "${list:+[$list]}"
fi
# Agents before 0.6 have neither the proxy settings nor this check.
if [ "$PROXY$PACKAGE_PROXY$NO_PROXY_LIST" != keepkeepkeep ]; then
    "$BINARY" check-config --help >/dev/null 2>&1 || { echo "the proxy options need agent 0.6 or later; nothing was changed" >&2; exit 2; }
    "$BINARY" --config "$NEW" check-config || { echo "nothing was changed" >&2; exit 2; }
fi
# The proxy addresses may hold a password: then only root reads the file.
if [ "$PROXY$PACKAGE_PROXY" = keepkeep ]; then chmod --reference="$TOML" "$NEW"; else chmod 0600 "$NEW"; fi
mv -f "$NEW" "$TOML"

install -m 0755 "$BINARY" /usr/local/bin/invoker-agent
install -m 0644 "$SRC_DIR/../systemd/invoker-agent.service" /etc/systemd/system/invoker-agent.service
install -m 0644 "$SRC_DIR/../systemd/invoker-agent-exec@.service" /etc/systemd/system/invoker-agent-exec@.service
install -m 0644 "$SRC_DIR/../systemd/invoker-agent-rollback.service" /etc/systemd/system/invoker-agent-rollback.service

if [ -n "$UPGRADE" ]; then
    systemctl daemon-reload
    systemctl restart invoker-agent
    systemctl --no-pager --lines=5 status invoker-agent || true
    exit 0
fi

set -- --server "$SERVER" --ca-fingerprint "$FINGERPRINT"
[ -n "$API_CA" ] && set -- "$@" --api-ca-file "$API_CA"
[ -n "$REENROLL" ] && set -- "$@" --force
[ -n "$NEW_IDENTITY" ] && set -- "$@" --new-identity
/usr/local/bin/invoker-agent --config /etc/invoker-agent/agent.toml enroll "$@"

systemctl daemon-reload
systemctl enable invoker-agent
# A running agent still uses the old identity.
systemctl restart invoker-agent
systemctl --no-pager --lines=5 status invoker-agent || true
