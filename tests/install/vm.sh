#!/bin/bash
# Follows docs/deployment/install.md in a real virtual machine: Rocky Linux 9
# with SELinux enforcing and an active firewall. Installs the latest release,
# upgrades it to the files in $ART, then runs vm.py from outside the machine,
# which patches its kernel and lets it reboot.
#   sudo ART=art tests/install/vm.sh systemd|docker
#
# Needs KVM. Changes /etc/hosts and installs QEMU: only for throwaway machines.
#
# Expects in $ART: invoker-api, invoker-worker, invoker-agent, web/
set -euo pipefail
METHOD=${1:?systemd or docker}
ART=$(realpath "${ART:?directory with the built files}")
ROOT=$(realpath "$(dirname "$0")/../..")
NAME=patch.invoker.test
WORK=/opt/invoker-install-test
IMAGE=ghcr.io/invokerfury/invoker-patch
# An older minor release on purpose, so that a newer kernel is always waiting.
VM_URL=https://dl.rockylinux.org/vault/rocky/9.5/images/x86_64
VM_IMAGE=Rocky-9-GenericCloud-Base.latest.x86_64.qcow2
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
[ -e /dev/kvm ] || { echo "this machine has no KVM" >&2; exit 1; }
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)
install -d -m 0700 "$WORK"
chmod +x "$ART"/invoker-*

echo "== virtual machine"
apt-get update -qq
apt-get install -y -qq qemu-system-x86 qemu-utils cloud-image-utils >/dev/null
curl -fsSL --retry 5 -o "$WORK/$VM_IMAGE" "$VM_URL/$VM_IMAGE"
curl -fsSL --retry 5 -o "$WORK/CHECKSUM" "$VM_URL/CHECKSUM"
want=$(sed -n "s/^SHA256 ($VM_IMAGE) = //p" "$WORK/CHECKSUM")
[ -n "$want" ] || { echo "$VM_IMAGE is not in CHECKSUM" >&2; cat "$WORK/CHECKSUM" >&2; exit 1; }
echo "$want  $WORK/$VM_IMAGE" | sha256sum --check --quiet
qemu-img create -q -f qcow2 -b "$WORK/$VM_IMAGE" -F qcow2 "$WORK/disk.qcow2" 40G
ssh-keygen -q -t ed25519 -N '' -f "$WORK/ssh"
# GitHub's runners have a default ACL on /opt that makes new files readable.
chmod 0600 "$WORK/ssh"
cat > "$WORK/user-data" <<YAML
#cloud-config
hostname: patch-vm
disable_root: false
users:
  - name: root
    ssh_authorized_keys: ["$(cat "$WORK/ssh.pub")"]
YAML
printf 'instance-id: vm-test\nlocal-hostname: patch-vm\n' > "$WORK/meta-data"
cloud-localds "$WORK/seed.img" "$WORK/user-data" "$WORK/meta-data"
qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 6144 -display none -daemonize \
    -serial "file:$WORK/console.log" -pidfile "$WORK/qemu.pid" \
    -drive "file=$WORK/disk.qcow2,if=virtio" -drive "file=$WORK/seed.img,if=virtio,format=raw" \
    -device virtio-net-pci,netdev=n0 \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:443-:443,hostfwd=tcp:127.0.0.1:8443-:8443"
cat > "$WORK/ssh.conf" <<CONF
Host vm
  HostName 127.0.0.1
  Port 2222
  User root
  IdentityFile $WORK/ssh
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  LogLevel ERROR
  ConnectTimeout 5
CONF
in_vm() { ssh -F "$WORK/ssh.conf" vm "$@"; }
for _ in $(seq 60); do in_vm true 2>/dev/null && break; sleep 3; done
in_vm true || { tail -50 "$WORK/console.log"; exit 1; }
in_vm 'cloud-init status --wait >/dev/null; dnf install -y -q firewalld tar audit >/dev/null && systemctl enable -q --now firewalld auditd
    echo "127.0.0.1 '$NAME'" >> /etc/hosts
    . /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), SELinux $(getenforce), firewall $(firewall-cmd --state 2>&1)"
    [ "$(getenforce)" = Enforcing ] && firewall-cmd -q --state'
tar -C "$ROOT" -czf - deploy | in_vm 'mkdir -p /opt/src && tar -C /opt/src --no-same-owner -xzf -'

echo "== install the latest release"
options=(--domain "$NAME" --open-firewall)
[ "$METHOD" = systemd ] || options+=(--install-docker)
in_vm /opt/src/deploy/scripts/install-server.sh "$METHOD" "${options[@]}"
grep -q " $NAME\$" /etc/hosts || echo "127.0.0.1 $NAME" >> /etc/hosts
in_vm cat /etc/invoker/tls/ca.pem > "$WORK/ca.pem"
in_vm cat /root/invoker-admin-password.txt | tr -d '\n' > "$WORK/admin.pw"
# From outside the machine, through its firewall.
curl -fsS --cacert "$WORK/ca.pem" "https://$NAME/health/ready"; echo

echo "== upgrade to this build ($VERSION)"
if [ "$METHOD" = systemd ]; then
    rel=$WORK/release
    mkdir -p "$rel"
    tar -C "$ART" -czf "$rel/invoker-server-$VERSION-x86_64-linux-gnu.tar.gz" invoker-api invoker-worker
    tar -C "$ART" -czf "$rel/invoker-web-$VERSION.tar.gz" web
    (cd "$rel" && sha256sum ./*.tar.gz | sed 's# \./# #' > SHA256SUMS)
    tar -C "$rel" -cf - . | in_vm 'mkdir -p /opt/release && tar -C /opt/release --no-same-owner -xf -'
    in_vm /opt/src/deploy/scripts/install-server.sh systemd --version "$VERSION" --artifacts /opt/release
else
    # The runtime stage of the shipped Dockerfile around the files built before.
    sed -n '/ AS runtime$/,$p' "$ROOT/deploy/docker/Dockerfile" | sed -e 's#--from=build /out/invoker-api /out/invoker-worker#invoker-api invoker-worker#' -e 's#--from=build /out/web#web#' > "$WORK/Dockerfile"
    docker build -q -t "$IMAGE:v$VERSION" -f "$WORK/Dockerfile" "$ART"
    docker save "$IMAGE:v$VERSION" | gzip -1 | in_vm 'gunzip | docker load'
    in_vm /opt/src/deploy/scripts/install-server.sh docker --version "$VERSION"
fi
curl -fsS --cacert "$WORK/ca.pem" "https://$NAME/health/ready"; echo

echo "== a second administrator, who approves"
openssl rand -base64 24 | tr -d '\n' > "$WORK/approver.pw"
if [ "$METHOD" = systemd ]; then
    in_vm 'set -a; . /etc/invoker/invoker.env; set +a; invoker-api --config /etc/invoker/config.toml create-admin --username approver' < "$WORK/approver.pw"
else
    in_vm 'cd /opt/invoker-patch/deploy/docker && docker compose exec -T api invoker-api create-admin --username approver' < "$WORK/approver.pw"
fi
in_vm 'cat > /root/invoker-agent && chmod +x /root/invoker-agent' < "$ART/invoker-agent"
