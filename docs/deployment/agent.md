# Linux agent

`invoker-agent` is a single static-ish Rust binary (about 6 MB, release
build) that runs on every managed host. It only makes outbound connections
and never accepts commands from the network (ADR-0004).

Measured on Ubuntu 24.04 with 846 packages (release build): 8 MB resident
memory, one thread, a full inventory collection and upload in under 100 ms.

The package manager queries run inside the agent's service and count towards its
memory limit of 512 MB. On Rocky Linux 9 with EPEL, `dnf` peaked at about 150 MB.
A query that is killed at the limit is reported as an error of the update check,
and the agent keeps running (systemd 243 or newer).

## Supported systems

| Family | Distributions | Package query | Reboot detection |
|---|---|---|---|
| RPM | RHEL 8/9/10, Rocky, AlmaLinux, Oracle Linux, CentOS Stream | `rpm -qa --qf ...` | `needs-restarting -r`, else running vs newest installed kernel |
| Debian | Debian, Ubuntu LTS | `dpkg-query -W -f ...` | `/var/run/reboot-required` |

DNF is preferred over YUM where both exist. The distribution is read from
`/etc/os-release` (`ID`, then `ID_LIKE`).

## What is collected

- Hostname, machine-id, OS release, kernel, architecture, CPU model and
  cores, memory, mounted disks (real filesystems only), non-loopback IPs,
  uptime and load.
- Every installed package: name, epoch, version, release, architecture,
  install time (RPM) and source package.
- Running and failed systemd services: name, description and state. Units
  started with `systemd-run` are sent without a description, because systemd
  puts their command line there.
- Docker containers and images, when `/run/docker.sock` exists: names, image,
  state, health, published ports, Compose project, image tags, size and date.
  The agent only makes three fixed read requests to the local engine. It
  leaves out environment variables, commands, mounts and other labels,
  because they often hold credentials.
- Resource use, every minute by default: CPU (total and each core), load, memory,
  swap, pressure, disks, filesystems, network interfaces and the number of TCP
  connections. All of it comes from `/proc`, `/sys` and `statvfs`; no command
  runs and no process, address or port is reported. See
  [host metrics](../operations/host-metrics.md).
- Whether OpenSCAP and its content are installed, for
  [CIS benchmark scans](../operations/benchmarks.md).
- Configured repositories from `/etc/yum.repos.d/*.repo`,
  `/etc/apt/sources.list`, `sources.list.d/*.list` and deb822 `*.sources`.
  Credentials and query strings are removed from URLs before sending.

## Available updates

The agent reports every update the host's configured repositories offer,
using only cached metadata. It never refreshes metadata or changes packages.

| Family | Command | Security classification |
|---|---|---|
| RPM | `dnf -q -C check-update`, then `dnf -q -C updateinfo list --updates` (DNF 4 and 5) | vendor advisory type and severity (RHSA/RLSA/ALSA/ELSA...) |
| Debian | `apt-get -s dist-upgrade` (simulation, no locking) | origin is a `-security` suite; USN/DSA mapping comes with CVE intelligence |

Metadata is refreshed by the OS (`dnf-makecache.timer`, `apt-daily.timer`)
and by every dry-run of a patch job.
The report carries the metadata age, and the dashboard flags hosts whose
data is missing or older than 7 days as "stale update data". If no cache
exists the host shows `unavailable` rather than "up to date".

The agent runs only the fixed, read-only commands above, with an empty
environment and `LC_ALL=C`. No value received from the server is ever
placed on a command line.

## Install

1. In the dashboard (or `POST /api/v1/enrollment-tokens`) create an
   enrollment token. Note the token secret and the agent CA fingerprint.
2. Copy the `invoker-agent` binary for the host's processor (`uname -m`:
   `x86_64` or `aarch64`) and the `deploy/` directory to the host,
   then run:

   ```sh
   sudo INVOKER_ENROLL_TOKEN=ipe_... deploy/scripts/install-agent.sh \
       --binary ./invoker-agent \
       --server https://patch.example.com \
       --ca-fingerprint <fingerprint>
   ```

   The script installs the binary, `/etc/invoker-agent/agent.toml` and the
   systemd unit, enrolls, and starts the service.

To upgrade a host by hand, run the script of the new version with
`sudo deploy/scripts/install-agent.sh --upgrade --binary ./invoker-agent`. It
replaces the program and the systemd units and keeps identity and configuration.

Manual equivalent:

```sh
invoker-agent enroll --server https://patch.example.com --ca-fingerprint <fp>   # token from INVOKER_ENROLL_TOKEN
systemctl enable --now invoker-agent
invoker-agent status
```

`--api-ca-file` adds a private CA for the public API certificate. Plain
`http://` is accepted only for a loopback server (development).

Behind a proxy, add `--proxy` (to the server) and `--package-proxy` (for dnf, yum and apt-get), see [Outbound proxy](../operations/proxy.md#agents).

## Enrollment and trust

- The agent generates its P-256 key locally. Only a CSR is sent.
- The server returns a client certificate, the agent CA and the mTLS
  endpoint. If `--ca-fingerprint` is given and does not match, nothing is
  saved. Without it the agent trusts the CA delivered over the verified
  HTTPS API and logs the fingerprint.
- State lives in `/var/lib/invoker-agent` (mode 0700, files 0600):
  `agent.key`, `agent.crt`, `agent-ca.crt`, `identity.json`, and at most one
  spooled report.
- Enrolling again, for example after the host was revoked, needs a new token
  and `install-agent.sh --reenroll` (`--force` for `invoker-agent enroll`).
  The server recognises the host by machine-id and keeps its history.

## Runtime behaviour

| Task | When | On failure |
|---|---|---|
| Heartbeat | every `heartbeat_interval_secs` (server setting, 15-3600 s) | retry with backoff 5 s to 5 min |
| Inventory | at start, every `inventory_interval_secs` (300-86400 s), or when the server asks | report saved to the offline spool, retried with backoff |
| Metrics | sampled every `metrics_interval_secs` (server setting, 15-3600 s, 0 = off), sent after a heartbeat | the last 120 samples are kept in memory and sent later |
| Certificate renewal | when a third of the validity (max 10 days) remains; checked hourly | retried every 5 min |

- Renewal rotates the key. The server revokes the old certificate as soon
  as the new one is used, so a failed save never locks the agent out.
- The spool holds only the newest undelivered report; a fresh collection
  supersedes it. A report the server refuses (HTTP 4xx) is dropped.
- If the server answers 401 (agent revoked or certificate unknown) the
  agent keeps running but only checks every 15 minutes.
- The agent warns when its clock differs from the server by more than two
  minutes; requests more than five minutes off are rejected (replay window).

## Commands

| Command | Purpose |
|---|---|
| `invoker-agent enroll` | One-time enrollment |
| `invoker-agent run` | Daemon (systemd) |
| `invoker-agent collect` | Print the inventory report as JSON without sending it |
| `invoker-agent status` | Show identity, certificate expiry and spool state |

Logging uses `RUST_LOG` (default `info`) and goes to the journal.

## Uninstall

```sh
systemctl disable --now invoker-agent
rm -rf /var/lib/invoker-agent /etc/invoker-agent /etc/systemd/system/invoker-agent.service /etc/systemd/system/invoker-agent-exec@.service /etc/systemd/system/invoker-agent-rollback.service /usr/local/bin/invoker-agent
systemctl daemon-reload
```

Then revoke the host in the dashboard. Do not revoke it when you install the
agent again: enrolling replaces the old certificate.

## Self-update

Agents can install signed releases and roll back automatically. See
[agent updates](../operations/agent-updates.md). Pass `--release-key` to
`install-agent.sh` to enable it; without release keys an agent refuses updates.
