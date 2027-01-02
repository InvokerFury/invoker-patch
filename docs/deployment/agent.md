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

- Hostname (running and configured), machine-id, VM UUID from the firmware,
  boot id, kind of hypervisor, MAC addresses of network cards, OS release, kernel, architecture, CPU model and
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
  connections, and the processes with the highest use (pid and name). All of it
  comes from `/proc`, `/sys` and `statvfs`; no command runs, and no command line,
  address or port is reported. See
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
  The host keeps its history, see [Identity](#identity).

## Identity

A host is its **agent UUID**. The server makes it at enrollment, the client
certificate carries it, and the agent keeps it in `identity.json` through
restarts, reboots, upgrades, a new name and a new machine-id. Nothing else
identifies a host: machine-id, VM UUID, host name and addresses can all be the
same on two machines, and two hosts are never merged because of them.

| Situation | Result |
|---|---|
| Clones of a template **without** an enrolled agent, also with the same machine-id or name | Each enrolls as its own host. Shared values show as *Shared identity* |
| Clones of a machine **with** an enrolled agent | The clone has a copy of the certificate. Its reports are refused and the host shows *Identity conflict* until the clone is enrolled as its own host |
| The host is renamed | The new name shows after the next heartbeat. Same host |
| The machine-id changes | Same host, with an entry under *Changes* |
| The server moves and gets another VM UUID | Refused while the old one still reports. Goes on by itself once nothing was heard of the old one for `agent.offline_after_secs` (3 minutes), or for three heartbeats if that is longer |
| `--reenroll` on the same machine | Same host. The agent proves that it has the key of the earlier certificate |
| `--reenroll` on a clone | A new host |
| The disk is lost, or the agent was removed with its files | *Hosts > the host > Identity > Create recovery token*, then run the command shown there. Without it the machine becomes a new host |

To prepare a template, install the agent without enrolling it, or remove the
files before you turn the machine into a template:

```sh
systemctl disable --now invoker-agent
rm -rf /var/lib/invoker-agent
truncate -s 0 /etc/machine-id      # systemd makes a new one at the next boot
```

To repair a clone that was made with an enrolled agent, run this on the clone
with a new token:

```sh
sudo INVOKER_ENROLL_TOKEN=ipe_... deploy/scripts/install-agent.sh --reenroll \
    --binary ./invoker-agent --server https://patch.example.com --ca-fingerprint <fingerprint>
```

If the original is switched off at that moment, the server cannot tell that
this is a clone: add `--new-identity`.

### Machines that are missing from the list

Before 0.11, clones of one template could share a single host: 16 machines, for
example, then show as 8 hosts. The upgrade alone does not bring the others back.

1. Upgrade the server and the worker, then the agent on **every** machine with
   `install-agent.sh --upgrade`, also on the missing ones.
2. Find the missing machines: those whose name is not under **Hosts**, and those
   shown as *Refused* on the *Identity* tab of a host (filter **Identity problem**
   in the list). If two machines took turns as one host, the one that is not
   refused stays that host.
3. Create one token under **Enroll Hosts**, with as many uses as machines are missing.
4. Run the commands shown there on **one** missing machine, with `--new-identity`
   added at the end. It makes a new host in every case, so do not run it on a
   machine that the list already shows: that one would start again without its history.
5. The list now has one host more. Repeat step 4 on the others.

### How a copy is found

With every request the agent sends the boot id, the
machine-id, the VM UUID and the name of the system it runs on. Two running
systems never share a boot id. A system with another VM UUID is refused at its
first request while the original reports. Where there is no UUID (containers,
some physical machines) the name is used in its place. If these are the same
too, the first report of the copy looks like a reboot, and it is refused as
soon as the original reports again, usually within a minute.

Agents before 0.11 do not send this. Until both the original and its clones are
upgraded, clones with a copied certificate still mix in one host.

A container does not report the UUID of the machine it runs on. UUIDs that
firmware vendors leave in place of a real one (all zeros, for example) count as
missing.

On the *Identity* tab an administrator with *agents.enroll* can mark warnings
as reviewed, or decide that the refused machine is the right one. Nothing there
merges or deletes a host. If the certificate of the refused machine was replaced
in the meantime, it cannot be made the host that way: give it a recovery token.
A replaced key does not continue a host either. Every action is in the audit log
(`agents.identity_conflict`, `agents.identity_review`, `agents.identity_adopt`).

### Check it

```sh
sudo invoker-agent status                     # agent id, certificate, machine id, VM UUID, boot id
journalctl -u invoker-agent | grep identity   # "another machine reports with the identity of this host"
```

On the server, hosts that share a machine-id:

```sql
SELECT machine_id, array_agg(hostname) FROM agents WHERE status = 'active'
GROUP BY tenant_id, machine_id HAVING count(*) > 1;
```

Over the API: `GET /api/v1/hosts?identity_problem=true` and
`GET /api/v1/hosts/{id}/identity`.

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
- If the server answers 409 `identity_in_use`, another machine reports with the
  same certificate. The agent says so in its log and tries every two minutes.
- The agent warns when its clock differs from the server by more than two
  minutes; requests more than five minutes off are rejected (replay window).

## Commands

| Command | Purpose |
|---|---|
| `invoker-agent enroll` | One-time enrollment |
| `invoker-agent run` | Daemon (systemd) |
| `invoker-agent collect` | Print the inventory report as JSON without sending it |
| `invoker-agent status` | Show identity, certificate expiry and spool state. Needs root |

Logging uses `RUST_LOG` (default `info`) and goes to the journal.

## Uninstall

```sh
systemctl disable --now invoker-agent
rm -rf /var/lib/invoker-agent /etc/invoker-agent /etc/systemd/system/invoker-agent.service /etc/systemd/system/invoker-agent-exec@.service /etc/systemd/system/invoker-agent-rollback.service /usr/local/bin/invoker-agent
systemctl daemon-reload
```

Then revoke the host in the dashboard. To install the agent again on the same
host, create a recovery token on its *Identity* tab first; with any other token it
becomes a new host.

## Self-update

Agents can install signed releases and roll back automatically. See
[agent updates](../operations/agent-updates.md). Pass `--release-key` to
`install-agent.sh` to enable it; without release keys an agent refuses updates.
