# Installation tutorial

[Bahasa Indonesia](install.id.md)

This guide takes a new machine to a running server with its first managed host
and first patch job. One script does the installation, with Docker or with
systemd. To install by hand instead, see the [deployment guide](README.md).

1. [Choose a method](#1-choose-a-method)
2. [Check the requirements](#2-check-the-requirements)
3. [Install the server](#3-install-the-server)
4. [Sign in](#4-sign-in)
5. [Add the first host](#5-add-the-first-host)
6. [Run the first patch job](#6-run-the-first-patch-job)
7. [Upgrade, back up, remove](#7-upgrade-back-up-remove)
8. [Troubleshooting](#8-troubleshooting)

## 1. Choose a method

| | Docker | systemd |
|---|---|---|
| Runs as | Three containers: PostgreSQL, API, worker | Two services and the system's PostgreSQL |
| Server systems | Ubuntu, Debian, RHEL family with Docker Engine | Ubuntu 24.04, Debian 12 and 13, RHEL family 9 and 10 |
| Choose it when | You already run containers, or the system is older | You want plain services and your own PostgreSQL |

Both put nginx with TLS in front, on the machine itself. Use one method per
machine. To try both, use two VMs, or [remove](#remove) the first one with
`--purge` before you install the second.

## 2. Check the requirements

### Server

| | Minimum (trial) | Up to 100 hosts | Up to 1,000 hosts |
|---|---|---|---|
| CPU, x86_64 | 2 cores | 2 cores | 4 cores |
| Memory | 2 GB | 4 GB | 8 GB |
| Free disk (SSD) | 20 GB | 40 GB | 80 GB |

These sizes are recommendations with headroom, based on these measurements:

- The worker peaked at 254 MB of memory during the first download of the vendor
  advisories, which then took 0.9 GB in the database. The download also needs
  about 1 GB of temporary disk space.
- A host with many open findings adds about 7 MB to the database. With 1,000
  such hosts the database was 8.6 GB and the API used less than 100 MB of
  memory. See [capacity](../operations/capacity.md).

### Managed hosts

Any supported system (RHEL family 8 to 10, Debian, Ubuntu LTS) with systemd, on
x86_64 or 64-bit ARM. The agent uses about 8 MB of memory and is limited to
512 MB, for the package manager queries it runs, and a quarter of one core.

### Network

| From | To | Port | For |
|---|---|---|---|
| Browser, managed hosts | Server | TCP 443 | Dashboard and enrollment |
| Managed hosts | Server | TCP 8443 | Agent channel (mutual TLS, must not go through a TLS proxy) |
| Server | Internet | TCP 443 | CVE feeds, downloads from GitHub. An [outbound proxy](../operations/proxy.md) works too |
| Server | Time servers | UDP 123 | Compares the clock, see [Time](../operations/time.md#time-servers-ntp) |
| Managed hosts | Their package repositories | | Updates |

Port 80 only redirects to HTTPS. Clocks must be synchronised: the server
rejects agents whose clock is more than five minutes off.

### Name

Browsers and agents need one name for the server, such as
`patch.example.com`. Without DNS, use the server's fixed IPv4 address, or add
the name to `/etc/hosts` on every machine. The name cannot be changed later
without touching every agent.

## 3. Install the server

Get the installer:

```bash
sudo apt install -y git        # RHEL family: sudo dnf install -y git
git clone https://github.com/InvokerFury/invoker-patch.git
cd invoker-patch
```

Then run **one** of these, with your own name or address:

```bash
# Docker. Leave out --install-docker if Docker Engine is already installed.
sudo ./deploy/scripts/install-server.sh docker --domain patch.example.com --install-docker

# systemd
sudo ./deploy/scripts/install-server.sh systemd --domain patch.example.com
```

It takes a few minutes. The script:

1. checks memory, disk, ports and the operating system before it changes anything;
2. gets the latest release (for systemd it checks the SHA-256 checksums, and the
   signature if `cosign` is installed);
3. creates the database with a random password;
4. starts the API and the worker and waits until they are healthy;
5. creates the administrator `admin` with a random password;
6. sets up nginx with a certificate from a new private CA.

If it stops with an error, fix the cause and run the same command again.

### Options

| Option | Use |
|---|---|
| `--version X.Y.Z` | Install this release instead of the latest |
| `--tls-cert FILE --tls-key FILE` | Use your own certificate, see below |
| `--open-firewall` | Open 80, 443 and 8443 in an active ufw or firewalld |
| `--no-nginx` | Use your own TLS proxy in front of `127.0.0.1:8080` |
| `--admin-user`, `--admin-password-file` | Choose the first administrator yourself |
| `--artifacts DIR` | systemd without internet access: take `SHA256SUMS`, `invoker-server-*.tar.gz` and `invoker-web-*.tar.gz` from a directory |
| `INVOKER_DATABASE_URL=postgres://...` | systemd: environment variable for an existing PostgreSQL 15+ database |

### A certificate that browsers trust

The private CA is fine for a trial, but browsers warn about it. With a public
name, get a certificate first, for example from Let's Encrypt while port 80 is
free, and pass the files:

```bash
sudo certbot certonly --standalone -d patch.example.com
sudo ./deploy/scripts/install-server.sh systemd --domain patch.example.com \
  --tls-cert /etc/letsencrypt/live/patch.example.com/fullchain.pem \
  --tls-key  /etc/letsencrypt/live/patch.example.com/privkey.pem
```

nginx reads the files where they are. After a renewal, run
`systemctl reload nginx`. Note that `--standalone` needs port 80 again to
renew; certbot's `--webroot` or DNS methods avoid that.

### Where things are

| | Docker | systemd |
|---|---|---|
| Settings | `/opt/invoker-patch/deploy/docker/.env` | `/etc/invoker/config.toml`, secrets in `invoker.env` |
| Data | Docker volumes `invoker-patch_*` | PostgreSQL database `invoker`, `/var/lib/invoker` |
| Apply changed settings | `sudo docker compose up -d --no-build` | `sudo systemctl restart invoker-api invoker-worker` |
| Status | `sudo docker compose ps` | `systemctl status invoker-api invoker-worker` |
| Logs | `sudo docker compose logs -f api worker` | `sudo journalctl -fu invoker-api -u invoker-worker` |

Run the `docker compose` commands in `/opt/invoker-patch/deploy/docker`.
Certificates are in `/etc/ssl/invoker`, the private CA is in `/etc/invoker/tls`,
and the nginx site is `/etc/nginx/conf.d/invoker-patch.conf`.

## 4. Sign in

1. Read the password: `sudo cat /root/invoker-admin-password.txt`
2. Open `https://patch.example.com`. With the private CA the browser shows a
   warning; continue, or import `/etc/invoker/tls/ca.pem` into the browser.
3. Sign in as `admin`, change the password, then delete the file:
   `sudo rm /root/invoker-admin-password.txt`
4. Open **Users → Add user** and create a second administrator, for example
   `approver`. Whoever creates a patch job cannot approve it.
5. Open **CVE Intelligence** and wait for the sources. Vendor advisories took
   about 5 minutes in our test. NVD takes about 20 minutes on the first run.

## 5. Add the first host

1. In the dashboard open **Enroll Hosts**, name the token, set how many hosts may
   use it, and click **Create token**. Copy the secret and the CA fingerprint:
   they are shown once.
2. With the private CA, copy `/etc/invoker/tls/ca.pem` from the server to the
   host, for example with `scp`. Never copy `ca.key`.
3. On the host:

   ```bash
   V=0.11.0
   AGENT=invoker-agent-$V-$(uname -m)-linux-musl
   BASE=https://github.com/InvokerFury/invoker-patch/releases/download/v$V
   curl -fLO $BASE/$AGENT -fLO $BASE/invoker-deploy-$V.tar.gz -fLO $BASE/SHA256SUMS
   sha256sum --check --ignore-missing SHA256SUMS
   chmod +x $AGENT && tar xzf invoker-deploy-$V.tar.gz

   sudo INVOKER_ENROLL_TOKEN='ipe_...' ./deploy/scripts/install-agent.sh \
     --binary ./$AGENT \
     --server https://patch.example.com \
     --ca-fingerprint '<fingerprint from the dashboard>' \
     --api-ca-file ./ca.pem
   ```

   Leave out `--api-ca-file` if the server has a publicly trusted certificate.

The host appears online under **Hosts** within a minute, with its packages and
services. More about the agent: [agent.md](agent.md).

## 6. Run the first patch job

Use a non-production host with a fresh VM snapshot. Rollback is not automatic.

1. As `admin`, open **Patch Jobs → New patch job**, choose **Security updates
   only** and the host, and click **Plan job**. This is a dry-run.
2. Check the list of packages that would change.
3. As `approver`, in another browser, open the job and approve it.
4. Click **Start rollout**. The job is done when the host is **verified**, which
   means that a new inventory confirmed the installed versions.

Maintenance windows, canaries, kernel updates and reboots are in
[patching](../operations/patching.md). Every page is explained in the
[user guide](../guide/README.md).

## 7. Upgrade, back up, remove

### Upgrade

```bash
cd invoker-patch && git pull
sudo ./deploy/scripts/install-server.sh docker --version X.Y.Z      # or systemd
```

The script first backs up the database and keys to `/var/backups/invoker`.
Settings and data stay. An older version cannot be installed over a newer one,
because the database only migrates forward. Without `--version` the command
repairs the installed version. Upgrade the server before the agents.

### Back up

For systemd, as root in the repository:

```bash
(set -a; . /etc/invoker/invoker.env; set +a
 DATABASE_URL=$INVOKER_DATABASE__URL deploy/scripts/backup.sh --state /var/lib/invoker /var/backups/invoker)
```

For Docker, as root in `/opt/invoker-patch/deploy/docker`:

```bash
umask 077; mkdir -p /var/backups/invoker
docker compose exec -T db pg_dump -U invoker -Fc --no-owner invoker > /var/backups/invoker/invoker.dump
docker compose exec -T api tar -C /var/lib/invoker -czf - pki secrets > /var/backups/invoker/invoker-state.tar.gz
```

Keep a copy on another machine. Restoring is described in
[disaster recovery](../operations/disaster-recovery.md).

### Remove

```bash
sudo ./deploy/scripts/install-server.sh uninstall                 # keeps settings and data
sudo ./deploy/scripts/install-server.sh uninstall --purge --yes   # deletes them for good
```

Backups and the nginx, PostgreSQL and Docker packages stay. To remove an agent,
see [agent.md](agent.md#uninstall).

## 8. Troubleshooting

| Problem | What to do |
|---|---|
| `port ... is already in use` | Another service has the port. Stop it, or use `--no-nginx` if it is your own proxy on 80 and 443. |
| `offers PostgreSQL 14` (Ubuntu 22.04) | Use the Docker method, or set `INVOKER_DATABASE_URL`. |
| The dashboard does not open from another machine | Check the name with `ping`, and TCP 443 in the firewall or cloud security group. |
| The agent reports a certificate error while enrolling | Pass the right `ca.pem` with `--api-ca-file`, and use exactly the name given to `--domain`. |
| The host enrolls but stays offline | TCP 8443 is blocked or goes through a TLS proxy. Test with `nc -vz patch.example.com 8443`, then read `journalctl -u invoker-agent`. |
| A CVE source is `failed` | The worker retries by itself, first after 5 minutes. Up to 0.2.0 two sources could block each other during the very first load, so one failure there is normal. If it keeps failing, check HTTPS access to the internet and the worker log. |
| Vendor sources fail with `Read-only file system` | A Docker installation of 0.2.0 made without this script. Update `docker-compose.yml` from the repository, which gives the worker a temporary volume. |
| Forgot the administrator password | Another administrator can set a temporary one through the [API](../guide/README.md#20-api). If there is none, create a new administrator with `create-admin`, see the [deployment guide](README.md). |

For a problem report, include the output of the script, the logs from
[Where things are](#where-things-are) and `cat /etc/os-release`. Remove tokens
and passwords first.
