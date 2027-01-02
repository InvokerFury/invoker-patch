# Deployment

New here? The [installation tutorial](install.md) ([Bahasa Indonesia](install.id.md)) installs
everything with one script. This page is the reference for installing by hand.

Invoker Patch ships as one API binary (`invoker-api`) that also serves the WASM
dashboard, plus PostgreSQL 15+. Always terminate TLS in front of it (nginx,
HAProxy, Caddy, Traefik) and keep port 8080 private. `deploy/nginx/invoker-patch.conf` is a
ready example.

## Docker Compose

```bash
cp deploy/docker/.env.example deploy/docker/.env    # set POSTGRES_PASSWORD (long, random)
docker compose -f deploy/docker/docker-compose.yml --env-file deploy/docker/.env up -d --build
# create the first administrator (password read from stdin)
docker compose -f deploy/docker/docker-compose.yml exec -T api \
  invoker-api create-admin --username admin < /path/to/password-file
```

To run a released image instead of building one, set `INVOKER_IMAGE=ghcr.io/invokerfury/invoker-patch`
and `INVOKER_VERSION=v0.10.0` in `.env` and start with `up -d --no-build`. To upgrade, change
`INVOKER_VERSION` and run the same command again.

The API container runs as UID 10001 with a read-only root filesystem, no capabilities and
a health check on `/health/ready`. Migrations run automatically at start-up.

## Native (systemd)

1. Build: `cargo build --release -p invoker-api-server -p invoker-worker` and `deploy/scripts/build-frontend.sh /usr/share/invoker/web`.
2. Install `target/release/invoker-api` and `target/release/invoker-worker` to `/usr/local/bin/`.
3. `useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin invoker`
4. Copy `deploy/config.example.toml` to `/etc/invoker/config.toml`.
5. Create `/etc/invoker/invoker.env` (owner root, mode 0600):
   `INVOKER_DATABASE__URL=postgres://invoker:<password>@localhost/invoker`
6. Install `deploy/systemd/invoker-api.service` to `/etc/systemd/system/`, then
   `systemctl daemon-reload && systemctl enable --now invoker-api`.
7. Create the first administrator. The command needs the database address from `invoker.env`, so run
   this in a root shell (password on stdin):

   ```sh
   (set -a; . /etc/invoker/invoker.env; set +a
    invoker-api --config /etc/invoker/config.toml create-admin --username admin < password-file)
   ```
8. Install `deploy/systemd/invoker-worker.service` and `systemctl enable --now invoker-worker`.
   The worker needs outbound HTTPS to the intelligence feeds (or internal mirrors, see
   [CVE intelligence](../operations/cve-intelligence.md)). Without direct internet access, set a
   [proxy](../operations/proxy.md), and optionally
   `INVOKER_INTEL__NVD__API_KEY` for a higher NVD rate limit.

## Live updates behind a proxy

The dashboard keeps one long response open (`/api/v1/events`) to hear about
changes. The proxy must not buffer it (nginx obeys the `X-Accel-Buffering`
header the API sends) and its read timeout must be above 20 seconds. Use HTTP/2 to
the browser, as in `deploy/nginx/invoker-patch.conf`. The API needs one extra
database connection for it, which must reach PostgreSQL directly or through a
pooler in session mode: `LISTEN` does not work with transaction pooling. If
live updates cannot work, pages refresh on timers instead.

## Several servers

See [several API servers](several-servers.md).

## Agent channel

Agents enroll over the normal API and then use a separate mTLS listener
(default port 8443, see [ADR-0007](../architecture/adr/0007-internal-agent-ca.md)).

1. Set `[agent] enabled = true`, `public_endpoint` and `server_names` (or the
   `INVOKER_AGENT_*` variables in Compose).
2. Open TCP 8443 from managed hosts to the server. If a load balancer sits in
   between, it must pass TCP through, not terminate TLS.
3. Back up `agent.pki_dir` (agent CA and job-signing keys) together with the
   database. Losing it forces every agent to re-enroll.
4. In the dashboard, create an enrollment token (**Enroll Hosts** or
   `POST /api/v1/enrollment-tokens`). The response shows the secret once and the
   CA fingerprint to pin on the agent.

5. Install the agent on each host: see [agent.md](agent.md).

Revoking a host (`POST /api/v1/hosts/{id}/revoke`) invalidates its certificates
immediately. Enrolled again with a new token, it keeps its history as long as the agent still has its files;
otherwise use a recovery token, see [Identity](agent.md#identity).

## Configuration

All keys in `deploy/config.example.toml` can be overridden with environment variables:
`INVOKER_<SECTION>__<KEY>`, e.g. `INVOKER_AUTH__SESSION_IDLE_MINUTES=15`.
Unknown keys are rejected at start-up. `invoker-api check-config` validates without starting.

Behind a reverse proxy set `server.trusted_proxy_hops = 1` so client IPs in the
audit log and rate limiter come from `X-Forwarded-For`. Leave it at 0 otherwise,
or clients can spoof their address.

### Single sign-on (OpenID Connect)

1. Register an application (confidential client, authorization code flow) at your
   provider with the redirect address
   `https://<your dashboard>/api/v1/auth/oidc/callback`.
2. Let the provider put the user's groups into the ID token or the userinfo answer,
   as claim `groups`. Keycloak needs a *Group Membership* mapper (full path off);
   Microsoft Entra ID sends group object ids.
3. Add this to `/etc/invoker/config.toml` and the secret to `/etc/invoker/invoker.env`
   as `INVOKER_OIDC__CLIENT_SECRET=...`, then restart `invoker-api`:

```toml
[oidc]
issuer = "https://sso.example.com/realms/main"
client_id = "invoker-patch"
role_map = ["linux-admins=administrator", "audit=auditor"]
```

With Docker Compose, set
`COMPOSE_FILE=docker-compose.yml:docker-compose.login.yml`, `INVOKER_PUBLIC_URL`, `INVOKER_OIDC_ISSUER`,
`INVOKER_OIDC_CLIENT_ID`, `INVOKER_OIDC_CLIENT_SECRET` and
`INVOKER_OIDC_ROLE_MAP=[linux-admins=administrator, audit=auditor]` in `.env`.

`notifications.public_url` must be the address of the dashboard, or set
`oidc.redirect_url`. Other settings: `scopes`, `username_claim`
(`preferred_username`; Google has none, use `email`), `groups_claim`,
`default_role`, `create_users`, `display_name`, and `ca_file` for a private CA.

- The first login creates an account. With `role_map`, its roles follow the groups at
  every login; someone who left all groups is refused and signed out.
- A local account with the same name is not taken over. Its owner connects it under
  *My account*; its roles stay as administrators set them.
- Passwords and second factors of these logins are up to the provider.
  `require_two_factor` applies to password logins only.
- Keep one local administrator with a password for the day the provider is down.

### Two-factor login

Users turn it on under *My account* with an authenticator app (TOTP). It needs a
secrets master key, which the installer creates; the app secrets are encrypted with it.

- `INVOKER_AUTH__REQUIRE_TWO_FACTOR=true` (Compose: `INVOKER_REQUIRE_TWO_FACTOR=true`
  and the `COMPOSE_FILE` line above in `.env`) makes it mandatory: after the next login,
  users can only set it up until it is on. API tokens are not affected.
- A user without the app signs in with a recovery code. Without those too, an
  administrator uses *Users > Reset 2FA*. Make sure that you talk to the right person first.
- When no administrator can sign in any more, run on the server:
  `invoker-api --config /etc/invoker/config.toml reset-two-factor --username admin`

Codes depend on the time, so keep the server clock synchronized (chrony or systemd-timesyncd).

## Health and metrics

| Endpoint | Use |
|---|---|
| `/health/live` | Liveness (process up) |
| `/health/ready` | Readiness (database reachable) |
| `/metrics` | Prometheus. Not authenticated: block it at the proxy or restrict by network |

The worker serves the same three endpoints on `intel.worker_bind` (default
`127.0.0.1:9091`), including fleet gauges for agents, vulnerabilities,
compliance, CVE source freshness and patch jobs. See
[metrics.md](../operations/metrics.md) for the full list, example alert rules
and the optional Prometheus and Grafana stack in `deploy/monitoring/`.

## Backup and restore

```bash
DATABASE_URL=postgres://... deploy/scripts/backup.sh --state /var/lib/invoker /var/backups/invoker
DATABASE_URL=postgres://.../empty_db deploy/scripts/restore.sh /var/backups/invoker/invoker-<ts>.dump
deploy/scripts/restore.sh --state /var/lib/invoker /var/backups/invoker/invoker-state-<ts>.tar.gz
```

`--state` also archives the agent PKI and the secrets key file, without which agents must enroll again
and stored credentials cannot be opened. Both restores verify the SHA-256 checksum and refuse to overwrite
existing data. See [disaster recovery](../operations/disaster-recovery.md) for the full runbook and
[releases](releases.md) for verifying downloaded artifacts.

## Upgrades

Back up, replace the binary or image, restart. Migrations are forward-only and run at
start-up (set `database.run_migrations = false` to run `invoker-api migrate` manually).

Upgrade the server and the worker first, then the agents: a newer server
accepts older agents, while an older server does not know what newer agents report.

### From 0.10.0 to 0.11.0

Back up the database and the folders `pki` and `secrets`, see [Backup and restore](#backup-and-restore). Upgrade the
server and the worker first and together. Five migrations run at start-up. They add columns and five tables, and the
machine-id is no longer unique. They keep all data and change no host. There is no way back except the backup.

- **Alerts start to arrive.** If you have channels but never made an alert rule, each enabled channel now gets every
  alert, and the alerts that are open are sent once, right after the upgrade. Channels of scheduled reports, Jira and
  ServiceNow are left out. To stop it, edit the channel and turn off *Send every alert to this channel*. If you have
  any rule, also a disabled one, none is made.
- **Rules with *KEV only*** now also send the other kinds that they name, such as *Host: offline*. Before, they sent
  nothing but vulnerabilities. Open alerts that were held back this way are sent once.
- **Check that alerts reach you.** The dashboard now warns when no alert rule sends to a channel. Alerts that are open
  and were sent to nobody go out as soon as a matching rule is added or changed.
- **Offline after 3 minutes:** this is the new default. A configuration file written by an earlier version keeps its
  values; for the new ones set `offline_after_secs = 180` under `[agent]` and `offline_alert_minutes = 3` under
  `[notifications]`, then restart both services. *Notifications > Alert limits* goes before the file.
- **Times are in Asia/Jakarta (WIB)** in the dashboard, alerts, emails and PDF reports, no longer in UTC. Another zone or
  format: *Settings > Time*. The API, CSV files, and existing schedules and windows do not change.
- **Time servers:** every 5 minutes the worker asks the time servers of the system (UDP port 123) whether the clock of
  the server is right. In a container, enter your own, see [Time](../operations/time.md#time-servers-ntp).
- **Watchdog:** set `watchdog_url` to hear of it when the server itself is down, see
  [Notifications](../operations/notifications.md#is-alerting-itself-working).
- **Agents:** 0.10.0 agents keep working and keep their identity. Upgrade them to find clones that share one
  certificate; until then these hosts show *Agent too old to tell*. A signed update is enough. The new unit file, which
  `install-agent.sh --upgrade` installs, also shows a name that was only set for the running system.
- **Cloned machines:** two machines that took turns as one host do not become two by the upgrade alone. The one that is
  refused has to be enrolled, step by step in
  [Machines that are missing from the list](agent.md#machines-that-are-missing-from-the-list). The original keeps its history.
- **Enrolling again:** an agent before 0.11 that is enrolled again becomes a new host, because the machine-id no longer
  counts. Upgrade it with `--upgrade` and let it report once before `--reenroll`, or use a recovery token from the
  *Identity* tab.
- **Several API servers:** stop all of them before the first new one starts. An old one cannot enroll hosts any more.
- **Check for new releases:** the worker now asks `api.github.com` twice a day for the newest version. The request carries
  only the version of this server. Without internet access nothing breaks. To turn it off, set `enabled = false` under
  `[updates]` (`INVOKER_UPDATES__ENABLED=false` with Docker).

### From 0.9.0 to 0.10.0

Back up the database and the folders `pki` and `secrets`, see [Backup and restore](#backup-and-restore). Upgrade the
server and the worker first and together. One migration runs at start-up. It adds a column and keeps all data. There is
no way back except the backup.

- **People stay signed in.** Passwords, API tokens and settings stay valid.
- **Docker Compose and systemd:** no changes to `docker-compose.yml` or to the units.
- **Agents:** 0.9.0 agents keep working. *How to fix* can read logs and restart services with them. Turning a service
  off or on, making room on a disk and setting the clock need the 0.10.0 agent; until then these buttons say so.
- **Approvals:** what changes a host still needs a second person. If one person runs the platform alone, set
  `allow_self_approval = true` under `[patching]` (`INVOKER_PATCHING__ALLOW_SELF_APPROVAL=true` with Docker) and restart
  the server. It also lets people approve their own patch jobs.

### From 0.8.0 to 0.9.0

Back up the database and the folders `pki` and `secrets`, see [Backup and restore](#backup-and-restore). Upgrade the
server and the worker first and together. Three migrations run at start-up. They add tables and one column and keep all
data. There is no way back except the backup.

- **People stay signed in.** Passwords, API tokens and settings stay valid.
- **Docker Compose and systemd:** no changes to `docker-compose.yml` or to the units.
- **Agents:** 0.8.0 agents keep working. Only checks of log files need the 0.9.0 agent; until then the page shows
  *Agent too old* for them and no alert is raised. The agent opens only files in `/var/log` unless `log_dirs` in
  `agent.toml` says otherwise.
- **Dashboard:** what each browser chose with *Customize* stays. New parts can be shown there.
- **Availability as CSV:** the columns *Addresses* and *Applications* are new, at the end.
- **Alerts:** nothing changes until you set a dependency under *Notifications > Dependencies*.

### From 0.7.0 to 0.8.0

Back up the database and the folders `pki` and `secrets`, see [Backup and restore](#backup-and-restore). Upgrade the
server and the worker first and together. Six migrations run at start-up. They add tables and keep all data.
There is no way back except the backup.

- **People stay signed in.** Passwords, API tokens and settings stay valid.
- **Docker Compose and systemd:** no changes to `docker-compose.yml` or to the units.
- **More alerts:** rules without a choice of event kinds also send the new ones, such as a host that is
  not heard of for 5 minutes, a high load, a slow disk or a wrong clock. Set the limits under
  *Notifications > Alert limits* (0 turns one off), or choose the event kinds in the rule. Plan known work under
  *Maintenance*.
- **Agents:** 0.7.0 agents keep working, and history of disks and network cards already works with them.
  CPU and memory of containers, processes, open files, logged-in users, the clock and their alerts need the 0.8.0
  agent. Use the signed [agent update](../operations/agent-updates.md) or `install-agent.sh --upgrade`.
- **History starts now:** uptime, containers and single devices have no figures from before the upgrade. The history of
  hosts, and of websites and ports, goes on.
- ***Security operations* is no longer in the menu.** Events and incidents are still collected and stored, and the
  API still serves them. Turn off a source through the API if you do not want it any more.
- **Disk space:** the new history takes about 10 MB for a host with 5 devices at the default retention, see
  [capacity](../operations/capacity.md#history-of-devices-measured-2026-12-28).

### From 0.6.0 to 0.7.0

**Back up the database and also the folders `pki` and `secrets` first**, see
[Backup and restore](#backup-and-restore). From 0.7.0 on, the server and the worker do not start when these keys are
missing or belong to another database. Before, they made new ones, and all hosts were lost.

Upgrade the server and the worker first and together. Seventeen migrations run at start-up. They
keep all data and took less than a second with a small database; with millions of audit entries and
findings the new indexes take longer, so plan a few minutes. There is no way back except the backup.

- **Everybody signs in once more**, because the session cookie has a new name. Passwords, API tokens and
  settings stay valid.
- **Docker Compose and systemd:** no changes to `docker-compose.yml` or to the units.
- **Agents:** 0.6.0 agents keep working. Resource metrics, service checks and runbooks need the
  0.7.0 agent. Use the signed [agent update](../operations/agent-updates.md) or `install-agent.sh --upgrade`.
- **Roles you made yourself** do not have the new permissions. Give them `metrics.read` for the
  monitoring pages, and the others where needed.
- **A second customer** needs a database role that the server may not be able to create itself. On an
  installation without Docker run this once, before you add the customer. With one customer nothing is needed:

  ```sh
  sudo -u postgres psql -c 'CREATE ROLE invoker_tenant NOLOGIN' -c 'GRANT invoker_tenant TO invoker'
  sudo systemctl restart invoker-api invoker-worker
  ```

- The AI, security events, network devices and external checks stay off or empty until you set them up.
- Patch jobs, restarts and runbooks go through one record of approvals. Jobs that wait for approval during the
  upgrade can be approved afterwards.

### From 0.5.0 to 0.6.0

Upgrade the server and the worker first. Six migrations run at start-up; they add tables
and columns and take no noticeable time. People stay signed in. The proxy, health checks,
audit log forwarding and tickets stay off until you configure them.

- **Docker Compose:** take the new `docker-compose.yml` as well as the new image. It passes
  `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` from `.env` to the server as well as the worker.
  `install-server.sh` replaces the file by itself.
- **systemd:** no unit changes, neither on the server nor on the hosts.
- **Agents:** service restarts and health checks after patching need the 0.6.0 agent. Use the
  signed [agent update](../operations/agent-updates.md) or `install-agent.sh --upgrade`. Older
  agents keep working without these two.
- **Agents behind a proxy** need the `install-agent.sh` and the program of 0.6.0, see
  [Outbound proxy](../operations/proxy.md). Older agents refuse the new settings in `agent.toml`.
- A new alert of medium severity, `host.services_outdated`, reports services that still run
  files an update replaced. Alert rules without a list of kinds send it too.
- A patched host that reboots must report back within 30 minutes before the next batch starts.
  Before, the rollout went on without waiting.

### From 0.4.0 to 0.5.0

Upgrade the server and the worker first. Seven migrations run at start-up; they add tables
and columns and take no noticeable time. People stay signed in, and every user keeps access to
all hosts until you limit it under *Users > Host access*. Nothing new is turned on by itself.

- **Docker Compose:** take the new `docker-compose.yml` as well as the new image. The worker now
  waits until the server has prepared the database. `install-server.sh` replaces the file by itself.
- **systemd:** the units of the server and the worker do not change.
- **Agents: run `install-agent.sh --upgrade --binary ./invoker-agent` on every host**, with the
  program and the deploy archive of 0.5.0. Docker monitoring and CIS benchmark scans need the new
  agent, and the new unit of the service fixes the problem below. Older agents keep working.
- CIS benchmark scans also need OpenSCAP on the host, see
  [CIS benchmark scans](../operations/benchmarks.md).

#### The memory limit of the agent

Up to 0.4.0 the agent's service was limited to 128 MB. On RHEL-family hosts with large
repositories such as EPEL, `dnf` can exceed that, and systemd then stops the agent for good.
The limit is in the systemd unit, which the signed agent update does not replace: run
`install-agent.sh --upgrade --binary ./invoker-agent` with the new deploy archive on every host.

If you cannot upgrade a host yet, raise the limit on an affected host:

```sh
mkdir -p /etc/systemd/system/invoker-agent.service.d
printf '[Service]\nMemoryMax=512M\nOOMPolicy=continue\n' > /etc/systemd/system/invoker-agent.service.d/memory.conf
systemctl daemon-reload
systemctl reset-failed invoker-agent
systemctl restart invoker-agent
```

Delete that file and its directory again once the host has the 0.5.0 unit.

### From 0.3.1 to 0.4.0

Upgrade the server and the worker. Two migrations run at start-up; they add tables and
columns and take no noticeable time. People stay signed in. The systemd units do not
change. `docker-compose.yml` does not change; the new `docker-compose.login.yml` is only needed
for single sign-on or mandatory two-factor login. Single sign-on and mandatory two-factor login are off
until you configure them.

Then upgrade the agents. Older agents keep working, but on RHEL-family hosts a dry-run
uses the cached package list and can miss a fix that was released in the last hours.

### From 0.3.0 to 0.3.1

Upgrade the server and the worker. There is no migration, and no change in the
Compose file or the systemd units. Agents of 0.3.0 keep working without an upgrade.

### From 0.2.0 to 0.3.0

- **Docker Compose:** take the new `deploy/docker/docker-compose.yml` as well as the new
  image. The worker of 0.2.0 had no place for temporary files, so it stored no vendor
  advisories and findings were incomplete. Expect more findings after the first
  synchronisation. An installation made with `install-server.sh` gets the file by itself.
- **systemd:** install the new `invoker-worker.service`; it keeps downloads in `/var/tmp`.
- **Agents: run `install-agent.sh --upgrade --binary ./invoker-agent` on every host**, with the
  program and the deploy archive of 0.3.0. The host keeps its identity. The signed agent update replaces only the program, but the unit that runs jobs,
  `invoker-agent-exec@.service`, changed as well. With the old unit, kernel updates fail for
  lack of space on `/usr/lib/modules`.
- Installed RHEL-family machines report their available updates only with the 0.3.0 agent.
- "Restart needed" on services needs the 0.3.0 agent. Until then the state is unknown.

### From 0.1.0 to 0.2.0

- Agents keep working before their own update, but the Services tab and the alert for failed
  services need the 0.2.0 agent. Services that are already failed then raise one alert each;
  list the ones to leave out in `notifications.ignored_services`.
- Behind nginx, compare your configuration with `deploy/nginx/invoker-patch.conf`: HTTP/2 is
  now recommended, see [Live updates behind a proxy](#live-updates-behind-a-proxy).
