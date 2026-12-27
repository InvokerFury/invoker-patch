# Backup and disaster recovery

## What must be backed up

| Item | Where | Without it |
|---|---|---|
| PostgreSQL database | `database.url` | Everything is lost: hosts, inventory history, findings, patch history, audit log |
| Agent PKI | `agent.pki_dir` (default `/var/lib/invoker/pki`) | Agents cannot connect (their certificates no longer chain to a CA the server has) and cannot verify patch jobs. Every agent must enroll again |
| Secrets master key | `secrets.key_file` (default `/var/lib/invoker/secrets/master.key`), unless the key comes from the environment or OpenBao | Stored Telegram, SMTP, Zabbix and Wazuh credentials cannot be opened and must be entered again; authenticator apps must be set up again (recovery codes still work) |
| Configuration | your config file and environment | Rebuild by hand |

A server does not start without these keys, or with those of another installation, so a forgotten state archive is noticed at
once. If a key is lost for good, run `invoker-api accept-new-keys agent-ca` or `accept-new-keys secrets` and start the API server,
which makes a new one. After the first every host must enroll again, after the second every stored credential be entered again.

The CVE intelligence catalogue is in the database, but it can also be
downloaded again: after a restore the worker resynchronises it.

## Taking a backup

```sh
DATABASE_URL=postgres://... deploy/scripts/backup.sh --state /var/lib/invoker /var/backups/invoker
```

This writes `invoker-<time>.dump` (database) and `invoker-<time>.tar.gz`
(`pki/` and `secrets/`), each with a `.sha256` file, all mode 0600. The state
archive contains private keys: keep it encrypted and, if you can, apart from the
database dump. Run it daily from a timer and copy the files off the host.

## Restoring onto a new host

1. Install the same version (or newer) of Invoker Patch. Do not start it yet.
2. Create an empty database and restore the dump (it needs the role `invoker_tenant`, see
   [customers](tenants.md#the-database-role); the script creates it or says how):
   `DATABASE_URL=postgres://.../invoker deploy/scripts/restore.sh invoker-<time>.dump`
   (refuses a database that already has tables).
3. Restore the state files:
   `deploy/scripts/restore.sh --state /var/lib/invoker invoker-state-<time>.tar.gz`
   (refuses entries outside `pki/` and `secrets/` and never overwrites existing
   files), then `chown -R invoker: /var/lib/invoker/pki /var/lib/invoker/secrets`.
4. Point DNS or the load balancer for `agent.public_endpoint` at the new host:
   agents keep their certificates and reconnect on their own. Expect a burst of
   inventory reports; the server spreads it out (see `capacity.md`).
5. Start the API and worker. Check `/health/ready`, the Hosts page (agents come
   back online within a heartbeat interval) and the CVE intelligence page
   (sources resynchronise).
6. Patch jobs that were running when the old host died are marked as failed or
   timed out by the worker; they are never re-run without a new approval.

## Drill (tested 2026-12-21)

Backup of a database with 5,000 hosts, 4.0 million package rows and 5,003 audit
entries, plus PKI and key file; restore into a new database and state directory:
row counts identical, state files byte-identical (`diff -r`), restore into a
non-empty database refused, restore over existing state refused, an archive with
files outside `pki/` and `secrets/` refused. Repeat a drill after every major
upgrade.

The same way is repeated in CI for every change (`tests/failure/run.py --faults`): backup under two servers, restore into
a second database, every row of every table compared by digest, no start without the keys, start with them.

## When a part fails

Measured on 2026-12-27 with 300 hosts that report every 5 seconds, two API servers and two workers on one machine:

| Killed without warning | What happened |
|---|---|
| One of two API servers | No request of the dashboard failed; hosts went on with the other one |
| One of two workers | The other did the remaining work. What the dead one had just taken waits until its claim ends, at most 10 minutes |
| PostgreSQL, 8 seconds | Requests got an error, hosts keep their reports and send them again. The dashboard was back 0.4 seconds after PostgreSQL. No running process had to be restarted. One that starts while the database is down ends, and systemd or Docker starts it again |

## Targets

These are defaults to adapt, not promises: recovery point = time since the
last backup (daily: up to 24 h of inventory and audit history); recovery time =
restore duration plus DNS change (the drill database, 1.2 GB on disk and a
25 MB compressed dump, restored in 23 seconds on 4 vCPU).
