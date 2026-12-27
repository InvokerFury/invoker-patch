# Architecture

Invoker Patch is a modular monolith in Rust with a separately deployed agent.
The reasons are in the [decisions](adr).

```
Browser  ── HTTPS ──>  invoker-api     <──>  PostgreSQL
Agents   ── mTLS ───>  invoker-api
                       invoker-worker  <──>  PostgreSQL
                       invoker-worker  ───>  CVE feeds, notification channels
```

## Programs

| Program | Does |
|---|---|
| `invoker-api` | REST API under `/api/v1`, serves the dashboard, and the agent listener on its own port (8443). Applies migrations at start-up. |
| `invoker-worker` | Feed synchronisation, vulnerability assessment, patch rollouts, alerts and deliveries, scheduled reports, audit log forwarding, retention |
| `invoker-agent` | Runs on each managed host. Connects out to the server, reports inventory and metrics and runs typed, signed jobs |

The dashboard is a Leptos application compiled to WASM. It uses only the public
API, and the API checks every permission itself.

The crates and what they are for are listed in the
[README](../../README.md#architecture).

## State

PostgreSQL holds all state, including the job queue and the deliveries that
still have to be sent. Work is written in the same transaction as the change
that causes it, and row locks keep two workers from taking the same item. A
restart of a program loses nothing. There is no Redis or message broker.

Host metrics are the largest stream of rows. They have their own partitioned
tables and their own limit on writes ([ADR-0008](adr/0008-host-metrics.md)).

Where the product is going is in the [plan](unified-platform.md).

Two things live outside the database and belong in every backup: the agent CA
with the job-signing key (`agent.pki_dir`) and the master key for stored
credentials. See [disaster recovery](../operations/disaster-recovery.md).

## How a finding is made and closed

1. The agent sends the installed packages with their exact versions.
2. The worker keeps the feeds and vendor advisories up to date.
3. The assessment compares both with the version rules of the distribution and
   stores each finding with its evidence and risk score.
4. A patch job is planned by a dry-run on every host, approved by a second
   person and applied in batches.
5. A new inventory and a new assessment decide whether the finding is fixed. The
   exit code of the package manager never does.

## Trust

- An agent is identified by a client certificate from the internal CA.
- Jobs are signed by the server and checked by the agent. No operation carries
  a command string.
- Feeds, agent input and connected systems are untrusted data.

Threats, controls and known gaps are in the
[threat model](../security/threat-model.md).
