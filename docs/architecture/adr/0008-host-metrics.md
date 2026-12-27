# ADR-0008: Host metrics in partitioned PostgreSQL tables

Status: Accepted (2026-12-26)

## Context
AIOps needs a history of CPU, memory, disk and network use. At one sample a
minute, 1,000 hosts write 1.4 million rows a day. The product runs with
PostgreSQL alone (ADR-0002), and many installations are small. A second database
such as ClickHouse would have to be installed, secured and backed up by every
customer.

## Decision
- The agent turns kernel counters into rates and sends finished samples. It takes
  them on a timer, keeps up to 120 while the server is away, and sends them after
  a heartbeat, on the same connection.
- The server turns metrics on through the agent configuration. Older agents
  ignore the setting, and newer agents stay silent with an older server, so the
  protocol version does not change.
- Three tables: every sample (`host_metrics`, one partition for each day), hourly
  sums (`host_metrics_hourly`), and the newest sample with all its detail
  (`host_metrics_latest`). Old days are dropped as tables, not row by row.
- The hourly figures are written with the samples in one statement, and only for
  rows that are new. A report that is sent twice counts once.
- Metric writes have their own limit on database connections. They cannot hold up
  heartbeats, inventory or the dashboard.
- All queries are in `crates/database/src/repo/metrics.rs`.

## Alternatives
- **ClickHouse or TimescaleDB now.** Better for very large fleets, but a cost for
  every installation. The measurements in
  [capacity.md](../../operations/capacity.md#host-metrics-measured-2026-12-26)
  do not ask for it yet.
- **Prometheus on every host.** A second agent with an open port on each host.

## Consequences
- Charts of up to a day use samples, longer ones the hourly figures. Detail for
  each disk, filesystem and interface exists only for the newest sample.
- Security events will be larger and are searched differently. Their store is a
  separate decision.
