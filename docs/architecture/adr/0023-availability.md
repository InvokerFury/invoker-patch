# ADR-0023: Availability counts only what was measured

Status: accepted (2026-12-28)

## Context

An SLA report is shown to customers and management. A figure that is too good is as harmful as one that is too bad, and
the server sees hosts only through their heartbeats.

## Decision

- The worker adds the time since its last count to one row for each host and day. It does not derive uptime later from
  alerts, because these are deleted, can be turned off and start minutes after the outage.
- An outage starts at the last heartbeat, not when it is noticed.
- Time without a reachable API server or without a worker is not counted at all.
- Downtime is planned only while a patch job of Invoker runs on that host. A maintenance window alone does not make it
  planned: windows are weekly and belong to no host, and would hide real outages.
- Nothing is filled in for the time before this version.

## Consequences

- Outages shorter than `agent.offline_after_secs` are not seen.
- Maintenance by hand counts as downtime unless a [maintenance period](0024-maintenance-periods.md) was planned.
