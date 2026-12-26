# ADR-0002: PostgreSQL as job queue and notification outbox

Status: Accepted (2026-12-20)

## Context
Patch jobs, CVE syncs and notifications must survive restarts. A separate
queue such as Redis would be one more service to run, secure and back up.

## Decision
Use PostgreSQL tables (such as `patch_jobs`, `notification_deliveries` and
`report_schedules`) with `SELECT ... FOR UPDATE SKIP LOCKED` for claiming work.
Writes that create work happen in the same transaction as the business change (transactional outbox).

## Consequences
No Redis dependency; jobs are durable and auditable. Throughput is bounded by
PostgreSQL, which is adequate for the stated targets; measurements are in
[capacity](../../operations/capacity.md).
