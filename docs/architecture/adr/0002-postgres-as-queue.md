# ADR-0002: PostgreSQL as job queue and notification outbox

Status: Accepted (2026-12-20)

## Context
Patch jobs, CVE syncs and notifications must survive restarts. Upstream
PatchMon uses Redis/Asynq.

## Decision
Use PostgreSQL tables (`scheduled_jobs`, `notification_outbox`) with
`SELECT ... FOR UPDATE SKIP LOCKED` for claiming work. Writes that create work
happen in the same transaction as the business change (transactional outbox).

## Consequences
No Redis dependency; jobs are durable and auditable. Throughput is bounded by
PostgreSQL, which is adequate for the stated targets and will be load-tested.
