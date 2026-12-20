# Data retention

| Data | Retention | Mechanism |
|---|---|---|
| Sessions | Deleted 7 days after expiry or revocation | API maintenance task every 5 minutes |
| Audit log | Not purged yet. `invoker_audit::purge_older_than` exists; the Sprint 4 worker will schedule it with a configurable period (proposed default 400 days) | BRIN index on `occurred_at` keeps range scans cheap |

The audit table blocks `UPDATE` with a trigger; only retention deletes rows.
High-frequency tables added in later sprints (heartbeats, inventory history, CVE
history) must document retention here before they merge.
