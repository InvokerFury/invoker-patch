# Data retention

| Data | Retention | Mechanism |
|---|---|---|
| Sessions | Deleted 7 days after expiry or revocation | API maintenance task every 5 minutes |
| Audit log | Not purged yet. `invoker_audit::purge_older_than` exists; the Sprint 4 worker will schedule it with a configurable period (proposed default 400 days) | BRIN index on `occurred_at` keeps range scans cheap |

| Package inventory history | Not purged yet. `inventory::purge_history_older_than` exists; the Sprint 4 worker will schedule it (proposed default 365 days) | BRIN index on `observed_at`; first inventory of a host is a baseline and writes no history |
| Package inventory (current) | Replaced in place on each changed inventory | Rows only for currently installed packages |
| Heartbeats | Not stored as rows | Only `agents.last_seen_at` and `health` are updated |

The audit table blocks `UPDATE` with a trigger; only retention deletes rows.
High-frequency tables added in later sprints (heartbeats, inventory history, CVE
history) must document retention here before they merge.

## Available updates (Sprint 3)

- `package_updates` holds only the current set per host and is replaced on
  every changed report, so it does not grow over time.
- `vendor_advisories` keeps one row per advisory id ever seen (small);
  `last_seen_at` shows whether any host still references it.
