# ADR-0024: Maintenance periods hold alerts back, they do not drop them

Status: accepted (2026-12-28)

## Context

Planned work raises alerts that nobody needs, and counts as downtime. The platform already has maintenance windows, but
they say when patch jobs may install, and belong to no host.

## Decision

- Maintenance periods are a table of their own, with a scope and a time that is once or weekly. Windows stay what they
  are: opening one for patching must not silence the monitoring of a host.
- Problems are detected and stored as always. Only their deliveries wait, with the status `held`. When no period covers
  the problem any more, it is routed again by the current rules if it is still open, and dropped otherwise. So ending, changing or deleting a
  period needs no clean-up, and a rule or channel that was turned off meanwhile gets nothing.
- Only alerts of the monitoring are held. Whatever may be a sign of an attack is sent at any time.
- Whether a period is open is decided in one place, the function `maintenance_until` in the database, with the clock of
  the database. A test compares its weekly times with those of maintenance windows.
- Downtime in a period is planned. It is counted as time goes by, and a period cannot begin in the past, so nobody can
  improve a figure afterwards.

## Consequences

- One person with `maintenance.write` can keep everybody from hearing of an outage. It stays visible on the dashboard
  and in the audit log.
- Weekly times have a fixed offset from UTC and do not follow daylight saving time, like maintenance windows.
