# ADR-0004: Agent executes only typed, signed operations

Status: Accepted (2026-12-20)

## Context
A patch platform that can run arbitrary commands is a fleet-wide remote root
shell.

## Decision
The agent protocol defines a closed enum of operations: collect inventory,
refresh metadata, dry-run, apply an approved plan, reboot, agent update, CIS
scan, restart services that use replaced files, and health checks. Package names are
validated against the host inventory and a strict character set. No operation
carries a command string. Jobs are signed by the server; the agent verifies
the signature and job expiry before execution. No web SSH feature.

## Consequences
New capabilities require a protocol change and agent release, by design.

## Implementation notes
- The job-signing public key is pinned at enrollment. A heartbeat cannot
  replace it; a different key offered by the server is ignored and logged.
- Every accepted job id is written to `executed-jobs.json` before execution,
  so a job never runs twice, even across a crash or restart.
- Commands are built from string literals and validated values only
  (`exec::Arg`): package names (never starting with `-`), advisory ids, a
  minute count and the exec unit name. There is no shell.
- `Apply` simulates first and refuses when the transaction's digest differs
  from the approved plan, when it would remove packages that were not
  approved, or when `/` or `/var` has less than 500 MiB free.
- The recorded transaction comes from the package database before and after,
  not from the package manager's summary.
- Privilege separation: `invoker-agent.service` stays sandboxed (read-only
  system, `CAP_DAC_READ_SEARCH` only). It hands a verified job to the
  transient `invoker-agent-exec@<job id>.service`, which verifies the
  signature again, refuses a second start of the same job, runs it and
  writes the result back to the agent's state directory.
