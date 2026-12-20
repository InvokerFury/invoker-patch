# ADR-0004: Agent executes only typed, signed operations

Status: Accepted (2026-12-20)

## Context
A patch platform that can run arbitrary commands is a fleet-wide remote root
shell. Upstream PatchMon ships a web SSH terminal.

## Decision
The agent protocol defines an enum of operations (inventory, dry-run,
install/update specific packages, security update, reboot). Package names are
validated against the host inventory and a strict character set. No operation
carries a command string. Jobs are signed by the server; the agent verifies
the signature and job expiry before execution. No web SSH feature.

## Consequences
New capabilities require a protocol change and agent release, by design.
