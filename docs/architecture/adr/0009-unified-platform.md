# ADR-0009: One platform with three modules in one repository

Status: Accepted (2026-12-26)

## Context
Invoker Patch gets two new modules, AIOps and SOC AI. They need the same hosts,
users, permissions, approvals, notifications and audit trail.

## Decision
- Everything stays in this repository and in the existing programs (ADR-0001).
  A module is a set of crates, routes and pages, not a service.
- There is one agent. New work on a host is a new type of report or of signed
  job, never a command string (ADR-0004).
- Existing API routes, agents and data keep working. Migrations add.
- AI is optional and only proposes. Code checks permission, policy and approval
  before anything happens.
- The repository keeps its name. The product name in the interface changes when
  the modules exist, not before.

## Consequences
- The [plan](../unified-platform.md) splits the work into slices that are useful
  on their own.
- Ingestion of security events may later need its own process. It starts inside
  the API, behind its own limits, and is split when measurements ask for it.
