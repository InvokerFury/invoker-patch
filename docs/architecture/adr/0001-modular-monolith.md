# ADR-0001: Modular monolith with separate agent and worker

Status: Accepted (2026-12-20)

## Context
The platform targets 100 agents initially and up to 5,000 later. Microservices
would add operational cost without a measured need.

## Decision
One Cargo workspace. Domain logic lives in library crates under `crates/`.
Three deployable binaries share those crates: `api-server`, `worker`,
`linux-agent`. Crate boundaries are the future service boundaries.

## Consequences
Single database, simple deployment. Workers can be scaled horizontally because
all job state lives in PostgreSQL.
