# Changelog

All notable changes are documented here. Format: [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added (Sprint 3)
- Agent update detection: DNF 4/5 `check-update` and `updateinfo` (advisory id, type, severity), APT `-s dist-upgrade`
  simulation with security-suite classification; cache-only, never refreshes metadata; metadata age reported.
- Migration: `vendor_advisories`, `package_updates`; update counts and update-data state on `agents`.
- API: `GET /api/v1/hosts/{id}/updates` (search, security filter), `security_updates` host filter, fleet summary
  counts (hosts with security updates, pending security updates, stale update data).
- Dashboard: Updates tab (security first, severity, advisories), update column and filter on Hosts, new fleet tiles,
  repository-data freshness on host detail.

### Added (Sprint 2)
- `package-inventory` crate: RPM EVR (`rpmvercmp`, `~`, `^`) and dpkg version comparison, inventory diffing.
- `agent-protocol` crate: enrollment, heartbeat, inventory messages with validation; typed signed jobs; replay protection.
- `pki` crate: internal agent CA, CSR signing, listener certificates, Ed25519 job-signing key.
- Migrations: enrollment_tokens, operating_systems, agents, agent_certificates, repositories, package_inventory, package_inventory_history.
- Agent enrollment API, mTLS agent listener (heartbeat, inventory, certificate renewal), host revocation.
- Host APIs: list/filter, detail, packages, package changes, repositories, fleet summary; enrollment token management.
- `invoker-agent` Linux agent: enrollment with CA pinning, mTLS heartbeats and gzip inventory uploads, RPM and dpkg
  collectors, yum/apt/deb822 repository parsing with credential stripping, reboot detection, offline spool,
  certificate renewal with key rotation, hardened systemd unit and install script.
- Server revokes an agent's older certificates once a renewed certificate is used.
- Dashboard: Hosts list with fleet tiles and filters, host detail (system, agent health, packages, package history,
  repositories, hardware and disks, two-step revoke), Enroll hosts page (create/revoke tokens, one-time secret and
  install command), fleet summary on the overview.

### Added (Sprint 1)
- Sprint 0 repository assessment and architecture decision records (ADR-0001 to ADR-0006).
- Cargo workspace (Rust 1.97, edition 2024) with config, observability, database, auth, rbac and audit crates.
- PostgreSQL migrations: users, roles, permissions, role_permissions, user_roles, sessions, api_tokens, audit_logs.
- Axum API `/api/v1`: login/logout/me, password change, API tokens, users, roles, permissions, audit log, OpenAPI.
- Argon2id password hashing, password policy, login rate limiting, CSRF protection, security headers.
- Built-in roles: administrator, security_analyst, patch_operator, auditor; custom roles with escalation checks.
- Health (`/health/live`, `/health/ready`) and Prometheus metrics (`/metrics`).
- Leptos WASM dashboard: login, forced password change, overview, users, roles, audit log, account and API tokens, light/dark theme.
- Dockerfile, Docker Compose, hardened systemd unit, backup/restore scripts.
- GitHub Actions: fmt, clippy, tests with PostgreSQL, migration check, WASM build, cargo-audit, gitleaks, CycloneDX SBOM, container build.
