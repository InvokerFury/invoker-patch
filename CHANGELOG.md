# Changelog

All notable changes are documented here. Format: [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added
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
