# Invoker Patch

Linux patch management and vulnerability intelligence platform, written in Rust.

Invoker Patch manages RHEL-family and Debian/Ubuntu servers from one dashboard: package
inventory, CVE exposure (NVD, CISA KEV, EPSS and vendor advisories), risk-ranked
remediation and controlled, approved OS patching through a lightweight Rust agent.

It is an independent product inspired by the concept of [PatchMon](https://github.com/PatchMon/PatchMon).
No PatchMon source code is used (see [Sprint 0 assessment](docs/architecture/sprint-0-assessment.md)).

## Status

| Area | Status |
|---|---|
| Sprint 0: assessment, architecture decisions | COMPLETE |
| Sprint 1: workspace, config, logging, PostgreSQL, Axum API, auth, RBAC, audit, Leptos shell, deployment foundation | TESTED |
| Sprint 2: Linux agent (enrolment, mTLS, inventory) | TESTED (merged) |
| Sprint 3: update detection (DNF/YUM/APT, vendor advisories) | TESTED (merged) |
| Sprint 4: CVE intelligence (worker, CISA KEV, FIRST EPSS, NVD, distro advisories, dashboard) | TESTED (merged) |
| Sprint 5: vulnerability assessment (distribution-aware matching, evidence, explainable risk score, dashboard, CSV export) | TESTED |
| Sprint 6–10: patching, notifications, dashboard, integrations, hardening | TODO |

See [CHANGELOG.md](CHANGELOG.md) for what each release contains.

## Architecture

Modular monolith ([ADR-0001](docs/architecture/adr/0001-modular-monolith.md)):

| Path | Purpose |
|---|---|
| `apps/api-server` | Axum HTTP API (`/api/v1`), serves the dashboard, `invoker-api` CLI |
| `apps/web-frontend` | Leptos (Rust → WASM) dashboard |
| `apps/worker` | `invoker-worker`: CVE intelligence synchronisation and data retention ([docs](docs/operations/cve-intelligence.md)) |
| `apps/linux-agent` | `invoker-agent`, the Linux agent ([docs](docs/deployment/agent.md)) |
| `crates/config` | Layered TOML + `INVOKER_*` environment configuration |
| `crates/observability` | Structured logging (JSON), Prometheus metrics |
| `crates/database` | PostgreSQL pool, embedded migrations, identity repositories |
| `crates/auth` | Argon2id passwords, password policy, opaque tokens |
| `crates/rbac` | Permission catalogue and built-in roles |
| `crates/audit` | Append-only audit trail |
| `crates/package-inventory` | Package model, RPM and dpkg version comparison, inventory diff |
| `crates/agent-protocol` | Agent wire protocol, typed signed jobs, replay protection |
| `crates/cve-intelligence` | Feed adapters (CISA KEV, FIRST EPSS, NVD, OSV distro advisories), bounded HTTPS fetching, untrusted-text cleaning |
| `crates/pki` | Internal agent CA and job-signing key |
| `migrations/` | SQLx migrations (applied automatically on start) |
| `deploy/` | Dockerfile, Compose, systemd unit, backup/restore scripts |

## Quick start (development)

Requirements: Rust 1.97 (pinned in `rust-toolchain.toml`), PostgreSQL 15+,
`wasm-bindgen-cli` matching `Cargo.lock` for the dashboard.

```bash
createdb invoker_dev
export INVOKER_DATABASE__URL=postgres://localhost/invoker_dev
export INVOKER_AUTH__COOKIE_SECURE=false        # local HTTP only
export INVOKER_LOG__FORMAT=pretty

./deploy/scripts/build-frontend.sh               # builds dist/web
export INVOKER_SERVER__FRONTEND_DIR=$PWD/dist/web

cargo run -p invoker-api-server -- create-admin --username admin   # password on stdin
cargo run -p invoker-api-server                                    # http://127.0.0.1:8080
cargo run -p invoker-worker                                        # feed sync + retention
```

API reference: `GET /api/v1/openapi.json` or `invoker-api openapi`.

## Testing

```bash
export DATABASE_URL=postgres://localhost/invoker_dev   # sqlx::test creates throwaway DBs
cargo fmt --all --check
cargo clippy --workspace --exclude invoker-web --all-targets -- -D warnings
cargo clippy -p invoker-web --target wasm32-unknown-unknown -- -D warnings
cargo test --workspace --exclude invoker-web
```

## Deployment

See [docs/deployment/README.md](docs/deployment/README.md) for Docker Compose,
native systemd installs, TLS, backups and upgrades.

## Security

Report vulnerabilities as described in [SECURITY.md](SECURITY.md). Design notes:
[docs/security/threat-model.md](docs/security/threat-model.md).

## License

Proprietary. All rights reserved by the repository owner until a license is chosen.
