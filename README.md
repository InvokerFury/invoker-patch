# Invoker Patch

Linux patch management and vulnerability intelligence platform, written in Rust.

Invoker Patch manages RHEL-family and Debian/Ubuntu servers from one dashboard: package
inventory, CVE exposure (NVD, CISA KEV, EPSS and vendor advisories), risk-ranked
remediation and controlled, approved OS patching through a lightweight Rust agent.

It is an independent product inspired by the concept of [PatchMon](https://github.com/PatchMon/PatchMon).
No PatchMon source code is used (see [Sprint 0 assessment](docs/architecture/sprint-0-assessment.md)).

## Status

0.1.0 is the first release. Every area below is implemented and TESTED; see the limits after the table.

| Area | Documentation |
|---|---|
| Linux agent: enrollment, mTLS, inventory, signed self-update with automatic rollback | [agent](docs/deployment/agent.md), [updates](docs/operations/agent-updates.md) |
| CVE intelligence: NVD, CISA KEV, EPSS, OSV (Debian, Ubuntu, Red Hat, Rocky, AlmaLinux), Oracle ELSA | [CVE intelligence](docs/operations/cve-intelligence.md) |
| Vulnerability assessment with evidence, end-of-support flags, explainable risk score | [assessment](docs/operations/vulnerability-assessment.md), [risk](docs/operations/risk-scoring.md) |
| Patch jobs: dry-run, approval, maintenance windows, canary and batches, verification | [patching](docs/operations/patching.md) |
| Compliance and CSV/PDF reports | [compliance](docs/operations/compliance.md) |
| Notifications: Telegram, email, alert rules, escalation | [notifications](docs/operations/notifications.md) |
| Optional integrations: Grafana/Prometheus, Zabbix, Wazuh, OpenBao | [integrations](docs/operations/integrations.md), [metrics](docs/operations/metrics.md) |
| Backup, disaster recovery, measured capacity | [recovery](docs/operations/disaster-recovery.md), [capacity](docs/operations/capacity.md) |

Known limits of this release:

- Not yet run against real Zabbix, Wazuh, Telegram or SMTP servers, or under systemd by the developers. Try it on a few non-production hosts first.
- The agent is built for x86_64 only.
- The prebuilt server and worker need glibc 2.34 or newer (RHEL 9, Debian 12,
  Ubuntu 22.04 and later). On RHEL 8 use the container image. The agent is
  static and runs on all supported systems.
- CentOS Stream has no advisory feed of its own and is assessed with Red Hat data.
- CVE.org is covered through NVD, which republishes its records.
- The dashboard refreshes by polling; there is no push channel.

See [CHANGELOG.md](CHANGELOG.md) for what each release contains.

## Architecture

Modular monolith ([ADR-0001](docs/architecture/adr/0001-modular-monolith.md)):

| Path | Purpose |
|---|---|
| `apps/api-server` | Axum HTTP API (`/api/v1`), serves the dashboard, `invoker-api` CLI |
| `apps/web-frontend` | Leptos (Rust → WASM) dashboard |
| `apps/worker` | `invoker-worker`: feed synchronisation, assessment, patch rollouts, alerts and retention ([docs](docs/operations/cve-intelligence.md)) |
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
| `crates/vulnerability-engine` | Distribution-aware matching and risk score |
| `crates/patch-engine` | Patch selection, maintenance windows and rollout rules |
| `crates/notification`, `crates/secrets` | Alert channels; encrypted credentials and key sources |
| `crates/reporting`, `crates/integrations` | CSV/PDF reports; Zabbix and Wazuh clients |
| `migrations/` | SQLx migrations (applied automatically on start) |
| `deploy/` | Dockerfile, Compose, systemd units, monitoring examples, backup/restore scripts |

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
