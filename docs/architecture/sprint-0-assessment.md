# Sprint 0 — Repository Assessment

Status: COMPLETE (2026-12-20)

## 1. Repository structure

`InvokerFury/invoker-patch` was created empty for this project on 2026-12-20.
There is no existing Patchmon implementation, schema, agent or frontend to
preserve, so there is nothing to migrate. All code in this repository is new.

The product is independent. It shares no code, database or repository with
NOCS Lite, and network monitoring (SNMP, MikroTik, topology, Proxmox, NOC
operations) is out of scope.

## 2. Reference product: upstream PatchMon

Upstream PatchMon (`github.com/PatchMon/PatchMon`) was inspected for product
behaviour only. It is licensed **AGPL-3.0** (agent: GPL-3.0). **No upstream
source code, schema text, assets or trademarks are copied into this
repository.** We reimplement behaviour independently from public documentation.

Observed upstream functionality (behaviour reference):

| Area | Upstream behaviour | Our position |
|---|---|---|
| Agent | Outbound-only Go agent, HTTPS reports + WSS live events, per-host API key | Keep outbound-only model; upgrade to mTLS identity + signed requests |
| Inventory | Hosts, packages, repositories, host groups, update history, system stats | Keep, add package history and EVR-correct comparison |
| Patching | Dry-run, approve-and-execute, patch policies (immediate / window / delayed), live output streaming, stop mid-run, per-host history | Keep, add canary/batch, concurrency limits, post-patch reassessment |
| Package managers | apt, dnf, yum, apk, pacman, FreeBSD pkg, Windows | Scope to apt, dnf, yum on RHEL-family and Debian/Ubuntu |
| Compliance | OpenSCAP CIS + Docker Bench | Out of initial scope; patch-SLA compliance instead |
| Alerts / notifications | Host-down, pending updates, routed destinations, delivery log | Keep; add transactional outbox, Telegram + SMTP, dedup, escalation |
| Auth | RBAC with custom roles, OIDC SSO, trusted devices | Keep RBAC + custom roles; OIDC later |
| Docker monitoring | Containers / images / volumes | Out of scope |
| Web SSH, RDP, AI terminal | Browser shell to hosts | **Rejected**: conflicts with "no unrestricted remote shell" |
| CVE intelligence | Not a first-class feature (no NVD/KEV/EPSS correlation found in server code) | **New core feature** |

## 3–4. Existing architecture and stack

None in this repository. Upstream: Go (chi, sqlc), React + Vite, PostgreSQL 17,
Redis/Asynq queue, Go agent.

## 5. Functionality to preserve

Behavioural concepts only: outbound-only agents, enrolment tokens, dry-run →
approve → execute flow, patch policies, run history, custom RBAC roles,
notification routing with delivery log, `/api/v1` with OpenAPI docs.

## 6. Functionality to (re)write

Everything, in Rust: API server (Axum), web dashboard (Leptos/WASM), worker,
Linux agent, plus new CVE intelligence and vulnerability assessment engines.
Redis is not required: PostgreSQL (`SELECT … FOR UPDATE SKIP LOCKED`) is the
job queue and outbox, which removes a component and keeps job state durable.

## 7. Security risks (threat summary)

| Risk | Mitigation |
|---|---|
| Server compromise → root on every agent | Agents accept only typed, allowlisted operations; no shell; jobs signed by server key and verified by agent; destructive ops and reboots require explicit approval records |
| Stolen agent credentials | Per-agent mTLS certificate, short lifetime, rotation, revocation list; request nonce + timestamp for replay protection |
| Malicious inventory payloads | Strict schema validation, size limits, agent input treated as untrusted |
| Poisoned CVE feeds | Feeds are untrusted data; never executed or rendered as HTML; provenance stored per field |
| Stale intelligence shown as current | Per-source freshness tracked; UI shows stale warnings |
| Credential leakage (SMTP, Telegram) | Encrypted at rest (AES-256-GCM / OpenBao), write-only via API, masked in logs |
| Account takeover | Argon2id, login rate limiting, secure HttpOnly SameSite cookies, CSRF tokens, session expiry, audit log |
| Supply chain | `cargo audit`/`cargo deny`, SBOM, signed releases, pinned toolchain |
| False "fixed" status | CVE marked fixed only after re-inventory + reassessment, never on exit code alone |

Upstream's browser SSH and AI terminal features are deliberately excluded.

## 8. Proposed Rust architecture

Modular monolith + separately deployed agent (see ADR-0001):

```
 Browser ──HTTPS──> api-server (Axum, serves Leptos WASM bundle)
                       │  SQLx
 worker ──────────────>├── PostgreSQL  (state, job queue, outbox)
  (CVE sync, assessment, notifications, scheduled jobs)
 linux-agent ──mTLS──> api-server /api/v1/agent/*  (outbound only)
```

## 9. Cargo workspace plan

Crates are added only when they contain real code.

| Crate | Sprint | Purpose |
|---|---|---|
| `crates/config` | 1 | Layered config (file + `INVOKER_*` env), validation |
| `crates/observability` | 1 | tracing setup, JSON logs, Prometheus metrics |
| `crates/database` | 1 | Pool, migrations, repositories |
| `crates/auth` | 1 | Argon2id, sessions, API tokens, password policy |
| `crates/rbac` | 1 | Permission model, role checks |
| `crates/audit` | 1 | Audit event writer |
| `apps/api-server` | 1 | Axum HTTP API + static frontend |
| `apps/web-frontend` | 1 | Leptos CSR dashboard |
| `crates/agent-protocol` | 2 | Typed agent messages and job operations |
| `apps/linux-agent` | 2 | Agent binary |
| `crates/package-inventory` | 2–3 | Inventory model, RPM/dpkg version comparison, diffing |
| `crates/package-manager` | 3 | dnf/yum/apt adapters |
| `apps/worker` | 4 | Background job runner |
| `crates/cve-intelligence` | 4 | Provider adapters (NVD, CVE.org, KEV, EPSS, OSV, vendors) |
| `crates/vulnerability-engine` | 5 | Correlation, evidence, risk scoring |
| `crates/patch-engine` | 6 | Planning, approvals, rollout |
| `crates/notification`, `crates/alert-engine` | 7 | Outbox, Telegram, SMTP, rules |
| `crates/reporting` | 8 | CSV/PDF |
| `crates/integrations` | 9 | Wazuh, Zabbix, OpenBao (feature-gated) |

## 10. Development roadmap

Sprints 0–10 follow the master prompt. Sprint 1 scope: workspace, config,
logging, PostgreSQL + migrations, Axum, Leptos shell, authentication, RBAC,
audit logging, Docker Compose and systemd foundation.

## 11. Git branch and CI status

- Default branch: `develop` (integration). `main` will be created from the
  first `release/*` branch; nothing is pushed directly to `main`.
- Feature work: `feature/*`, `fix/*`, `security/*`; conventional commits.
- CI (`.github/workflows/ci.yml`): fmt, clippy (`-D warnings`), tests against
  PostgreSQL service, migration validation, `cargo audit`, gitleaks secret
  scanning, CycloneDX SBOM, WASM frontend build. Least-privilege
  `permissions: contents: read`.
- Branch protection must be configured by the repository owner in GitHub
  settings (cannot be set from the development environment).
