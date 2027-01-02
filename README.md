<div align="center">

<img src="docs/images/logo.svg" width="88" alt="">

# Invoker Unified Platform

**Patching, monitoring, security operations and compliance for Linux servers, written in Rust.**

Invoker Patch, Invoker AIOps and Invoker SOC AI in one place: see what is exposed, broken or attacked, why, and fix it with approved, verified steps.

[![CI](https://github.com/InvokerFury/invoker-patch/actions/workflows/ci.yml/badge.svg?branch=develop)](https://github.com/InvokerFury/invoker-patch/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-0.10.0-2563eb)
![Rust](https://img.shields.io/badge/Rust-1.97-b7410e?logo=rust&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-15%2B-336791?logo=postgresql&logoColor=white)
![Agent](https://img.shields.io/badge/agent-x86__64%20%7C%20ARM64-171f2b?logo=linux&logoColor=white)
![License](https://img.shields.io/badge/license-proprietary-687789)

[Features](#features) ·
[Screenshots](#screenshots) ·
[Quick start](#quick-start) ·
[User guide](docs/guide/README.md) ·
[Architecture](#architecture) ·
[Documentation](#documentation) ·
[Changelog](CHANGELOG.md)

<img src="docs/images/dashboard.png" alt="Dashboard with monitoring figures, open CVEs by severity and the table of servers">

</div>

## Features

| | |
|---|---|
| 🧭 **One overview** | The state of every module on the first page, by role, and Ask AI beside every page. Each problem opens its cause. Refreshes live or at a time you choose, in a dark, light or blue theme. |
| 🖥️ **Host inventory** | A small Rust agent reports packages, repositories, pending updates, services, Docker containers and reboot state over mTLS. |
| 🪪 **Host identity** | Every enrolled machine is its own host, also clones with the same machine-id. A copied agent certificate is refused and shown, never mixed in. |
| 📈 **Host metrics** | CPU, memory, disk and network use of every host with history, hosts that run short first. |
| 🚦 **Service checks** | Services, processes, ports, web pages and TLS certificates, checked by each host itself. A service that stops raises an alert. |
| 🌐 **Websites and domains** | Websites, ports, SSL certificates and domain registrations, checked by the server, with uptime and an alert before something ends. |
| 🔌 **Network devices** | Switches, routers and firewalls over SNMP: whether they answer, and the state, traffic and errors of their ports. |
| 🧰 **Runbooks** | Read the log of a service, test a configuration, or restart and check it, as fixed steps with every version and run on record. Restarts need approval, and there is no step for a command. |
| 🛰️ **Security events** | Alerts of Wazuh and Suricata, syslog of firewalls and servers, and JSON webhooks in one form, searchable by host, address, user, rule and MITRE ATT&CK technique. |
| 🚨 **Security incidents** | Events that belong together become one case with a priority that explains itself, an assignee, a verdict and a record that cannot be changed. The AI can suggest a verdict and names the events behind it; a person decides. |
| ✨ **Ask AI** | Optional: questions about your hosts in your own language, answered with links to the records behind them, and a diagnosis of a host that keeps facts and assumptions apart. It only reads, and only what the person may see. Anthropic, OpenAI, Gemini, or a model on your own server. |
| 🛡️ **CVE intelligence** | NVD, CISA KEV, FIRST EPSS and vendor advisories, collected centrally. Stale sources are flagged, never hidden. |
| 🎯 **Accurate assessment** | Matches each distribution's own advisories, so vendor backports count as fixed. Every finding shows its evidence and risk score. A CVE can be accepted with a reason, an end date and a second person's approval. |
| 📦 **Controlled patching** | Dry-run on every host, approval by a second person, schedules per host group, maintenance windows, canary and batches, then verification from a fresh inventory. |
| 🩺 **After patching** | Health checks of services and ports stop a rollout that breaks something. Services that still run old files can be restarted with approval. |
| 📊 **Compliance and reports** | Remediation targets per severity, trends, CSV or PDF export, and scheduled reports by email. |
| 📑 **PCI DSS and ISO 27001** | Every control with status, owner, findings and evidence that cannot be changed and that ends. Figures of patching, accounts, incidents and more are collected as evidence; people judge. It prepares an assessment and is no certification. |
| 📋 **CIS benchmarks** | OpenSCAP scans against CIS Level 1 and 2 Server, on request or on a schedule, with score and failed rules. A scan never changes a host. |
| 🔔 **Notifications** | Telegram, email, Slack, Teams, Discord, ntfy and webhooks, tickets in Jira and ServiceNow, with retries, escalation and recovery messages. A new channel gets every alert; rules narrow it. Each alert shows where its messages went, and the dashboard warns when nobody is told. |
| 🔌 **Optional integrations** | Wazuh, OpenBao, metrics for Prometheus, and the audit log to a syslog server or SIEM. Nothing depends on them. |
| 🌐 **Restricted networks** | Server, agents and package managers work through an outbound HTTP proxy. |
| 🔐 **Security by design** | Typed and signed agent jobs with no remote shell, role-based access, access per host group, single sign-on (OpenID Connect), two-factor login, an audit log that cannot be edited, and signed agent updates with automatic rollback. |

### Supported systems

| Family | Distributions | Advisory source |
|---|---|---|
| RPM | RHEL, Rocky Linux, AlmaLinux 8, 9, 10 | Vendor advisories through OSV |
| RPM | Oracle Linux 8, 9, 10 | Oracle ELSA |
| RPM | CentOS Stream | Red Hat data, shown as "potentially affected" |
| Debian | Debian, Ubuntu LTS | Vendor advisories through OSV |

CI runs the agent on Rocky 9, AlmaLinux 8 and 10, Oracle Linux 9, CentOS
Stream 9, Debian 12, and Ubuntu 22.04 and 24.04.

## Screenshots

Taken from a demo environment with sample data.

| Patch job, from dry-run to verification | Host vulnerabilities |
|---|---|
| ![Patch job with timeline, rollout settings, rollback limits and approval](docs/images/patch-job.png) | ![Vulnerabilities of one host with risk, installed and fixed versions](docs/images/host-vulnerabilities.png) |

| Compliance, light theme | On a phone |
|---|---|
| ![Compliance page with remediation targets](docs/images/compliance-light.png) | <img src="docs/images/mobile.png" width="220" alt="Dashboard on a phone"> |

## Quick start

### Requirements

| | Minimum (trial) | Up to 100 hosts | Up to 1,000 hosts |
|---|---|---|---|
| Server CPU, x86_64 | 2 cores | 2 cores | 4 cores |
| Server memory | 2 GB | 4 GB | 8 GB |
| Server free disk | 20 GB | 40 GB | 80 GB |

Open TCP 443 (dashboard) and 8443 (agents) on the server, and allow it to reach
the internet over HTTPS for the CVE feeds, directly or through an
[outbound proxy](docs/operations/proxy.md).

### Install the server

One script sets up the database, services, first administrator and nginx with
TLS. Choose Docker or systemd and use your own host name or IPv4 address:

```bash
git clone https://github.com/InvokerFury/invoker-patch.git && cd invoker-patch

# Docker (drop --install-docker if you already have Docker Engine)
sudo ./deploy/scripts/install-server.sh docker --domain patch.example.com --install-docker

# or systemd: Ubuntu 24.04, Debian 12 and 13, RHEL family 9 and 10
sudo ./deploy/scripts/install-server.sh systemd --domain patch.example.com
```

At the end the script prints the dashboard address and where the password is.
Then open **Enroll Hosts** in the dashboard to add a server.

**Full tutorial: [English](docs/deployment/install.md) ·
[Bahasa Indonesia](docs/deployment/install.id.md)**, from an empty VM to the
first patch job, with certificates, upgrades, backups, removal and
troubleshooting. Then continue with the
**[user guide](docs/guide/README.md) ([Indonesia](docs/guide/README.id.md))**.

> [!IMPORTANT]
> Try it on a few non-production servers first. See [Known limits](#known-limits).

### Development

Requires Rust 1.97 (pinned in `rust-toolchain.toml`), PostgreSQL 15+ and the
`wasm-bindgen-cli` version in `Cargo.lock`.

```bash
createdb invoker_dev
export INVOKER_DATABASE__URL=postgres://localhost/invoker_dev
export INVOKER_AUTH__COOKIE_SECURE=false        # local HTTP only
export INVOKER_LOG__FORMAT=pretty

./deploy/scripts/build-frontend.sh               # builds dist/web
export INVOKER_SERVER__FRONTEND_DIR=$PWD/dist/web

cargo run -p invoker-api-server -- create-admin --username admin   # password on stdin
cargo run -p invoker-api-server                                    # http://127.0.0.1:8080
cargo run -p invoker-worker                                        # feeds, assessment, rollouts
```

<details>
<summary>Run the checks</summary>

```bash
export DATABASE_URL=postgres://localhost/invoker_dev   # tests create throwaway databases
cargo fmt --all --check
cargo clippy --workspace --exclude invoker-web --all-targets -- -D warnings
cargo clippy -p invoker-web --target wasm32-unknown-unknown -- -D warnings
cargo test --workspace --exclude invoker-web
```

</details>

## Architecture

```mermaid
flowchart LR
  subgraph hosts[Managed Linux hosts]
    A1[invoker-agent]
    A2[invoker-agent]
  end
  subgraph server[Invoker server]
    API[invoker-api<br/>REST API and dashboard]
    W[invoker-worker<br/>feeds, assessment, rollouts, alerts]
    DB[(PostgreSQL)]
  end
  A1 & A2 -- mTLS 8443 --> API
  U([Browser]) -- HTTPS --> API
  API <--> DB
  W <--> DB
  F[NVD, KEV, EPSS,<br/>vendor advisories] --> W
  W --> N[Telegram, email, Slack, Teams, Discord, ntfy, webhooks, Jira, ServiceNow]
  I[Wazuh] -. optional .-> W
```

Agents always connect out to the server. Jobs are typed and signed, and an
agent refuses to apply a transaction that differs from the approved plan.

<details>
<summary>Repository layout</summary>

| Path | Purpose |
|---|---|
| `apps/api-server` | Axum HTTP API (`/api/v1`), serves the dashboard, `invoker-api` CLI |
| `apps/web-frontend` | Leptos (Rust to WASM) dashboard |
| `apps/worker` | Feed synchronisation, assessment, patch rollouts, alerts, retention |
| `apps/linux-agent` | The Linux agent |
| `apps/loadgen` | Simulated agents for load tests |
| `crates/config`, `crates/observability` | Configuration; logs and metrics |
| `crates/database` | PostgreSQL pool, migrations and queries |
| `crates/auth`, `crates/rbac`, `crates/audit` | Passwords and tokens; permissions; audit trail |
| `crates/pki`, `crates/agent-protocol` | Agent CA and signing keys; wire protocol and signed jobs |
| `crates/package-inventory` | Package model, RPM and dpkg version comparison |
| `crates/cve-intelligence` | Feed adapters |
| `crates/vulnerability-engine` | Distribution-aware matching and risk score |
| `crates/patch-engine` | Patch selection, windows and rollout rules |
| `crates/notification`, `crates/secrets` | Alert channels, tickets and syslog; encrypted credentials and key sources |
| `crates/localtime` | Times in the chosen time zone and format |
| `crates/egress` | Outbound proxy for connections to the internet |
| `crates/security-events`, `crates/redact` | Security events of other products in one form; removing secrets from text |
| `crates/external-checks` | Checks of websites, ports, certificates and domains |
| `crates/snmp` | Reading of network devices over SNMP |
| `crates/hostile-input`, `fuzz` | Broken input for everything that reads data from outside; tests only |
| `crates/ai` | Connections to AI providers and the closed list of tools a model may use |
| `crates/policy` | Rules that decide how an action on hosts is approved |
| `crates/compliance` | Controls of PCI DSS and ISO 27001 in our own words |
| `crates/reporting`, `crates/integrations` | CSV and PDF reports; Zabbix and Wazuh clients |
| `migrations/` | SQL migrations, applied on start |
| `deploy/` | Docker, systemd units, monitoring examples, scripts |

</details>

## Documentation

| Topic | Guides |
|---|---|
| **Use** | **[User guide](docs/guide/README.md) ([Indonesia](docs/guide/README.id.md))**: every page, step by step, with screenshots |
| Install | [Tutorial](docs/deployment/install.md) ([Indonesia](docs/deployment/install.id.md)) · [Deployment reference](docs/deployment/README.md) · [Agent](docs/deployment/agent.md) · [Releases and verification](docs/deployment/releases.md) |
| Vulnerabilities | [CVE intelligence](docs/operations/cve-intelligence.md) · [Assessment](docs/operations/vulnerability-assessment.md) · [Risk score](docs/operations/risk-scoring.md) · [Accepted CVEs](docs/operations/exceptions.md) |
| Operate | [Approvals and policies](docs/operations/approvals.md) · [AI](docs/operations/ai.md) · [Customers](docs/operations/tenants.md) · [CIS benchmarks](docs/operations/benchmarks.md) · [Applications](docs/operations/applications.md) · [Docker](docs/operations/docker.md) · [Branding](docs/operations/branding.md) · [Patching](docs/operations/patching.md) · [Health checks](docs/operations/health-checks.md) · [Service checks](docs/operations/service-checks.md) · [External checks](docs/operations/external-checks.md) · [Availability (SLA)](docs/operations/availability.md) · [Maintenance periods](docs/operations/maintenance.md) · [Network devices](docs/operations/network-devices.md) · [Service restarts](docs/operations/service-restarts.md) · [Compliance](docs/operations/compliance.md) · [PCI DSS and ISO 27001](docs/operations/frameworks.md) · [Risk register](docs/operations/risks.md) · [Notifications](docs/operations/notifications.md) · [Alert dependencies](docs/operations/alert-dependencies.md) · [Agent updates](docs/operations/agent-updates.md) |
| Integrate | [Integrations](docs/operations/integrations.md) · [Security events](docs/operations/security-events.md) · [Audit log to a SIEM](docs/operations/audit-forwarding.md) · [Metrics](docs/operations/metrics.md) · API reference at `/api/v1/openapi.json` |
| Run at scale | [Capacity](docs/operations/capacity.md) · [Disaster recovery](docs/operations/disaster-recovery.md) · [Retention](docs/operations/retention.md) · [Time zone and NTP](docs/operations/time.md) · [Outbound proxy](docs/operations/proxy.md) |
| Develop | [Product](docs/PRODUCT.md) · [Architecture](docs/architecture/overview.md) · [Development](docs/development/README.md) · [Design system](docs/development/ui-redesign.md) · [Decisions](docs/architecture/adr) · [Host access](docs/security/host-access.md) · [Threat model](docs/security/threat-model.md) · [Security testing](docs/security/testing.md) |

## Known limits

- The developers have not yet run it against real Wazuh, Suricata, firewalls, Telegram, Slack, Teams, Discord, Jira or ServiceNow. Email was
  tested with a mail server on the same machine only.
- Clones were tested with containers and simulated machines, not on Proxmox, VMware or Hyper-V.
- The agent runs on x86_64 and 64-bit ARM. The prebuilt server is x86_64 only.
- The prebuilt server and worker need glibc 2.34 or newer (RHEL 9, Debian 12,
  Ubuntu 22.04 and later). On RHEL 8 use the container image. The agent is
  static and runs on all supported systems.
- Rollback is not automatic. Each job shows what can and cannot be undone
  before approval.
- CVE.org is covered through NVD, which republishes its records.

## Security

Please report vulnerabilities as described in [SECURITY.md](SECURITY.md), not in a
public issue.

## License

Proprietary. All rights reserved by the repository owner until a license is chosen.
