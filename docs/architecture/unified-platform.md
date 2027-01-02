# Invoker Unified Platform: assessment and plan

Invoker Patch grows into one platform with three modules: **Invoker Patch**
(vulnerabilities, patching, compliance), **Invoker AIOps** (monitoring,
diagnosis, prediction, remediation) and **Invoker SOC AI** (events, detection,
investigation, response). This document says what the repository had when the
work started, what is missing, and in which order it is built. It is the place
to continue from: update the [status](#plan-and-status) in the pull request that
changes it.

Why it is built this way: [ADR-0009](adr/0009-unified-platform.md).

## Starting point

Assessed on 2026-12-26 at `develop` 9a5c7cf (version 0.6.0), before any change.

| Check | Result |
|---|---|
| `cargo fmt --check`, `cargo clippy -D warnings` (workspace and dashboard) | clean |
| `cargo test --workspace` with PostgreSQL 16 | 428 passed, 0 failed, 2 ignored |
| Size | 22 workspace crates and programs, 37 migrations, 66 tables, 173 documented API operations, 26 dashboard page modules, 27 permissions, 4 built-in roles |

### What exists and is reused

| Needed by the platform | Already there |
|---|---|
| Agent channel | mTLS with an internal CA, certificate renewal and revocation, replay protection (ADR-0007) |
| Actions on hosts | Closed set of typed jobs, signed with Ed25519, addressed to one agent, with expiry (ADR-0004); signed agent updates with rollback |
| Access control | Permissions checked by every handler, custom roles, limit to host groups, API tokens; a test walks every route |
| Audit trail | Written in the transaction of the action, `UPDATE` blocked, forwarding to a SIEM |
| Approval by a second person | Three times, each with its own table: patch jobs, service restarts, accepted CVEs |
| Alerts and notifications | Rules, deduplication, delivery queue with retry, nine channel kinds including Jira and ServiceNow |
| Secrets | Sealed with a master key from the environment, OpenBao or a key file; never returned by the API |
| Background work | PostgreSQL as queue with `SKIP LOCKED` (ADR-0002), worker loops, live updates to the dashboard |
| Login | Argon2id, two-factor login, single sign-on with OIDC, session control |
| Compliance | Remediation targets, daily history, CIS scans with OpenSCAP, PDF and CSV reports |
| Outside systems | Zabbix and Wazuh, read-only, with connection test and state; one outbound proxy setting |
| Operations | Health endpoints, Prometheus metrics, backup and restore scripts, load generator, install tests on real systemd hosts |

### What is missing

| Area | Finding |
|---|---|
| **Tenants** (added since, [ADR-0010](adr/0010-tenants.md)) | None. Every table and query covers one organization. The limit to host groups separates teams, not customers. |
| Metrics | Load, memory and disk size were reported but only the last value was kept. No history. |
| AI (added since, [ADR-0012](adr/0012-ai-gateway.md)) | Nothing: no provider, no tool registry, no safety controls. |
| Policy and approval (added since, [ADR-0011](adr/0011-decisions.md)) | No shared engine. Three separate approvals with the same rule. |
| Security events (ingestion and search added since, [ADR-0014](adr/0014-security-event-store.md)) | Wazuh alerts are polled into `integration_events`. No ingestion, normalisation, correlation, search or incidents. |
| Threat intelligence | CISA KEV and EPSS for CVEs. No indicators (addresses, domains, hashes). |
| Response | No firewall or Cloudflare connection, no action besides patching, restart and reboot. |
| Compliance frameworks | No control catalogue, evidence store, risk register or assessments. |
| Scale-out (added since, [ADR-0022](adr/0022-several-servers.md)) | One API process is assumed for rate limits and the replay cache; both live in memory. |

### Risks

1. **Tenant isolation added late is the largest one.** Every query is
   concerned. It gets its own slice with a test that walks every route, before
   any second tenant can be created.
2. **Volume.** Metrics and security events grow with the fleet and must not slow
   down patching. They get their own tables, limits and retention, and each has
   one module that owns its queries, so that the store can be changed
   ([ADR-0008](adr/0008-host-metrics.md)).
3. **AI reads text that attackers write** (logs, host names, event text). A
   model only ever proposes. Permissions, policy and approval are decided by
   code that the model cannot reach.
4. **Automation can break production.** The default is approval by a person.
   Acting without one needs a policy that a person approved for that action and
   those hosts.
5. **Compliance claims.** The product collects evidence. It never says that an
   organization is certified or compliant with PCI DSS or ISO 27001.
6. **Licences.** The text of ISO/IEC 27001 and PCI DSS is protected. Catalogues
   hold control numbers and descriptions in our own words, not the standard's text.

## Target

```mermaid
flowchart LR
  subgraph Hosts
    A[invoker-agent]
  end
  S[Security sources<br/>Wazuh, syslog, firewalls]
  subgraph API[invoker-api]
    C[Agent channel<br/>mTLS]
    R[REST API<br/>permissions, limits]
  end
  subgraph W[invoker-worker]
    P[Patch and assessment]
    O[Alerts, forecasts,<br/>detection]
    G[AI gateway<br/>optional]
    E[Policy and approval]
  end
  DB[(PostgreSQL)]
  M[AI providers]
  A -- inventory, metrics --> C
  E -. signed typed jobs .-> A
  S --> R
  C --> DB
  R --> DB
  P --> DB
  O --> DB
  G --> DB
  E --> DB
  G -. redacted evidence .-> M
  G -- proposals only --> E
```

Rules for every slice:

- One agent, one identity system, one audit trail, one permission model.
- Monitoring, ingestion and patching work with every AI provider down or none
  configured.
- Forecasts and scores are computed by code. A model explains, it does not
  calculate or decide.
- No value is invented. What was not measured is shown as not measured, and an
  integration that is not configured says so.
- A slice goes from the source of the data to the dashboard, with tests and
  documents, and is usable when it is merged.

## Plan and status

Status: **done** (merged with tests), **in review**, **next**, **planned**,
**on hold** (only when the owner asks).

On 2026-12-26 the owner narrowed the scope to what operations needs: monitoring of
Linux hosts, services, resources, network devices, ports, certificates and domains
comes first, and of the SOC only the core with Wazuh. Slices 10a and 10b were added,
10 became smaller, and 11 and 12 wait.

| # | Phase | Slice | Done when | Status |
|---|---|---|---|---|
| 0 | 0 | This assessment | Written down with baseline results | done |
| 1 | 1, 2 | Host metrics: CPU, memory, disks, network; history; Infrastructure page | An enrolled agent's samples show on the dashboard and can be queried back | done |
| 2 | 2 | Alerts on resource limits; deterministic forecast of full filesystems, with its uncertainty | A host over its limit raises one alert, which ends by itself; a forecast needs enough history or says so | done |
| 3 | 1 | Tenants: a default tenant for existing data, tenant on users, hosts, tokens, integrations and audit; row level security as second line | A test walks every route as another tenant and finds nothing | done |
| 4 | 1 | Policy and approval engine; the three existing approvals move onto it | Old API answers unchanged; no action runs without a decision on record ([ADR-0011](adr/0011-decisions.md)) | done |
| 5 | 2 | Service checks: port, HTTP, certificate expiry, process; processes with the highest use | A stopped service raises an alert ([service checks](../operations/service-checks.md)) | done |
| 6 | 1 | AI gateway: providers, limits, cost, failover; tool registry; redaction | Works with none, one or a failing provider; tests with hostile log text ([ADR-0012](adr/0012-ai-gateway.md), [AI](../operations/ai.md)) | done |
| 7 | 2 | Diagnosis that cites metrics, services, changes and alerts | Every fact links to a record; without evidence it says so ([AI](../operations/ai.md#diagnosis)) | done |
| 8 | 2 | Runbooks and remediation through signed typed jobs | Approved action runs, is verified and audited; high risk always needs a person; a diagnosis can use the log that a runbook read ([ADR-0013](adr/0013-runbooks.md), [runbooks](../operations/runbooks.md)) | done |
| 9 | 3 | Event pipeline: ingestion, common schema, deduplication, search, retention; Wazuh, syslog, webhook first | Events of a real Wazuh are found by search ([ADR-0014](adr/0014-security-event-store.md), [security events](../operations/security-events.md)). So far tested with a stand-in for Wazuh only | done |
| 10a | 2 | External checks by the server: websites, ports, certificates, domain registrations | An unreachable website and a certificate that ends soon raise an alert ([ADR-0015](adr/0015-external-checks.md), [external checks](../operations/external-checks.md)). Domains so far tested with a stand-in for the registries only | done |
| 10 | 3 | Core of the SOC only: important events of Wazuh and other sources become incidents with reasons, priority, verdict and record | Related events become one assigned incident with one alert ([ADR-0016](adr/0016-incidents.md), [incidents](../operations/incidents.md)). So far tested with sample events only | done |
| 10c | 3 | AI triage of an incident, optional: suggests a verdict and cites events; without evidence it asks for a person; never closes | A verdict without an event of that incident is not shown as one ([ADR-0017](adr/0017-incident-triage.md), [incidents](../operations/incidents.md#ai-triage)). So far tested with a stand-in for the model only | done |
| 10b | 2 | Network devices over SNMP, read only: up or down, state, traffic and errors of ports | A device or port that goes down raises an alert ([ADR-0018](adr/0018-network-devices.md), [network devices](../operations/network-devices.md)). So far tested with stand-ins and Net-SNMP only, not with a real switch | done |
| 11 | 3 | Indicators: AbuseIPDB, OTX, MISP, VirusTotal, TAXII; AI investigation | Matches show source and age; findings cite events | on hold |
| 12 | 3 | Response: Cloudflare, FortiGate, host; allow-list, expiry, rollback | Tested against a controlled account or device; Cloudflare's own addresses are refused | on hold |
| 13 | 4 | Control catalogues for PCI DSS 4.0.1 and ISO 27001:2022, evidence with hashes, judgements, findings, reports | Both catalogues can be assessed; expired evidence is flagged ([ADR-0019](adr/0019-frameworks.md), [frameworks](../operations/frameworks.md)) | done |
| 13b | 4 | Risk register: rating, treatment, acceptance by a second person, evidence for both frameworks | An accepted risk has a reason, a second person and an end date ([ADR-0020](adr/0020-risk-register.md), [risks](../operations/risks.md)) | done |
| 14 | 5 | Common navigation, global overview, assistant panel, product name | Every page is reachable by permission; phone and desktop ([ADR-0021](adr/0021-one-platform.md)) | done |
| 15 | 6 | Requirement matrices for OWASP Top 10:2025, ASVS 5.0 and API Security; AI and tenant tests; fuzzing | Each line names its test or says what is open ([Security testing](../security/testing.md)) | done |
| 16 | 7 | Several API replicas, load, failure and restore tests, guides | Two servers survive the loss of a server, a worker and the database, and a restored backup is identical ([ADR-0022](adr/0022-several-servers.md), [several servers](../deployment/several-servers.md)) | done |
| 17 | 5 | Monitoring first: status and problems on the dashboard, history charts, alerts for silent hosts and load, calmer design; the pages of security operations removed, their API stays | A host that stops raises an alert, but not when the server was away; every chart has a period | done |
| 18 | 2 | SLA report of hosts and websites, to download | Availability is counted only while it was measured; downtime during patching is shown apart ([ADR-0023](adr/0023-availability.md), [availability](../operations/availability.md)) | done |
| 19 | 2 | Linux monitoring as complete as operators know it from Zabbix: compare, then add what is missing | Written comparison; each new figure has its source and a test ([host metrics](../operations/host-metrics.md#compared-with-zabbix)) | done |
| 20 | 2 | Maintenance periods for hosts, websites and devices | Alerts wait until the work is over, and downtime is planned ([ADR-0024](adr/0024-maintenance-periods.md), [maintenance](../operations/maintenance.md)) | done |
| 21 | 2 | Alert limits in the dashboard, for all hosts and for groups | Changed without the server's file or a restart ([ADR-0025](adr/0025-alert-limits.md), [host metrics](../operations/host-metrics.md#settings)) | done |
| 22 | 2 | CPU and memory of each container, with history | From control groups, by name, 5 minutes and hourly ([Docker](../operations/docker.md#cpu-and-memory)) | done |
| 23 | 2 | History of each filesystem, disk and network card | From the samples agents already send ([host metrics](../operations/host-metrics.md#history-of-one-device)) | done |
| 24 | 2 | Applications: servers, websites and domains under one name; servers as a table with details; availability by kind | State and uptime come from the parts, never typed in ([applications](../operations/applications.md)) | done |
| 25 | 2 | Alert dependencies: messages about what is behind a failed switch, host or website wait | One outage, one message, and nothing is hidden by a circle ([ADR-0026](adr/0026-alert-dependencies.md), [alert dependencies](../operations/alert-dependencies.md)) | done |
| 26 | 2 | Service checks of log files: alert when a text is written | A text in a log raises an alert, also across a rotation, and no line leaves the host ([service checks](../operations/service-checks.md#log-files)) | done |
| 27 | 2 | *How to fix* next to each problem: steps, and buttons for what runbooks can do | A fix runs from the panel and shows its result; what changes a host is approved ([runbooks](../operations/runbooks.md)) | done |
| 28 | 1 | One identity for each enrolled machine, also for clones | Clones of one template are separate hosts, and a copied certificate is refused and shown ([ADR-0027](adr/0027-host-identity.md), [identity](../deployment/agent.md#identity)). Tested on containers and simulated machines, not yet on Proxmox, VMware or Hyper-V | done |
| 29 | 2 | Alerts reach people without a rule, and say where they stopped | A host that stops is one message in the mailbox; a channel or worker that fails is shown ([notifications](../operations/notifications.md#is-alerting-itself-working)). Email tested with Postfix on the same machine only | done |
| 30 | 5 | Dashboard for daily use: refresh at a chosen time, problems that open their cause, the version with a notice of newer releases, a blue theme | Every problem leads to what it is about, and a newer release shows to administrators only ([design system](../development/ui-redesign.md)) | done |
| 31 | 1 | One time zone and format for the installation, and a look at the clock of the server | Dashboard, messages and PDF show the chosen zone, and a wrong clock raises an alert ([time](../operations/time.md)). Not tried with a public NTP server or a real chrony machine | done |

The dashboard part of phase 5 is not left to the end: each slice brings its own
pages, and slice 14 brings them together.

### Needs from the owner

- Live tests of providers and devices (AI, Cloudflare, FortiGate, threat
  intelligence, Wazuh) need accounts or test devices. Until then they are tested
  against stand-ins, and the documents say so.
- Decided on 2026-12-26: customers share one installation, so tenants come
  before AI and SOC.
