# Changelog

All notable changes are documented here. Format: [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

## [0.11.0] - 2027-01-02

Alerts arrive without a rule by hand, cloned machines are separate hosts, and times are shown in your own time zone.
0.10.0 agents keep working. Five database migrations. Read
[the upgrade notes](docs/deployment/README.md#from-0100-to-0110) first.

### Added
- The dashboard refreshes at a time of your choice, next to *Refresh*: 30 seconds to 1 hour, *Live* as before, or *Off*.
  The choice is kept in the browser.
- The version of the server below the name of the user in the sidebar. A yellow *!* beside it tells administrators that a
  newer release is published and opens its notes. The worker asks GitHub twice a day; `updates.enabled = false` turns
  that off. Also `GET /api/v1/version`.
- Filter *With a failed service* in the list of hosts.
- A third theme, *Blue*, in the top bar and under *Settings*.
- A new channel gets every alert by itself. A rule by hand is only needed to choose what is sent. In the API:
  `all_alerts` of a channel.
- Each alert shows the way of its messages and where they stopped: which rule matched or why none did, when the worker
  took a message, and what the service answered. Also `GET /api/v1/alerts/{id}/trace`.
- A warning on the dashboard and under *Notifications* when alerts reach nobody: no channel, no rule, a worker that
  is stuck, late messages or a failing channel. Also `GET /api/v1/notifications/health`.
- Alert `notifications.failing` when a channel does not deliver, sent through the other channels.
- `notifications.watchdog_url`: called once a minute while alerting works, so that a service outside can raise the alarm
  when the server is down. `GET /health/alerting` of the worker says the same.
- Metrics and example alerts about alerting itself. See `docs/operations/notifications.md`.
- Channels show the last test, the last alert and whether a rule sends to them. A test warns when none does.
- *Identity* on each host: agent UUID, certificate, machine-id, VM UUID, boot id, MAC addresses, what other hosts share
  with it, other machines that use its certificate, and what changed. Hosts with a problem are marked in the list and can
  be filtered. Administrators can mark a warning as reviewed, choose the right one of two machines, or create a token with
  which a machine becomes the host again. See `docs/deployment/agent.md#identity`.
- `GET /api/v1/hosts/{id}/identity`, `POST .../identity/review`, `POST .../identity/copies/{copy}/adopt`,
  `POST .../recovery-token`, and `identity_problem` for `GET /api/v1/hosts`.
- `invoker-agent enroll --new-identity` and `install-agent.sh --new-identity`.
- Alert rules can be edited and turned off in the dashboard.
- *Settings > Time*: time zone, date format and 12 or 24 hours for the dashboard, alerts, emails and PDF reports. Also
  `GET` and `PUT /api/v1/time-settings`, and `time` in `/auth/me`. See `docs/operations/time.md`.
- The clock of the server is compared with time servers (NTP), those of the system or your own. Alert
  `server.clock_off` from 10 seconds on.

### Changed
- Times are shown in Asia/Jakarta instead of UTC until another zone is chosen. The API and CSV files stay in UTC.
- `from` and `to` of `GET /api/v1/reports/{kind}` are days in the chosen time zone, except for availability.
- Maintenance periods are entered and shown in the chosen time zone instead of that of the browser.
- *Integrations* no longer offers Zabbix and Grafana. A Zabbix connection that exists keeps working and can be changed or
  deleted there. `/metrics` stays as it is.
- Every problem and figure on the dashboard, in the bell and in *Notifications* opens what it is about: the service, check,
  port, CVE or patch job, or the hosts that are offline, instead of a general list.
- At the upgrade, channels get every alert if no alert rule exists yet. Alerts that are open then are sent once.
- A host counts as offline after 3 minutes instead of 5 (`agent.offline_after_secs`, `notifications.offline_alert_minutes`).
  Values in an existing configuration file stay.
- A new alert rule in the dashboard starts with *Medium and above* instead of *High and above*.
- Enrolling again keeps the host only when the agent has its earlier files (0.11.0 agent) or with a recovery token.
  The machine-id no longer counts.

### Fixed
- Saving the members of a host group removed hosts from it without a word when there are more than 200 hosts, because the
  form knew only the first 200. It now loads all of them, and does not open when that fails.
- The history of a CVE said *Epss* instead of *EPSS score*.
- Links to a part of the hosts, such as *Offline* or *Reboots needed* on the dashboard, showed all hosts.
- An alert rule with *Only CISA KEV vulnerabilities* never sent any other alert, also when it named kinds such as
  *Host: offline*. The option now filters vulnerabilities only. Open alerts that it held back are sent once at the upgrade.
- The page of a host kept showing *Online* after the host went offline, until it was loaded again.
- An alert that was open before a rule or channel was added or corrected was never sent. It is now, once.
- When one part of the search for problems failed, such as reading resources, the parts after it did not run. Silent hosts
  could go unnoticed this way.
- The dashboard, the metrics and the alerts use the same limit for *offline*, also with a long heartbeat interval.
- Cloned machines with the same machine-id are separate hosts. Before, enrolling the second one took over the first and
  cut off its agent.
- A clone of a machine with an enrolled agent no longer mixes its packages, metrics and heartbeats with those of the
  original. It is refused and shown until it is enrolled as its own host.
- A new host name or machine-id shows after the next heartbeat, without a restart of the agent.
- An agent that is stopped while it stores a renewed certificate no longer ends up with a key that does not fit.
- An API server that ran for 90 days without a restart lost all agents, because the certificate of its agent listener ran
  out. It now gets a new one every day.
- With a heartbeat interval longer than `agent.offline_after_secs`, a clone could take the place of the original between two
  heartbeats. The limit is now the one that the dashboard uses.
- A channel with an old message that was never delivered raised *Messages to … are not delivered* as soon as one new
  message had to be tried again. Only messages lost since the channel last worked count.
- Telegram refused an alert whose long text has many `&`, `<` or `>`, and it was never delivered.
- Emails have a `Message-ID`, which some mail servers ask for.
- A vendor advisory that was corrected and no longer names a release kept its packages marked as vulnerable there. This
  works for corrections from now on.
- When an advisory lists several fixed builds of the same package version, a host with the lower one no longer counts as
  vulnerable. Advisories that are stored already change when the vendor updates them.
- One alert from Wazuh that cannot be read no longer ends the import of the alerts after it until the next one.
- When one step of the daily deletion of old data failed, the steps after it did not run.

## [0.10.0] - 2026-12-29

Problems can be repaired from the dashboard: every problem has its steps, and many have a button that runs the fix.
0.9.0 agents keep working. One database migration. Read
[the upgrade notes](docs/deployment/README.md#from-090-to-0100) first.

### Added
- *How to fix* next to each problem on the dashboard, and in *Notifications*: what the problem means, the steps to repair
  it, and buttons for what the platform can do, such as reading a log or restarting a service. The fix runs from
  the panel, which shows its progress and result; what changes a host asks first and still needs its approval.
- Runbooks *Make room on the disk* (downloaded packages and old system log) and *Set the clock right*. A person always
  approves them. They need the agent of this version.
- Runbooks can turn off a service that failed and that the host does not need, and turn it on again. A person always
  approves this. Never for SSH, firewalls or what the system needs, nor for a service that runs. Needs the agent of
  this version.
- `approve` in `POST /api/v1/runbook-runs` asks for a run and approves it in one step. Refused unless you may approve and
  `patching.allow_self_approval` is on.

### Changed
- A policy for service restarts no longer applies to runbooks that change a host without touching a service.

## [0.9.0] - 2026-12-29

Servers in one table with their details, applications that group servers and websites, one message for one outage, and
checks of log files. The dashboard shows monitoring and vulnerabilities together. 0.8.0 agents keep working.
Three database migrations. Read [the upgrade notes](docs/deployment/README.md#from-080-to-090) first.

### Added
- *Applications*: give a name to the servers, websites and domains that belong together, and see their IP addresses,
  state and uptime in one place. See `docs/operations/applications.md`.
- A table of servers on the dashboard and on *Resource usage*: IP address, uptime, memory, load, CPU, free memory,
  fullest partition and whether the agent is heard of. It can be searched by name or IP and filtered by application.
  Click a server for its resources below: disk space, inodes and swap, with charts of CPU and memory.
- *Notifications > Dependencies*: say what is reached through a switch, host or website. While that is down, messages
  about what is behind it wait, so one outage is one message. See `docs/operations/alert-dependencies.md`.
- *Service checks* can look for a text in a log file and raise an alert when it is written. The agent opens only files in
  `/var/log`, or in the directories of the new setting `log_dirs` in `agent.toml`, and sends no line of them. Needs the
  new agent. See `docs/operations/service-checks.md`.
- Charts of a host show mean, highest and last point of each line. The memory chart also has the highest sample.

### Changed
- The menu is shorter: *AIOps*, *Vulnerabilities & patching*, *Compliance* and *Platform* are closed until you click them
  or open one of their pages.
- `held` of an alert is also true while an outage in front holds its message back; the new `behind` names it.
- *Availability (SLA)* has a tab each for servers, for websites and ports, and for applications, with the IP addresses of
  servers. PDF and CSV hold what the tab shows; the columns *Addresses* and *Applications* are new, at the end.
- The dashboard shows updates and vulnerabilities right below the monitoring figures, with a new chart of the open CVEs
  by severity. *Update status* is shown again, unless *Customize* was used in this browser before.
- The table of servers replaces the cards of hosts and the list of fullest disks on the dashboard.

### Fixed
- Every connection to the database now turns off the just-in-time compilation of PostgreSQL. It was left on in the
  worker, and in the API of installations without the database role `invoker_tenant`, such as those upgraded from
  before 0.7.0. There, larger queries could take seconds.
- The filter for vulnerabilities of low severity leaves out none that the figures count as low.
- The pages with results of service checks stay fast on a new installation and with many checks.
- The table of servers fits on a laptop screen, with its status.

## [0.8.0] - 2026-12-28

Monitoring comes first: a new dashboard, history charts for hosts, disks, network cards and containers, alerts for
hosts that went silent and many more causes, availability (SLA) reports, maintenance periods, and alert limits set in the
dashboard. The pages of *Security operations* are gone; the data stays. 0.7.0 agents keep working.
Six database migrations. Read [the upgrade notes](docs/deployment/README.md#from-070-to-080) first.

### Added
- Alert when a host is not heard of for 5 minutes (`notifications.offline_alert_minutes`). It ends by itself, and time in
  which the server itself was away does not count.
- Alert when the load stays at 2 or more for each processor core for 15 minutes (`notifications.load_alert_per_core`).
- History on the dashboard and on *Resource usage*: CPU and memory, load, network, disk traffic and reporting hosts, for
  24 hours to 90 days. Each host also has charts of its load and of its fullest filesystems by day.
- Problem history: the problems of each day, and how long the latest ones lasted, for all hosts and for one host.
- *Availability (SLA)*: uptime of every host, website and port by month against a target, with downtime, outages and each
  day. As PDF and CSV, and by email on a schedule. Downtime during patching is shown apart, and time that was not
  measured never counts. Hosts are measured from this version on. See `docs/operations/availability.md`.
- Hosts with an agent from this version on also show since when they run, processes, open files, logged-in users, the
  difference of the clock and the speed of network cards, with charts of processes, open files and the kernel's work.
- Alerts for swap, inodes, slow disks, filesystems that became read-only, network cards (link, errors, use), the
  kernel's limits of processes and open files, and the clock. A host that was rebooted, or whose accounts, name or
  operating system changed, is told once. Alert rules without a choice of event kinds send these too.
  See `docs/operations/host-metrics.md`, which also compares with Zabbix.
- *Maintenance*: periods, once or every week, for hosts, groups, environments, websites and network devices. Monitoring
  alerts are recorded but wait until the period is over, and only what is still broken is sent. Downtime counts as
  planned in the SLA report. See `docs/operations/maintenance.md`.
- *Notifications > Alert limits*: the limits of the alerts on hosts, for all hosts or for a host group, without a restart.
  The configuration of the server has the defaults. See `docs/operations/host-metrics.md`.
- CPU and memory of each Docker container, with its limit and a history of up to 90 days, on *Containers* and on the
  *Docker* tab of a host. Hosts need the agent from this version on. See `docs/operations/docker.md`.
- History of each filesystem, disk and network card, up to 90 days: choose its name on the *Metrics* tab of a host. Works
  with agents from 0.7 on. See `docs/operations/host-metrics.md`.
- `retention.availability_days` (800). The hourly figures of websites and ports are now kept as long, instead of 180 days.
- API: `GET /availability`, `GET /reports/availability`, `/maintenance-periods`, `/alert-limits`,
  `/hosts/{id}/containers/history`, `/hosts/{id}/devices/history`; `held` of alerts; `cpu`, `memory_bytes` and
  `memory_limit_bytes` of containers and `sort` of `/containers`.
- API: `GET /alerts/history`, `GET /hosts/{id}/filesystems/history`; `/alerts` takes `state=unresolved`,
  `category=monitoring` and `worst_first=true`; `/aiops/metrics` also has load, disk and network.

### Changed
- The dashboard starts with the state in one sentence and the open problems, then monitoring, history and all hosts.
- Calmer design in both themes: colour marks problems only, fewer borders, larger figures. Monitoring is the first group
  of the menu after Overview.

### Removed
- The menu *Security operations* with its pages, the *Events* tab of a host and the AI triage of incidents in the
  dashboard. The API, the collection and all stored data stay.

### Fixed
- The menu of a row was cut off at the lower edge of a short table, for example of a few hosts.

## [0.7.0] - 2026-12-28

Invoker Patch becomes Invoker Unified Platform. New next to patching: monitoring of hosts, services, network devices,
websites, certificates and domains; security events and incidents; runbooks; compliance with PCI DSS and ISO 27001 with a
risk register; several customers in one installation; and an AI that explains and suggests, off by default.
Everything of 0.6.0 stays, and its agents keep working. Seventeen database migrations.
Read [the upgrade notes](docs/deployment/README.md#from-060-to-070) first.

### Performance
- Every page was measured with 1,000 hosts and 20 million rows, and most slow ones are 2 to 160 times as fast: the
  findings of one host, compliance, vulnerabilities, packages, the overview, the audit log and the figures of security
  events. See `docs/operations/capacity.md#every-page-and-query`.
- Docker and `install-server.sh` wait up to 15 minutes for the server at an upgrade, so that a large database can be
  brought up to date without the worker being left out.

### Security
- The limit of wrong passwords and codes is shared by all API servers of one installation, and a restart no longer resets it.
- The API and the worker refuse to start when the master key or the agent CA is missing or belongs to another
  database. Before, they made new ones without a word, and stored credentials and all hosts were lost.
- **Everybody signs in once more after this upgrade**: the session cookie has a new name that no other host of the domain
  can set. A new login now also ends the session that the browser had before.
- The upgrade from 0.6.0 already stops when the key files are missing, not only later starts.
- Guesses at the same time no longer pass the login limit together, a whole IPv6 network counts as one address, and
  only a few passwords are checked at once, so that logins cannot use up the memory.
- New passwords must not be one of 20,000 common ones or a variation of the product's name. Existing passwords stay valid.
- Changes that a signed-in user is not allowed to make are in the audit log as `access.refused`.
- Evidence files must be a document, picture, text or archive whose content fits its name.
- Secrets that start like a mark of the redaction are now removed too, and host names with empty parts are refused.
- Every answer carries the security headers, also the ones for too large requests and errors.
- The login pages show the new product name.
- New document *Security testing*: the product compared with OWASP Top 10:2025, API Security Top 10 and ASVS 5.0, with
  the test for each line and what is open. Fuzzing for twelve kinds of input. See `docs/security/testing.md`.

### Added
- Several API servers and workers can serve one installation behind a balancer. See `docs/deployment/several-servers.md`.
- `invoker-api accept-new-keys agent-ca|secrets`, for the case that a key is lost for good.
- `tests/failure/run.py` kills a server, a worker and PostgreSQL under load and restores a backup. It runs in CI.
- While the database cannot be reached, the API answers 503 and says so, instead of 500.
- The dashboard sums up every module on top, each card linked to its page, and has the panels *Maintenance windows* and
  *AI insights*. One request, `GET /api/v1/overview`, answers it; a part that the caller may not read is null.
- *Ask AI* opens beside every page, and on the page of a host starts with a diagnosis of that host.
- Risk register: asset, threat, rating before and with the measures, treatment, plan, owner and review of every risk, a
  matrix, and links to the controls that treat it. Accepting a risk needs a reason, a review within a year and a second
  person. Nothing is deleted, and every decision stays in the history. Report `risks`, also on a schedule. The
  figures are weekly evidence for the controls about risks. See `docs/operations/risks.md`.
- PCI DSS 4.0.1 and ISO/IEC 27001:2022: all 63 sections and 116 clauses and controls in our own words, each with
  status, statement, owner, dates, evidence, findings and history. *Implemented* needs valid evidence, and
  *not applicable* a second person. Evidence cannot be changed, has a SHA-256 and an end, and can serve many controls.
  The platform collects figures from its own data every week. Reports `pci_dss` and `iso_27001`, also on a
  schedule. New permission `frameworks.write` for administrators and security analysts, new setting
  `retention.evidence_days`. This is no certification. See `docs/operations/frameworks.md`.
- Network devices: the server reads switches, routers, firewalls and access points over SNMP 2c or 3,
  and never changes them. It shows whether they answer, and the state, traffic and errors of their ports.
  Alerts `network.device_down`, and for the ports you watch `network.port_down` and
  `network.port_errors`. New page *Network devices*. Reading needs `metrics.read`, changing
  `hosts.write`. Other customers reach public addresses only. See `docs/operations/network-devices.md`.
- AI triage of a security incident, optional: *Ask the AI* suggests a real attack, a false alarm or
  harmless activity, with links to the events that show it, or says that a person has to look. It never
  closes or changes anything. A verdict without an event of the incident does not count, and neither
  does *harmless* without an earlier incident of the same kind that a person closed. Needs
  `incidents.write` and `ai.use`. *Ask AI* can now also look up security incidents and events, for
  people with `security_events.read`. See `docs/operations/incidents.md#ai-triage`.
- Security incidents: severe security events that belong together open one incident, with the reason why
  each event is part of it and a priority from 0 to 100 that shows its parts, among them open
  vulnerabilities of the host. People assign, comment and close it as real attack, false alarm or
  harmless activity; every step stays on record. A noisy rule can be muted until a date. New page
  *Incidents*, alert `security.incident`, a setting for each event source, and the permission
  `incidents.write` for administrators and security analysts. See `docs/operations/incidents.md`.
- External checks: the server checks websites, TCP ports, SSL certificates and the registration of
  domains, and raises an alert after two failures in a row, or some days before a certificate or domain
  ends. Websites and ports show uptime and time to answer. New page *Websites & domains*, alerts
  `external.unavailable`, `external.certificate` and `external.domain`. Reading needs `metrics.read`,
  changing `hosts.write`. Other customers reach public addresses only. See
  `docs/operations/external-checks.md`.
- Security events: alerts of Wazuh and Suricata, syslog and JSON webhooks are brought into one form,
  stored once and without known secrets, and can be searched by host, address, user, rule and MITRE
  ATT&CK technique. New pages *Security events* and *Event sources*, and a tab on each host. A Wazuh
  integration with an indexer fills them by itself. Syslog is off until a port is set under
  `[security_events]`, and is for the operator. They are kept for
  `retention.security_events_days` (30). Permissions `security_events.read` for administrators,
  security analysts and auditors, `security_sources.write` for administrators. See
  `docs/operations/security-events.md`.
- Runbooks: fixed steps that a host carries out, such as reading the log of a service, testing a
  configuration, or restarting a service and checking that it runs. Eight come with the platform, own ones
  keep every version. Runs that only read start at once; one that restarts needs a second person or a
  policy, and policies for restarts apply too. There is no step for a command. Output is cleaned of known
  secrets and deleted after `retention.runbook_output_days` (30). A diagnosis can suggest a runbook, and
  read what runbooks printed if an administrator allows it. New page *Runbooks*, alerts
  `runbook.approval_needed` and `runbook.failed`, and four permissions: `runbooks.read` and `runbooks.run` for
  administrators, security analysts and patch operators, `runbooks.write` and `runbooks.approve` for
  administrators. Needs agent 0.7. See `docs/operations/runbooks.md`.
- Diagnosis of a host: *Diagnose* on a host or an alert lets the AI look at figures, services, package
  changes, patch jobs and alerts, and shows apart what the records prove, what may be the cause, what is
  not known and what a person can do. A statement without a record is never shown as a fact. Four new
  read-only tools, also for *Ask AI*: the last hour compared with what is usual, services with a problem,
  package changes, and patch jobs and restarts.
- Ask AI: questions about hosts in your own language, answered by a language model with links to the
  records it used. Off until an administrator adds a provider (Anthropic, OpenAI, Google Gemini,
  Ollama or another server with the OpenAI format) and turns it on. It only reads, through a fixed
  list of tools, and only what the person who asks may see. Known forms of passwords, tokens, email
  addresses and card numbers are removed first. Limits per month and minute, costs from prices you
  enter, and the next provider when one fails. New pages *Ask AI* and *AI Settings*. Permissions
  `ai.use` for administrators, security analysts and patch operators, and `ai.write` for
  administrators. See `docs/operations/ai.md`.
- Service checks: a systemd service, process, TCP port, web page or TLS certificate that must
  work on all hosts, a host group or an environment. Hosts check themselves with every heartbeat;
  `host.check_failed` is raised after two failures in a row, so a service that was stopped now
  raises an alert too. New page *Service checks*. Needs agent 0.7. See
  `docs/operations/service-checks.md`.
- The *Metrics* tab of a host lists the processes that use the most CPU and memory, by name
  only, never with their arguments.
- Approvals: one page for everything that waits for a person, a record of every decision that
  cannot be changed, and policies. A policy can forbid restarts or patch jobs (a freeze) or
  approve service restarts outside production, within a daily limit and after a second person
  approved it. Permissions `policies.read` for the built-in roles and `policies.write` for
  administrators. See `docs/operations/approvals.md`.
- Customers: one installation can serve several, each with its own users, hosts, jobs, reports and
  audit log, kept apart by PostgreSQL. New page *Customers* for the operator to add, rename and
  pause them. Existing data belongs to the first customer. Permission `tenants.write`, given to
  administrators. `create-admin --customer`. Channels and integrations of customers reach public
  addresses only, unless `customers.private_destinations` is set. See `docs/operations/tenants.md`.
- Host metrics: agents measure CPU, memory, disk, filesystem and network use every minute and
  the server keeps the history. New page *Infrastructure* and new tab *Metrics* on a host, with
  charts from one hour to 90 days. Hosts at 80 % and 90 % use are marked. Needs agent 0.7;
  older agents keep working without it. `agent.metrics_interval_secs = 0` turns it off.
- Alerts on resources: `host.cpu_high`, `host.memory_high`, `host.disk_full` and
  `host.disk_filling`. The limits are settings under `[notifications]`. Alert rules without
  a choice of event kinds send them too.
- Forecast of when a filesystem will be full, with an 80 % interval, on *Infrastructure* and on
  the *Metrics* tab. It says so when the history is too short or too uneven for a date.
- Permission `metrics.read`, given to the four built-in roles. Custom roles need it added.
- Assessment and plan for the unified platform: `docs/architecture/unified-platform.md`.

### Changed
- People limited to host groups no longer see how many patch jobs of other hosts use a maintenance window.
- The product is called **Invoker Unified Platform**; Invoker Patch is its patching module. Packages, services,
  commands, certificates, the subject `[Invoker Patch]` of messages and the fields sent to a SIEM keep their
  names, so an upgrade needs no change on hosts, in mail filters or in a SIEM. New two-factor entries carry the new name.
- The menu is grouped by module: Overview, Infrastructure, AIOps, Security operations, Vulnerabilities & patching,
  Compliance and Platform. All addresses stay. *Approvals* is now offered to everybody who may see a waiting request.
- The database refuses a job that changes a host without a decision on record. Upgrade the API and
  the worker together: an older worker cannot start patch jobs any more.
- Existing installations with systemd need one command in PostgreSQL before they can have a second
  customer (`docs/operations/tenants.md`). Nothing is needed for one customer or Docker Compose.
- `restore.sh` needs the database role `invoker_tenant` and creates it when it may.
- What hosts say about advisories is stored apart from the vendors' own data, which counts first.
- An inventory writes the row of its operating system only when that changed. Reports of
  many hosts no longer wait for each other.

## [0.6.0] - 2026-12-26

Accepted CVEs, service restarts, health checks after patching, an outbound proxy, the audit
log in your SIEM and tickets in Jira or ServiceNow. Six database migrations.

### Added
- Accepted CVEs: request to leave a CVE unpatched, with a reason and an end date. A second
  person approves. Accepted findings stay visible but leave the counts, targets and alerts,
  and count again when the exception ends or the CVE becomes known to be exploited.
- Service restarts: ask to restart services that still run files an update replaced. A second
  person approves, the agent checks again and restarts only those that need it. New alert
  `host.services_outdated`. Needs agent 0.6.
- Health checks after patching: name the services and ports of a host group that must work.
  A host that fails them after the update counts as failed and stops the rollout. New alert
  `patch.health_failed`. Needs agent 0.6.
- Outbound proxy: *Settings > Outbound proxy* for the feeds, notifications, integrations and
  single sign-on, with a password, exceptions and a test. Agents can reach the server and
  their package repositories through a proxy (`install-agent.sh --proxy`, `--package-proxy`).
- Tickets in Jira (Cloud and Data Center) and ServiceNow, as new notification channels. One ticket
  for each problem or patch job, with later news as comments; alerts link to the ticket.
- The audit log can be sent to a syslog server or SIEM over TLS, TCP or UDP, as JSON or CEF.
  Records wait while the receiver is down. New alert `audit.forwarding_failed`.

### Changed
- A patched host that reboots must be back before the next batch starts, within 30 minutes.

## [0.5.0] - 2026-12-25

Notifications to chat tools, reports by email, planned patching, access per host group,
Docker monitoring, CIS benchmark scans and your own branding. Seven database migrations.

### Added
- CIS benchmark scans with OpenSCAP: Level 1 and Level 2 Server, on request or on a
  schedule, with score, failed rules, course over time and a report. A scan never changes
  a host. New permission `benchmarks.scan`. Needs the new agent and OpenSCAP on the host.
- Docker monitoring: containers and images of every host, read-only, with an alert when a
  container fails its health check or keeps restarting. Needs the new agent.
- Branding: the name and logo of your organization in the menu, on the login page and on PDF
  reports (*Settings > Branding*).
- Access per host group: limit a user to the hosts of some groups (*Users > Host access*).
  The limit covers lists, counts, reports, patch jobs and API tokens.
- Patch schedules: plan a patch job for a host group daily, weekly or monthly. A second
  person still approves every job; the approval can also start it in its maintenance window.
- Alerts when a patch job waits for approval and when a patch schedule creates no job.
- Reports can be sent by email daily, weekly or monthly, as PDF or CSV.
- Notification channels for Slack, Microsoft Teams (Workflows), Discord, ntfy and
  generic webhooks with an optional HMAC signature.

### Changed
- Channel sends no longer follow HTTP redirects.
- A stored channel credential must be entered again when the server of the channel changes.

### Security
- The password or two-factor login of a disabled user can only be reset by someone who holds
  the permissions of that user's roles, as for active users.
- Changing the server of an email channel could send its stored password to the new server.

### Fixed
- A patch job that updates systemd or core libraries could be reported as failed while it
  was still running, because `systemctl` gave no answer for a moment. Needs the new agent.
- A mail server that stops answering no longer blocks email until the worker restarts.
- With Docker Compose the worker used the database while the server was still creating the
  tables, which could make a first installation or an upgrade fail with a deadlock. The
  worker now waits for the server.
- The agent could stop for good on RHEL-family hosts with large repositories such as
  EPEL: `dnf` exceeded the 128 MB limit of the agent's service. The limit is now 512 MB,
  and a killed query no longer stops the agent. Run `install-agent.sh --upgrade` on
  every host, because the signed agent update does not replace the systemd unit.

## [0.4.0] - 2026-12-23

Accounts for larger teams: single sign-on, two-factor login, session control and
audit log export. Two database migrations.

### Added
- Findings say when a released fix is not in the repositories of the host yet.
- Single sign-on with an OpenID Connect provider (Keycloak, Microsoft Entra ID,
  Google Workspace, Okta, Authentik and others). Groups can decide the role.
  With Docker Compose, add `docker-compose.login.yml`.
- Two-factor login with an authenticator app (TOTP) and recovery codes, set up
  under *My account*. `auth.require_two_factor` makes it mandatory;
  administrators can reset it, also with `invoker-api reset-two-factor`.
- *My account* lists your active sessions and ends them; administrators can sign
  a user out everywhere on the Users page.
- The audit log can be filtered by date and exported as CSV. Exports are audited.

### Fixed
- A dry-run on RHEL-family hosts could answer "nothing to change" for a released
  fix, because it used a cached package list. It now downloads the current list
  first, as on Debian and Ubuntu. Needs the new agent.

## [0.3.1] - 2026-12-23

Fixes from the first installation on real servers. No database changes.

### Fixed
- The command on the Enroll Hosts page also downloads and checks the agent, and
  passes the private CA of the server. Before, it only worked for hosts that
  already had the files and trusted the certificate.
- The CISA KEV catalog could not be loaded from some cloud providers, whose
  addresses `cisa.gov` refuses. The worker then reads CISA's copy on GitHub.
- `install-agent.sh` could not enroll a host again, for example after it was
  revoked, and had replaced the program before it failed. It now stops before
  changing anything, and `--reenroll` enrolls the host again.
- "Sync now" and "Reassess" showed "EOF while parsing a value", although the
  server had queued the work.
- After a login in another tab every change failed with "CSRF token missing or
  invalid". The page now continues for the same user, and says so when the
  browser is signed in as someone else.
- Signing out from a tab with an old session showed the login page although the
  browser was still signed in. It now says that nothing was signed out.

## [0.3.0] - 2026-12-23

Docker Compose installations need the new `docker-compose.yml`, not only the new
image, see "Upgrades" in `docs/deployment/README.md`.

### Added
- Hosts report running services that still use program files an update
  replaced, and so keep running the old code. The Services tab, the host
  overview and patch jobs show which services need a restart. Needs the new
  agent, and the server upgraded first.
- `deploy/scripts/install-server.sh` installs, repairs, upgrades and removes the
  server with Docker or systemd, including PostgreSQL, nginx with TLS and the
  first administrator.
- Installation tutorial in English and Indonesian with minimum requirements.

### Fixed
- On installed RHEL-family machines (not containers) the agent could not check
  for updates, because DNF writes to its history database even for a query.
- Kernel updates failed on real hosts, because the systemd unit that runs jobs
  hid `/usr/lib/modules`. Hosts need the new `invoker-agent-exec@.service`; the
  signed agent update replaces only the program, so run
  `install-agent.sh --upgrade` once on every host.
- A failure of `needs-restarting` was shown as "reboot required".
- When the package manager fails, the host page shows its error message instead
  of only an exit status.
- Two CVE sources could block each other while they loaded for the first time, so
  that one of them failed and was only repeated after 5 minutes. They now write
  one after the other.
- With Docker Compose the worker could not store any vendor advisory (Debian,
  Ubuntu, Red Hat, Rocky, AlmaLinux, Oracle), because its file system is
  read-only. It now has a volume for temporary files. Existing installations
  need the new `docker-compose.yml`.
- The systemd worker keeps its temporary downloads in `/var/tmp`, because `/tmp`
  is in memory on some systems.
- The deploy archive of a release now contains the example nginx configuration.

## [0.2.0] - 2026-12-22

Upgrade the server and the worker before the agents, see "Upgrades" in
`docs/deployment/README.md`.

### Added
- Live updates: open pages reload as soon as hosts, findings, patch jobs,
  alerts, intelligence sources or integrations change (`GET /api/v1/events`,
  server-sent events). The top bar shows whether the connection is live.
- Alert `host.service_failed` when a systemd service fails on a host, closed
  when it runs again. `notifications.ignored_services` leaves services out.
  After the upgrade, services that are already failed raise an alert.
- Agent for 64-bit ARM servers (aarch64), tested on ARM machines in CI.
- `agent-release sign` reads the processor type from the binary, and
  `install-agent.sh` refuses a binary that does not run on the host.
- Hosts report their running and failed systemd services, shown on the new
  Services tab of a host and at `/hosts/{id}/services`. Needs the new agent.
- Custom roles can be created, edited and deleted on the Roles page.

### Fixed
- Removing packages could take along an Oracle UEK, real-time or 64k-page
  kernel, or the ARM boot loader. They are now protected like other kernels.
- Reboot detection without `needs-restarting` compares the kernel variant that
  is running (`+64k`, `+rt`), not whichever is installed.

### Added (deployment)
- The example nginx configuration uses HTTP/2 for the live-update stream.
- Compose can run a released image: set `INVOKER_IMAGE` and `INVOKER_VERSION`.
- Example nginx configuration in `deploy/nginx/invoker-patch.conf`.
- CI installs the platform for real on every pull request: systemd services,
  TLS proxy, an Ubuntu and a Rocky Linux host, patch jobs, agent update and
  rollback, and a Compose upgrade from the last release (`tests/install/`).

## [0.1.0] - 2026-12-22

First release.

### Changed (interface)
- The web interface is redesigned: dark navy theme by default with a light
  theme, grouped collapsible sidebar, top bar with search across hosts,
  packages, CVEs and patch jobs, notification and user menus, a new dashboard
  with charts, and every page rebuilt on shared components. Layouts work on
  desktop, tablet and phone. See `docs/development/ui-redesign.md`.
- New pages: Packages, Repositories and Settings.
- `/patch-jobs` accepts `search` (job name or ID).
- The web bundle no longer carries debug names and is served gzip-compressed.

### Fixed (interface)
- `/intel/sources` no longer reports the intelligence as current when every
  source is switched off.

### Added (dashboard data)
- Read endpoints for the redesigned dashboard: `/fleet/overview`,
  `/fleet/package-trend`, `/packages`, `/packages/hosts`, `/repositories`,
  `/vulnerabilities` (one row per CVE), `/compliance/violations`,
  `/compliance/policy`, `/cves/changes`, `/patch-jobs/summary` and
  `/alerts/overview`.
- Alerts can be marked read per user; acknowledging stays shared. Alerts can
  be searched and filtered by category.
- Host inventory report (CSV and PDF). The host list shows and searches IP
  addresses and has more sort keys and an update-status filter.
- The worker records fleet package totals every hour for the trend chart.

### Added (patch operations)
- Patch jobs can update only the kernel, install packages and remove
  packages. Agents refuse to remove packages a host needs to boot, be reached
  or be managed.
- Retry of a finished job's failed and skipped hosts as a new job.

### Added (end of vendor support)
- OS releases and Red Hat module streams past the end of vendor support are
  flagged on the host list, host page and overview, with a filter
  (`end_of_life`), the `host.end_of_life` alert and the
  `invoker_hosts_end_of_life` metric. OS releases within 180 days of the end
  are shown as ending soon.

### Fixed (module streams)
- RPM module builds (`nodejs:22`, `php:8.3`, ...) are assessed only against
  advisories for their own stream on RHEL, Rocky, AlmaLinux, Oracle Linux and
  CentOS Stream. Comparing across streams reported fixed packages as
  vulnerable and, worse, hid real findings behind another stream's lower fix.
- Agents report each package's module stream; it is shown on the host's
  package list. Oracle ELSA module advisories are now used.

### Added (Oracle Linux advisories)
- `oracle_elsa` intelligence source: Oracle's ELSA OVAL feed for Oracle Linux
  8, 9 and 10, synchronised every 6 hours with per-file validators and
  last-known-good protection (`intel.oracle`).
- Oracle Linux hosts are assessed with ELSA data and findings are confirmed;
  Red Hat data is used only as a fallback until ELSA has synchronised.

### Added (signed agent self-update)
- Agent releases signed with an offline Ed25519 release key; the server and
  each agent verify the signature with their own configured keys.
- Upload, list, withdraw and rollout APIs (`agents.update` permission), an
  **Agent updates** dashboard page, and `invoker-api agent-release keygen|sign`.
- Agents verify, smoke-test and atomically install a release through the exec
  unit, confirm it with the first heartbeat, and roll back automatically
  (`invoker-agent-rollback.service`) after a crash loop or 10 minutes offline.

### Fixed (assessment at scale)
- Re-assessing a host no longer rewrites unchanged findings and evidence (was every row, every time); "last
  detected" of open findings now follows the host's last successful assessment.
- Stale-evidence cleanup used a scan of the whole evidence table per host; it now uses the primary key.
- Measured assessment with a full CVE catalogue for 200 and 1,000 real Ubuntu package lists
  (`docs/operations/capacity.md`). `invoker-loadgen --packages-from/--os` and `load-test.sh LOAD_INTEL_FROM`.

### Added (Sprint 10: release automation and disaster recovery)
- `.github/workflows/release.yml`: on a `vX.Y.Z` tag, builds server, static agent, dashboard and deploy
  bundles, SBOM, checksums; keyless Sigstore signatures and SLSA provenance; signed container image on GHCR;
  opens a draft release for review. `docs/deployment/releases.md` explains verification.
- `backup.sh --state` also archives the agent PKI and secrets key file; `restore.sh --state` restores them
  safely (no foreign paths, no overwrites). Checksum files now use relative names.
- `docs/operations/disaster-recovery.md`: what to back up, restore runbook, tested drill.

### Added (Sprint 10: load testing)
- `invoker-loadgen`: simulated agents over the real enrollment and mTLS agent channel, with latency and error
  summary; `deploy/scripts/load-test.sh` runs a scenario on a throwaway database.
- `docs/operations/capacity.md`: measured results for 100, 1,000 and 5,000 agents and the sizing they imply.

### Fixed (Sprint 10: load testing)
- Idle agent keep-alive connections filled `agent.max_connections` at 5,000 agents. The listener closes
  connections idle for `agent.idle_timeout_secs` (default 30); the agent drops pooled connections after 20 s.
- A reconnect storm took every database connection. Inventory writes are limited to
  `agent.max_concurrent_inventory` (default 8); extra reports get 429 with Retry-After and the agent retries.
  New metric `invoker_inventory_backpressure_total`.

### Security (Sprint 10: hardening tests)
- API security suite over every route from the OpenAPI document: anonymous 401, no-role 403, CSRF on every
  write, hostile query/path/body input never 5xx or database error text, security headers, cookie flags,
  body limit, secrets never returned, forged agent enrollment refused. Fails if a route is undocumented.
- Optional `server.metrics_token`: bearer token on `/metrics` for API and worker.

### Added (Sprint 9: integrations dashboard)
- Integrations page (settings.read to view, integrations.write to change): create and edit Zabbix and Wazuh
  connections, test, sync now, delete, and review external hosts with manual link, "not ours" and automatic.
  Credentials are write-only: the page shows only the masked hint.
- Host page tab "Monitoring & security": linked Zabbix/Wazuh hosts plus open problems and recent alerts.
- `POST /api/v1/integrations/{id}/sync` now answers 204.

### Added (Sprint 9: Wazuh integration)
- Wazuh 4.x: agents from the server API (JWT login, paged `GET /agents`) linked to hosts, and security alerts
  from the indexer (incremental search from a cursor, minimum rule level, MITRE ids). Alerts are stored as
  point-in-time events, never as open problems.

### Added (Sprint 9: Zabbix integration)
- `invoker-integrations` crate: verified-TLS HTTP client (optional private CA, no redirects, 32 MiB cap),
  Zabbix JSON-RPC client (API token, `host.get`, `trigger.get`) and host correlation (host name, then unique IP;
  ambiguous matches are left unlinked).
- Migration: `integrations` (sealed credential, poll status, backoff), `integration_hosts` (external hosts and
  automatic/manual/excluded links), `integration_events` (problems with resolution).
- Worker: polls due integrations, stores hosts, links and events, resolves problems that cleared, keeps data
  and backs off on failure. `invoker-api rotate-secrets` covers integration credentials.
- API: `/api/v1/integrations` (CRUD, test, sync, hosts, manual link) and `/api/v1/hosts/{id}/external-context`.
- Retention: `retention.integration_events_days` (default 90).

### Added (Sprint 9: Grafana and Prometheus)
- Worker fleet gauges refreshed every minute from the database: agents by state, open findings by risk,
  vulnerable CVEs by severity and KEV, compliance ratio, reboot pending, CVE source freshness and patch
  job/target status. No per-host labels.
- `deploy/monitoring/`: Prometheus scrape config, example alert rules, provisioned Grafana dashboard and a
  Compose overlay. All optional.
- `docs/operations/metrics.md`: every metric, its labels and meaning.

### Added (Sprint 8: enterprise dashboard)
- Host groups and environments, also usable in alert rules.
- Compliance: percentage, SLA violations, vulnerability aging, patch success
  rate and daily history.
- CSV and PDF reports for vulnerabilities, compliance and patch history.

### Added (Sprint 7: notifications)
- Telegram, email and dashboard alerts with rules, suppression, escalation,
  acknowledgement and recovery messages, delivered through a persistent queue
  with retries and dead-letter handling.
- Channel credentials encrypted with a master key from the environment,
  OpenBao (optional) or an automatically created key file.

### Added (Sprint 6: patch execution)
- Patch jobs: per-host dry-run, second-person approval of the exact
  transaction, maintenance windows, canary and batch rollout, separate reboot
  authorization, verification from a fresh inventory and reassessment.
- Agents run only signed, typed operations and refuse a transaction that
  differs from the approved plan.

### Added (Sprint 5: vulnerability dashboard)
- Vulnerabilities page: fleet risk tiles, CVEs by published severity, remediation counts and hosts ranked by risk.
- Host "Vulnerabilities" tab: filters (status, risk level, KEV, fix released, past SLA), sort, per-finding
  explanation of the advisory evidence and every risk factor, risk-context editor and "Reassess now".
- Affected hosts on the CVE detail page; risk column, "Vulnerable" filter and risk sort on the host list.
- `GET /api/v1/hosts/{id}/vulnerabilities/export`: CSV with the list filters (up to 20,000 rows),
  RFC 4180 quoting and spreadsheet-formula guarding of external text.

### Added (Sprint 5: risk scoring)
- Platform risk score (0–100) per open finding with level, itemised explanation and SLA due date; source scores
  (CVSS, EPSS, KEV, vendor severity) stay separate. Documented formula in `docs/operations/risk-scoring.md`.
- Host criticality and internet exposure (`PATCH /api/v1/hosts/{id}/context`, audited) feed the score.
- Configurable SLA targets (`[risk.sla]`, defaults 1/7/30/90 days); overdue findings counted per host and fleet.
- Worker rescoring after assessments, after KEV/EPSS/NVD changes and every 6 hours; only changed rows are written.
- Sorting and filtering by risk and SLA in host and finding lists; host list `sort=risk`.

### Added (Sprint 5: vulnerability assessment)
- `vulnerability-engine` crate: distribution-aware matching of installed packages against vendor advisories
  (RPM/dpkg version rules, backports via vendor fixed builds, source packages for Debian/Ubuntu, running kernel
  only, EUS/stream fixes, Ubuntu Pro-only fixes, Oracle Linux/CentOS Stream as "potentially affected").
- Migration: `vulnerability_assessments`, `vulnerability_evidence`, assessment scheduling and counts on `agents`,
  `package_inventory.source_version`.
- Worker: assessment loop with leases and retry, `invoker-worker assess [--all]`; hosts are queued on inventory,
  kernel or OS changes and when advisories change. Resolved findings follow inventory-history retention.
- Agent reports the Debian source package version when it differs from the binary version.
- API: `GET /api/v1/hosts/{id}/vulnerabilities` (with evidence), `POST /api/v1/hosts/{id}/assess`,
  `GET /api/v1/cves/{id}/hosts`, `GET /api/v1/vulnerabilities/summary`; host list shows finding counts and
  assessment state and filters on `vulnerable`.
- CI job `assess-live`: real advisories, real container inventories, comparison with pending security updates.

### Fixed
- Host list returned a server error for a host that had never checked in.
- OSV package entries with an unusable fixed version are dropped instead of being stored as "no fix yet".

### Added (Sprint 4: CVE intelligence dashboard)
- CVE intelligence page: stale-data banner, per-source status (last success and attempt, duration, records,
  data version, failures, Sync now), CVE catalogue with search, KEV, severity and EPSS filters and sorting.
- CVE detail page: source-published scores, KEV entry, distribution advisories with fixed versions per release,
  references (http/https only), change history. Overview shows intelligence tiles.

### Fixed
- API dates and timestamps serialize as ISO 8601 strings.
- CVEs referenced only by a vendor advisory get a catalogue row, so their detail page resolves.
- CVE ids sort by year and sequence number instead of as text.

### Added (Sprint 4: distribution advisories)
- OSV providers for Debian, Ubuntu (LTS), Red Hat (RHEL 8-10), Rocky Linux and AlmaLinux: archive full load streamed
  to disk, incremental updates from `modified_id.csv`, strict id/package/version validation.
- Migration: descriptive columns and CVE ids on `vendor_advisories`; `advisory_packages` with fixed versions per
  release (lookup index by distro, release and package).
- History for new vendor advisories and newly available fixes; CVE detail API lists advisories with fixed versions.

### Added (Sprint 4: NVD)
- NVD CVE API 2.0 provider: resumable full load with per-page commits, incremental `lastModified` windows,
  optional API key with request pacing, preferred-score selection across CVSS 4.0/3.1/3.0/2.0 with provenance.
- Migration: `cves.nvd_status`, `cvss_source`, `cvss_metrics`, `cwes`, `cpes`; `cve_references` table.
- History for severity and CVSS changes and newly published CVEs; CVE detail API returns references.

### Added (Sprint 4: CVE intelligence core)
- `invoker-worker` service: scheduled, multi-replica-safe feed synchronisation, health and Prometheus endpoints,
  graceful shutdown, `sync <provider>` one-shot command; hardened systemd unit and Compose service.
- `cve-intelligence` crate: CISA KEV and FIRST EPSS adapters with validation and integrity checks, bounded HTTPS
  downloads with retry, backoff, `Retry-After` and conditional requests, untrusted-text cleaning.
- Migration: `cves`, `cve_history` (material changes only), `cve_sources` (sync state, freshness, cursor).
- Last-known-good protection: failed or suspicious runs (outage, malformed or truncated feed, shrinking catalog,
  older EPSS scores) keep existing data and back off.
- API: `GET /api/v1/intel/sources` (freshness, `current` flag), `POST /api/v1/intel/sources/{provider}/sync`,
  `GET /api/v1/cves` (search, KEV, severity, EPSS filters, sorting), `GET /api/v1/cves/{id}` with history,
  `GET /api/v1/cves/summary`.
- Data retention in the worker: audit log, package inventory history and CVE history (`[retention]` config).
- CI job `intel-live` syncing the real KEV and EPSS feeds.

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
