# User guide

[Bahasa Indonesia](README.id.md)

How to use Invoker Unified Platform every day, page by page. It starts after the
installation; if there is no server yet, begin with the
[installation tutorial](../deployment/install.md).

The screenshots come from a demo with sample data.

**Start**
1. [How it works](#1-how-it-works)
2. [First setup](#2-first-setup)
3. [Find your way around](#3-find-your-way-around)

**Daily work**

4. [Hosts](#4-hosts)
5. [Packages, repositories and containers](#5-packages-repositories-and-containers)
6. [Vulnerabilities and CVEs](#6-vulnerabilities-and-cves)
7. [Accept a CVE](#7-accept-a-cve)
8. [Patch jobs](#8-patch-jobs)
9. [Health checks after patching](#9-health-checks-after-patching)
10. [Service restarts](#10-service-restarts)
11. [Maintenance windows and schedules](#11-maintenance-windows-and-schedules)

**Evidence and alerts**

12. [Compliance and reports](#12-compliance-and-reports)
13. [CIS benchmarks](#13-cis-benchmarks)
14. [Notifications and tickets](#14-notifications-and-tickets)

**Administration**

15. [Users, roles and host access](#15-users-roles-and-host-access)
16. [Your account](#16-your-account)
17. [Audit log and SIEM](#17-audit-log-and-siem)
18. [Settings, proxy and integrations](#18-settings-proxy-and-integrations)
19. [Agent updates](#19-agent-updates)
20. [API](#20-api)

**Reference**

21. [Routine](#21-routine)
22. [Questions and problems](#22-questions-and-problems)
23. [Terms](#23-terms)

## 1. How it works

1. An **agent** on each Linux server reports its packages, services and reboot state.
2. The server compares them with the **security data** of the distribution and shows which CVEs are open.
3. You plan a **patch job**. Every host first runs a dry-run that changes nothing.
4. A **second person** approves exactly that plan.
5. The hosts install it in small groups. A fresh inventory then proves that the new versions are there.

Three rules explain most of what you see:

- **Nobody patches alone.** Whoever creates a patch job, a service restart or a CVE exception cannot approve it.
- **Unknown is shown as unknown.** A host without data is "Not assessed", never "safe".
- **There is no remote shell.** The dashboard can only start the actions described here.

## 2. First setup

Do this once, in this order.

| Step | Where | Why |
|---|---|---|
| 1. Change the first password | *My Account* | The installer created it |
| 2. Turn on two-factor login | *My Account > Two-factor login* | A stolen password alone is then not enough |
| 3. Add a second administrator | *Users > Add user* | Someone else has to approve patch jobs |
| 4. Check the time zone | *Settings > Time* | It is Asia/Jakarta (WIB) until you choose another |
| 5. Wait for the security data | *CVE Intelligence* | Sources must be *Current* before the results are complete |
| 6. Enroll the first host | *Enroll Hosts* | See [Add a host](#add-a-host) |
| 7. Create groups | *Hosts > Groups* | For filters, reports, alerts and schedules |
| 8. Set the criticality of each host | Host > *Vulnerabilities* > *Host context* | It feeds the risk score and the order of patching |
| 9. Create a channel | *Notifications > Channels* | It gets every alert. Without one, alerts stay in the dashboard |
| 10. Run a small patch job on a test host | *Patch Jobs* | Learn the flow before production |

## 3. Find your way around

![Dashboard with monitoring figures, open CVEs by severity and the table of servers](../images/dashboard.png)

| Menu | Pages |
|---|---|
| Overview | Dashboard, Approvals, Notifications |
| Monitoring | Resource usage, Applications, Hosts, Containers, Service checks, Websites & domains, Availability (SLA), Network devices, Maintenance |
| AIOps | Ask AI, Runbooks |
| Vulnerabilities & patching | Vulnerabilities (with Accepted CVEs), CVE Intelligence, Patch Jobs (with Service restarts, Schedules, Maintenance windows), Packages, Repositories |
| Compliance | Patch compliance, PCI DSS & ISO 27001 (with Evidence, Findings), Risk register, CIS Benchmarks, Reports |
| Platform | Enroll Hosts, Agent Updates, Integrations, AI Settings, Customers (operator only), Users, Roles, Audit Log, My Account, Settings |

*Overview* and *Monitoring* are always open. Click the name of another group to open it; the one that was open closes.

The dashboard starts with one sentence: *Everything is running*, or how many problems need attention, with a list of them. Below it are the figures of the monitoring, then updates and vulnerabilities with the open CVEs by severity, your servers with the resources of the one you click, and charts of the past. Click a figure to open the page behind it. *Not available* means that nothing is set up or measured there yet, which is not the same as no problem.

Click **How to fix** next to a problem. You see what it means, the steps to repair it, and buttons for what can be done from here, such as **Read its log**, **Restart it** or **Turn it off**. Reading starts with one click. For a change you first see what the server will do; then click **Ask for approval**, and a second person approves it. The result appears in the same panel. If you run the platform alone, set `allow_self_approval = true` under `[patching]` in the configuration: the button is then **Run now**. It also lets you approve your own patch jobs.

![A problem with its steps, and what the server will do before the change starts](../images/guide/how-to-fix.png)

**History** shows CPU and memory, load, network, disk traffic or the number of reporting hosts for 24 hours to 90 days. **Problem history** counts the problems of each day and shows how long the latest ones lasted.

- You see only the pages and buttons your role allows.
- **Ctrl K** searches hosts, packages, CVEs and patch jobs.
- The **✦** icon in the top bar opens *Ask AI* beside the page you are on. On the page of a host it diagnoses that host.
- **Live** in the top bar means that pages update by themselves. **Timed** means that they refresh on a timer.
- The sun, moon or drop icon chooses the theme: **Dark**, **Light** or **Blue**.
- The menu beside **Refresh** on the dashboard sets how often it loads new data by itself: **Live** (when something changes, and every minute), every 30 seconds up to every hour, or **Off**. This is for your browser only.
- Below your name at the bottom left is the version of the server. A yellow **!** beside it means that a newer release is published; click it to read what is new. Only administrators see it, and nothing is installed by itself.
- **Customize** on the dashboard chooses its panels, for your browser only.
- Times are in the time zone under *Settings > Time*, WIB at first. Days that are counted, such as in *Availability (SLA)*, are marked *UTC*.

## 4. Hosts

![List of hosts with status, updates and risk](../images/guide/hosts.png)

### Add a host

![Form for an enrollment token](../images/guide/enroll.png)

1. Open **Enroll Hosts**. Enter a name, how many hosts may use the token and for how many hours. Click **Create token**.
2. Copy the commands shown. The secret appears **only once**.
3. Run them as an administrator on each Linux host. If the server uses its own private CA, first copy `ca.pem` to the host, as the page explains. Never copy `ca.key`.
4. The host appears under **Hosts** within a minute.

The host must reach the server on TCP 443 and 8443. Click **Revoke** on a token that is no longer needed; enrolled hosts keep working. Clones of one virtual machine template each become their own host. Install the agent in a template without enrolling it, see [Identity](../deployment/agent.md#identity). Behind a proxy, see [Outbound proxy](../operations/proxy.md#agents).

### Read a host

Click a host name to open it.

| Tab | Shows |
|---|---|
| Overview | System, support end, agent health, services to restart |
| Updates | Available updates; *Security only* narrows them |
| Metrics | CPU, memory, disk and network use now and over time, and the processes with the highest use |
| Vulnerabilities | Open findings of this host, and its criticality, environment and groups |
| Packages, Package history | What is installed, and what changed and when |
| Repositories | Where its packages come from |
| Services | Results of the service checks; running, failed and outdated services |
| Docker | Containers and images, read-only |
| CIS benchmark | Result of the last scan |
| System | Hardware, disks and network |
| Identity | What makes this machine one host, and other machines that use its identity |
| Monitoring & security | Data from Wazuh, when connected |

**Refresh** reloads the page. **Plan patch job** starts a job for this host.

### Resource use

![Table of servers with the resources of the chosen one](../images/guide/infrastructure.png)

**Resource usage** in the *Monitoring* menu lists your servers with IP address, uptime, memory, load, CPU, free memory, fullest partition and status; the fullest partition is on top. Click a column title to sort, or pick an application to see only its servers. Click a server for its resources below the table. A server is *Critical* from 90 % use and *Warning* from 80 %; CPU counts as the mean of 15 minutes. **All figures** opens the page of the server, with charts from one hour to 90 days, its filesystems, disks and network interfaces, and the problems it had.

On the *Metrics* tab of a host, choose the name of a filesystem, disk or network card to see its own history.

**Filesystems that will be full** lists what is expected to run out of space within 90 days, with the dates between which that will probably happen. A host needs 8 full days of history first. An alert is raised when CPU or memory stays at 90 % for 15 minutes, when the load stays at 2 for each processor core, when a filesystem reaches 90 %, and when one is expected to be full within 7 days. The administrator can change these limits; see [host metrics](../operations/host-metrics.md).

The page of a host also shows since when it runs, its processes, open files, logged-in users and whether its clock is right. Alerts are raised for swap, inodes, slow disks, a filesystem that became read-only, a network card without a link, and a clock that is wrong. When a host was rebooted, or its list of accounts changed, you are told once. This needs an agent of version 0.8 or later.

*Not reporting* means that the host runs an agent older than 0.7. *No recent data* means that the host is off or its agent cannot connect. When a host is not heard of for 3 minutes, it is *Offline* and an alert is raised; the alert ends by itself when the host is back. A server installed before 0.11 may still use 5 minutes. More: [Host metrics](../operations/host-metrics.md).

### Service checks

![Service checks and their results](../images/guide/service-checks.png)

A service check says what must work, and raises an alert when it does not. Without one, only services that crash raise an alert, not services that were stopped.

1. Open **Monitoring > Service checks > Add check**.
2. Enter a name and choose what to check: a service, a process, a port, a web page, a TLS certificate, or a text in a log file.
3. Choose a host group or an environment, or leave both empty for all hosts. Click **Save**.

Hosts take the check over within a minute or two. The alert comes after two failures in a row and ends by itself. *Agent too old* means that the agent of the host does not know this check yet; update it. For a log file, for example `Out of memory` in `/var/log/messages`, only new lines count, and the alert ends when the text was not written again for the minutes you set. More: [Service checks](../operations/service-checks.md).

### Websites & domains

![Websites, ports, certificates and domains](../images/guide/websites-domains.png)

Here the Invoker server itself checks what your users see from outside: websites, ports, SSL certificates and domain registrations.

1. Open **Monitoring > Websites & domains > Add check**.
2. Choose what to check, and enter a name and the address. For a domain, enter it as registered, such as `example.com`, without `www`.
3. For a certificate or domain, choose how many days before the end you want the alert. Click **Save**.

The first result comes within a minute. The alert comes after two failures in a row and ends by itself. **History** shows uptime and time to answer of a website or port. *Unknown* means that the registry of a domain gives no answer or no end date; it raises no alert. More: [External checks](../operations/external-checks.md).

### Applications

![Applications with their servers, IP addresses and state](../images/guide/applications.png)

Give a name to the servers, websites and domains that belong together, such as *Online shop*.

1. Open **Monitoring > Applications** and click **Add application**.
2. Enter a name, search for its servers and tick them, and tick its websites and domains.
3. Click **Save**.

The page then shows the state of the whole application, the IP address of each server, and the uptime of this month. Deleting an application removes only the grouping. More: [Applications](../operations/applications.md).

### Availability (SLA)

**Monitoring > Availability (SLA)** answers how long each server, website and port was up. They have separate tabs; the third one shows your applications.

1. Choose the month and your target, for example 99.9%.
2. Read the list: the worst is on top. *Met* and *Missed* compare the downtime with what the target allows. Each mark under *By day* is one day.
3. Click **Download PDF** for the report, or **CSV** for a spreadsheet.

To send it every month, open **Reports**, click **New schedule** and choose *Availability (SLA)*. Downtime during maintenance, or while Invoker patches a host, is shown as planned and does not lower the uptime. Hosts are measured from the version that has this page; time that was not measured is never shown as uptime. More: [Availability](../operations/availability.md).

### Maintenance

Plan maintenance before you work on a host, so that nobody is woken up for nothing.

1. Open **Monitoring > Maintenance** and click **Plan maintenance**. For one host, the menu of its page has the same button.
2. Give it a name, choose **Once** or **Every week**, and set the times.
3. Choose hosts, groups, environments, websites or network devices, or **Everything**.

During that time problems show as *in maintenance* and no notification is sent. When it ends, you are told what is still broken. Finished early? Click **End now**. Alerts about accounts, vulnerabilities and patch jobs are always sent. More: [Maintenance periods](../operations/maintenance.md).

### One outage, one message

When a switch fails, everything behind it is silent too. Open **Notifications > Dependencies**, click **Add dependency**, choose the switch as *In front*, and then the servers, groups and websites that are reached through it. While the switch is down you are told about the switch only. The other alerts stay visible as *message waits*, and are sent if the problem is still there 5 minutes after the switch is back. Make sure that an alert rule covers the switch. More: [Alert dependencies](../operations/alert-dependencies.md).

### Network devices

![A switch with its ports](../images/guide/network-devices.png)

The Invoker server reads switches, routers, firewalls and access points over SNMP. It changes nothing on them.

1. On the device, turn on SNMP with a login that can only read, and allow the address of the Invoker server.
2. Open **Monitoring > Network devices > Add device**. Enter a name, the address and the login. Use version 3 if the device has it. Click **Save**.
3. Open the device and click **Watch** for the ports that matter, such as uplinks. **Watch all ports that are up** chooses all of them at once.

You get an alert when the device does not answer twice in a row, and when a watched port goes down or has many errors. Other ports raise no alert. **Traffic** shows what went through a port, up to 30 days back; it needs two readings. No answer? See [Network devices](../operations/network-devices.md#no-answer).

### Ask AI

![A question to the AI and its answer](../images/guide/ask-ai.png)

Ask about your hosts in your own language. The AI only reads, and only what you may see. It is off until an administrator turns it on:

1. Open **Platform > AI Settings > Add provider**. Choose the provider, enter the model and the API key, then **Save** and **Test**.
2. Click **Turn on and limits**, tick **AI is on** and set the limits for tokens and costs.

Then open **AIOps > Ask AI**, write a question and click **Ask**. The answer comes after some seconds up to a few minutes, with links to the records behind it. Check important answers there: an AI can be wrong.

The question and what is looked up for it, such as host names and addresses, are sent to the provider. Known forms of passwords, tokens, email addresses and card numbers are removed first. More: [AI](../operations/ai.md).

### Diagnose a host

![A diagnosis with facts, possible causes and steps](../images/guide/diagnosis.png)

When a host has a problem, click **Diagnose** on its page, or open an alert under **Notifications** and click **Diagnose** there. Write what you noticed if you like, then click **Diagnose** again.

The result has four parts: what the records show, possible causes, what is not known, and what you can do. Causes are assumptions of the AI, so check the records behind them before you act. The AI changes nothing. It may suggest a runbook: **Prepare** opens the filled-in form, and you decide. More: [AI](../operations/ai.md#diagnosis).

### Runbooks

![A run with the result of each step](../images/guide/runbook-run.png)

A runbook is a list of fixed steps that a host carries out, for example read a log, test a configuration, restart a service or turn off one that fails. Open **AIOps > Runbooks**.

1. Click **Run runbook** there or on the page of a host. Choose the host, the runbook and, if asked, the service.
2. Read under **What the host will do** which steps follow, then click **Run** or **Request**.
3. A runbook that only reads starts at once. One that restarts a service or turns it off waits until a second person clicks **Approve** in its details.
4. The result of each step appears in the panel. All runs are under **Runs**.

**Add runbook** or **Make a copy** creates your own. Output can hold log lines, so it is deleted after 30 days. More: [Runbooks](../operations/runbooks.md).

### Criticality, environment and groups

Open the *Vulnerabilities* tab of a host. Under **Host context** set the business criticality, whether the host is reachable from the internet, its environment (for example `production`) and its groups, then **Save**. Findings get a new risk score at once.

To manage groups, open **Hosts > Groups**: **New group**, then **Members**. A host can be in several groups.

### Several hosts at once

Tick hosts in the list, then choose **Plan patch job** or **Reassess**. Filters narrow the list by state, updates, system, group and environment. **Export CSV** saves the list.

### Cloned machines and identity

The *Identity* tab of a host says whether another machine interferes with it. **Identity problem** above the list of hosts shows only those.

| Status | Meaning | What to do |
|---|---|---|
| Healthy | One machine, one host | Nothing |
| Shared identity | Clones have the same machine-id or VM UUID. They are separate hosts all the same | **Mark as reviewed**, or give each clone its own machine-id |
| Identity conflict | Another machine was cloned with the agent files of this host. Its reports are refused | Enroll that machine as its own host |
| Agent too old to tell | The agent is older than 0.11 | Upgrade it |

- **A machine is missing from the list?** Follow [Machines that are missing from the list](../deployment/agent.md#machines-that-are-missing-from-the-list).
- **A host got a new name?** It shows by itself after the next heartbeat.
- **The disk was replaced, or the agent was removed?** Click **Create recovery token** first and run the command shown, so that the machine keeps its history.

### Remove a host

Open the host, then the **⋯** menu > **Revoke agent**. The host is cut off at once and can neither report nor be patched until it is enrolled again with a new token and `--reenroll`. It then continues as the same host. The agent stays on the host; [remove it there](../deployment/agent.md#uninstall).

## 5. Packages, repositories and containers

- **Packages** lists every installed package across all hosts. Click one to see the hosts and versions, then **Plan an update for this package** to update only that one. Packages it depends on can be part of the plan.
- **Repositories** shows which package sources are in use and which are switched off or use plain HTTP.
- **Containers** lists the Docker containers of all hosts. Filter *With a problem* to find unhealthy or restarting ones. CPU and memory show what a container uses now; choose its name for the history, or *Order* to see the highest use first. It is read-only: nothing is started, stopped or pulled. Packages inside images are not scanned. More: [Docker monitoring](../operations/docker.md).

## 6. Vulnerabilities and CVEs

![Vulnerabilities by severity and by risk](../images/guide/vulnerabilities.png)

**Vulnerabilities** shows what is open on *your* hosts. **CVE Intelligence** is the catalogue of all known CVEs and the state of the data sources.

### Decide what to fix first

1. Filter **Known exploited**. Attackers already use these.
2. Then sort by **Risk**: critical (80–100), high (60–79), medium (35–59), low (0–34).
3. Tick **Fix available** to see what you can act on now.
4. Open **Why?** on the *Vulnerabilities* tab of a host to see how the score was reached.

| Value | Meaning |
|---|---|
| Severity, CVSS | How bad the flaw is in general, as published |
| EPSS | Estimated chance that it is exploited in the next 30 days |
| KEV | CISA has confirmed that it is being exploited |
| Risk | Our ranking from all of these plus the host's criticality and exposure |

### Fix one CVE

1. Click the CVE. The page shows affected hosts, fixed versions and references.
2. Click **Plan a patch job for this CVE**, choose the hosts and click **Plan job**.
3. Continue with [Patch jobs](#8-patch-jobs).

### What the status means

| Status | Meaning | What to do |
|---|---|---|
| Fix available | The vendor has released a fix | Plan a patch job |
| Not in repositories | A fix exists, but the host's mirror does not offer it yet | Try again later, or check the mirror |
| Fix needs a subscription | Only in a paid repository, such as Ubuntu Pro | Get the subscription or accept the CVE |
| No fix yet | The vendor has not released one | Protect the host in another way |
| Potentially affected | Judged with data of a related distribution | Check it by hand |
| Not assessed | No result for this host | Open its *Vulnerabilities* tab for the reason |

A finding closes only when a new inventory shows the fixed version. **Reassess now** checks the host again right away.

### Keep the data current

**CVE Intelligence** lists each source with its last success. *Stale* or *Failed* means that new CVEs may be missing. **Sync now** starts a source at once. Sources: [CVE intelligence](../operations/cve-intelligence.md).

## 7. Accept a CVE

Use this when a CVE stays unpatched on purpose, for a limited time.

![Form to accept a CVE](../images/guide/accept-cve.png)

1. Open **Vulnerabilities > Accepted CVEs > Request**, or **Accept this CVE** on the page of the CVE.
2. Choose the scope (one host, a group or all hosts), why, the number of days (1 to 365) and a reason that an auditor understands.
3. Click **Request approval**.
4. A second person opens the same page, clicks **Review**, then **Approve** or **Reject**.

Accepted findings stay visible under *Accepted*, but no longer count as open, overdue or alerting. They count again when the time is over, when someone clicks **End now**, or when the CVE becomes known to be exploited. Details: [Accepted CVEs](../operations/exceptions.md).

## 8. Patch jobs

> Try a job on a test host first and take a snapshot of important machines. Rollback is not automatic.

### Create

![Form for a new patch job](../images/guide/new-patch-job.png)

1. Open **Patch Jobs > New patch job** and give it a name.
2. Choose the operation:

| Operation | Installs |
|---|---|
| Security updates only | What the repositories mark as security updates |
| All available updates | Everything |
| Specific packages | Only the packages you name, and what they need |
| Fix specific CVEs | The packages that fix those CVEs on each host |
| Vendor advisories | The packages of an advisory such as `RHSA-2024:1234` |
| Kernel only | The kernel; it is used after a reboot |
| Install packages, Remove packages | New packages, or removal. Removing needs *Allow plans that remove packages* |

3. Choose the hosts and, if you like, a maintenance window.
4. Check the rollout:

| Setting | Meaning | Start with |
|---|---|---|
| Canary hosts | Patched first; must succeed before the others start | 1 |
| Batch size | Hosts in each following group | 10 |
| Hosts at once | How many install at the same moment | 5 |
| Failures allowed | More failures than this stop the job | 0 |
| Minutes per host | How long a host may take | 120 |

5. Tick *Reboot hosts that need it* if a reboot is allowed. The approver must authorise it as well.
6. Click **Plan job**. Each host runs a dry-run; **nothing is installed yet**.

### Approve

![Job that waits for approval](../images/guide/approve-patch-job.png)

A second person with the right to approve opens the job:

1. Look at **Package changes**, removals and **Rollback**. **Details** on a host lists every package.
2. Write the change ticket in the comment.
3. If the job may reboot, tick the authorisation.
4. Click **Approve plans** or **Reject**.

**Approvals** in the menu lists everything that waits for a decision, and shows earlier decisions. Under **Approvals > Policies** an administrator can stop patching for a while (*Nothing is carried out*). See [Approvals and policies](../operations/approvals.md).

A host installs only what was approved. If its updates changed in the meantime, it refuses; click **Plan again** and have the new plan approved.

### Start and follow

1. The creator or another operator clicks **Start rollout**. With a maintenance window, the hosts wait until it opens.
2. The page updates by itself. The canary host goes first, then the batches.
3. The job is done when the hosts are **Verified**.

![Completed patch job](../images/patch-job.png)

| Host status | Meaning |
|---|---|
| Verified | A new inventory confirmed the versions, and the health checks passed |
| Failed | The package manager reported an error; see the log under **Details** |
| Health failed | Installed, but a service or port that worked before no longer does, or the host did not come back |
| Verification failed | The versions differ from the plan |
| Timed out | No answer in time; a late result is still counted |

- **Cancel job** starts no further hosts. A host that is already installing finishes, because stopping halfway would damage it.
- **Retry failed hosts** creates a new job for them. It is planned and approved again.

All safeguards: [Patch jobs](../operations/patching.md).

## 9. Health checks after patching

They stop a rollout when an update breaks something.

![Form for the health checks of a group](../images/guide/health-checks.png)

1. Open **Hosts > Groups** and click **Health checks** on a group.
2. Enter services such as `nginx, php-fpm` and TCP ports such as `80, 443`, then **Save checks**.

Every patch job checks the hosts of the group before and after the update. A check that already failed before does not stop anything. The hosts need agent 0.6 or later with systemd. Details: [Health checks](../operations/health-checks.md).

## 10. Service restarts

After an update, a running service can still use the old files. Its host shows **Restart needed** on the *Services* tab.

1. Open the host > **Services > Request restart** and choose the services.
2. A second person opens **Patch Jobs > Service restarts > Review** and approves. Outside production, a [policy](../operations/approvals.md) can do this instead.
3. The host restarts them, normally within a minute, and the page shows the result per service.

Only services that still use old files can be restarted. Core services such as D-Bus, networking and Docker are never restarted from here: reboot the host. There is no start or stop. The host needs agent 0.6 or later. Details: [Service restarts](../operations/service-restarts.md).

## 11. Maintenance windows and schedules

**A maintenance window** says when hosts may install. Open **Patch Jobs > Maintenance windows > New window**, choose the days, the start, the duration in hours and the UTC offset in minutes (420 for WIB).

**A schedule** creates a job for a group regularly. It never installs anything without approval.

![Form for a patch schedule](../images/guide/schedule.png)

1. Open **Patch Jobs > Schedules > New schedule**.
2. Choose the group, the updates, the day, the time and the time zone, for example `Asia/Jakarta`.
3. Choose the maintenance window. Plan a few hours to a day before it, so that someone can approve in time and the plan is still valid.
4. Optional: *Start when approved* saves the separate click on **Start rollout**. It needs a window.

Example: plan on Friday at 09:00, approve during the day, install on Saturday at 22:00.

If nobody approves, nothing is installed, and the next run replaces the job. An alert rule for *Patch: approval needed* reminds the approver.

## 12. Compliance and reports

![Compliance page](../images/compliance-light.png)

**Compliance** measures whether findings are fixed in time. The targets are 24 hours for critical, 7 days for high, 30 for medium and 90 for low risk; an administrator changes them in the [server configuration](../operations/compliance.md).

- A host is **compliant** when it was assessed and nothing is past its target.
- **Not assessed** hosts are counted separately, never as compliant.
- **Accepted** findings are left out, and their number is shown.

**Reports** exports the data:

1. Choose the report: vulnerabilities, compliance, CIS benchmarks, availability (SLA), PCI DSS, ISO 27001, risk register, host inventory or patch execution.
2. Set the dates, group, environment or severity.
3. Click **Export CSV** (all rows, for Excel) or **Export PDF** (up to 2,000 rows, for people).

To send one regularly, click **New schedule** under *Scheduled reports*. It needs an email channel. **Send now** tests it.

### PCI DSS and ISO 27001

![Page of one framework with the status of its controls](../images/guide/frameworks.png)

**Compliance > PCI DSS & ISO 27001** helps you prepare for an assessment. It is **not a certification**, and you need the text of the standard next to it.

1. Open a framework and then a control.
2. Add evidence: a file, a link or a note, and the last day on which it counts. Figures that Invoker measured itself are already there; **Collect now** refreshes them.
3. Judge the control. **Implemented** needs valid evidence. **Not applicable** needs a reason and a second person who agrees.
4. Is something missing? Click **Add finding** and give it an owner and a due date.

When the evidence of a control ends, the control needs a review again. Export the result under **Reports**: *PCI DSS assessment* or *ISO 27001 assessment*. Never upload card numbers or passwords. More: [PCI DSS and ISO 27001](../operations/frameworks.md).

### Risk register

![Risk register with the matrix of likelihood and impact](../images/guide/risks.png)

The tab **Risks** on the same page lists what could go wrong and what is done about it.

1. Click **Add risk**. Say what would be harmed and what could happen, and choose likelihood and impact from 1 to 5.
2. Write down the measures you already have, and rate what is left with them.
3. Choose the treatment: mitigate, avoid, transfer or accept. Give the risk an owner and a review date.
4. **Accept** also needs a reason and a review within a year. It counts once a second person opens the risk and clicks **Agree**.

Click a number in the matrix to see only those risks. A risk that is gone is closed with a reason, never deleted. More: [Risk register](../operations/risks.md).

## 13. CIS benchmarks

Checks how far a host follows the CIS recommendations. **A scan never changes a host.**

1. Install OpenSCAP on the host. The [commands per system](../operations/benchmarks.md#prepare-a-host) also work through a patch job of the kind *Install packages*.
2. Open **CIS Benchmarks**, choose *Level 1 Server* (the sensible base) or *Level 2 Server* (stricter), and click **Scan all hosts**; or **Scan now** on the *CIS benchmark* tab of one host.
3. Read the failed rules, fix what you decide to fix on the host, and scan again.

*Automatic scans* repeats this every day, week, 30 or 90 days. The score is a technical check, not a certificate.

## 14. Notifications and tickets

Alerts always appear under **Notifications**. To receive them elsewhere you need a **channel** (where to). It gets every alert by itself; a **rule** is only needed to choose what is sent.

### Create a channel

![Form for a channel that gets every alert](../images/guide/channel.png)

1. Open **Notifications > Channels > New channel** and choose the kind.
2. Fill in the fields. Passwords and tokens are encrypted and never shown again.
3. Leave **Send every alert to this channel** on, unless you want to choose yourself. For Jira and ServiceNow it is off, because each alert would open a ticket.
4. Click **Test** in the list. *Gets no alerts* next to a channel means that no rule sends to it: a test arrives, an alert does not.

Have two channels of different kinds: when one fails, the other tells you.

| Kind | What you need |
|---|---|
| Telegram | A bot token from @BotFather and the chat id |
| Email | Your SMTP server, sender and recipients |
| Slack, Microsoft Teams, Discord | A webhook URL from that application |
| ntfy | The topic and, for protected topics, an access token |
| Webhook | Your own URL, optionally signed |
| Jira | Address, project key, and email with API token |
| ServiceNow | Address, table, and user with password or an API key |

### Choose what is sent

![Form for an alert rule](../images/guide/alert-rule.png)

First turn off **Send every alert to this channel** in the form of the channel; while it is on, a rule takes nothing away. Then open **Alert rules > New rule**. Good rules to start with:

| Rule | Alert kinds | Lowest severity |
|---|---|---|
| Urgent risks | Vulnerability: KEV, Vulnerability: critical | Critical |
| Work for approvers | Patch: approval needed, Exception: approval needed, Service restart: approval needed | Info |
| Hosts and services that stop | Host: offline, Host: check failed, Host: service failed | Low |
| Websites, SSL and domains | External: unavailable, External: certificate, External: domain | Low |
| Network devices | Network: device down, Network: port down, Network: port errors | Low |
| Problems when patching | Patch: failed, Patch: health failed, Patch: schedule missed | Medium |

**Edit** changes a rule later or turns it off. An alert that is still open and was sent to nobody is sent as soon as a rule matches it. With *Vulnerabilities only when known to be exploited (CISA KEV)* and no kinds ticked, a rule sends nothing but those vulnerabilities; tick *Host: offline* and others to get them too.

An empty choice means everything. *Also send recoveries* tells you when a problem is over. *Escalate* informs another channel when nobody reacts.

### Change the limits

**Alert limits** shows from which figure on a host raises an alert, for example CPU at 90%.

- **Change** sets another value for all hosts. An empty field uses the value of the server, and 0 turns the alert off.
- **Limits for a group** is for hosts that need other limits, such as database servers that use most of their memory.

A change applies within a minute.

### Work with alerts

- **Acknowledge** says that someone is on it and stops the escalation. The problem stays open until it is really solved.
- **Mute 4 h** pauses a rule. Alerts are still recorded.
- **Way to the channels** in an open alert shows which rule sent it, what the service answered, or where the message stopped.
- **Delivery history** shows every message. **Queue again** repeats a failed one after you fixed the channel.

With **Jira** or **ServiceNow**, each problem or patch job gets one ticket; later news become comments. Invoker Patch never closes a ticket. **Test** opens a real one. Details and every kind of alert: [Notifications](../operations/notifications.md).

## 15. Users, roles and host access

![Form for a new user](../images/guide/new-user.png)

Open **Users > Add user**, set a temporary password and choose a role. The user must change the password at the first sign-in.

| Role | May | May not |
|---|---|---|
| Administrator | Everything | Approve their own requests |
| Patch operator | Plan and start patch jobs, scan | Approve, see reports |
| Security analyst | Judge vulnerabilities, accept CVEs (with a second person), plan jobs, scan, reports | Approve or start patch jobs |
| Auditor | Read everything except runbooks, including the audit log | Change anything |

**Only administrators can approve patch jobs at first.** For approvers without full rights, open **Roles > Add role** and tick at least: view hosts, package inventory, vulnerabilities and patch jobs; *Approve patch jobs*; and *Authorize host reboots* if they may allow reboots. You can only grant rights that you hold yourself.

| Task | How |
|---|---|
| Limit a user to some hosts | *Host access* > *Only the hosts of these groups*, see [Access per host group](../security/host-access.md) |
| Someone leaves | **Disable**. It keeps their history |
| Lost phone | **Reset 2FA**, after you made sure who is asking |
| Suspicious sign-in | **Sign out** ends every session of the user |
| Change the role or reset a password | Through the [API](#20-api); the dashboard has no button for it yet |

Single sign-on with OpenID Connect and mandatory two-factor login are set up on the server: [Deployment reference](../deployment/README.md).

## 16. Your account

**My Account** holds your own settings:

- **Password**: at least 12 characters, no common password and no variation of the product's name. A change signs out your other sessions.
- **Two-factor login**: click **Set up**, scan the code with an authenticator app, enter the code, and keep the recovery codes in a safe place away from this computer.
- **Active sessions**: where you are signed in. **End** closes one.
- **API tokens**: for scripts, see [API](#20-api).

## 17. Audit log and SIEM

**Audit Log** records who did what, from where, and whether it was allowed. Nobody can change a record. Filter by action (for example `patch_job.`), result and date; **Export CSV** saves the result.

**Send to a SIEM** passes every new record to a syslog server, preferably over TLS. Use **Send a test message** before you save. Details: [Audit log to a SIEM](../operations/audit-forwarding.md).

## 18. Settings, proxy and integrations

![Settings with theme, time zone and clock, and outbound proxy](../images/guide/time.png)

- **Theme**: dark, light or blue, for your browser.
- **Time**: time zone, date format and 12 or 24 hours, for everyone: dashboard, alerts, emails and PDF reports. Below it you see whether the clock of the server is right, compared with time servers (NTP) of the system or your own. Invoker warns about a wrong clock and does not set it. CSV files and the API stay in UTC. More: [Time](../operations/time.md).
- **Outbound proxy**: for a server without direct internet access. Enter the address, list internal names under *Reached without the proxy*, save, then **Test the saved setting**. Hosts have a setting of their own: [Outbound proxy](../operations/proxy.md).
- **Branding**: name and logo of your organization in the menu, on the login page and on PDF reports.
- **Customers**: serve several customers from one installation, each with its own users and hosts. Only users of the first customer see it. See [Customers](../operations/tenants.md).
- **Integrations**: connect Wazuh to see its data beside each host. It is only read. [Integrations](../operations/integrations.md) has the details, also for OpenBao.

## 19. Agent updates

Upgrade the server first, then the agents. An older agent keeps working, without the newest features.

| Way | When |
|---|---|
| `install-agent.sh --upgrade` on the host | Always possible, see [Agent](../deployment/agent.md) |
| **Agent Updates > Roll out** | For many hosts. Needs a release signed with your own key, see [Agent updates](../operations/agent-updates.md) |

A new agent that cannot reach the server within 10 minutes is replaced by the previous one.

## 20. API

Everything in the dashboard is also available under `/api/v1`. The server describes it at `/api/v1/openapi.json`.

1. Open **My Account > New API token**, tick only the rights the script needs, and copy the token. It is shown once and expires after 90 days.
2. Send it with each request:

```bash
export URL=https://patch.example.com/api/v1
export TOKEN='ipt_...'

# Hosts
curl -s -H "Authorization: Bearer $TOKEN" "$URL/hosts?limit=50"

# Compliance figures
curl -s -H "Authorization: Bearer $TOKEN" "$URL/compliance/summary"

# Vulnerability report as CSV
curl -s -H "Authorization: Bearer $TOKEN" -o report.csv "$URL/reports/vulnerabilities?format=csv"
```

With a private CA, add `--cacert ca.pem`. Never turn the certificate check off.

Two tasks need the API. The token must hold every right that the user has or gets, so create one with all rights ticked for this, and click **Revoke** when you are done:

```bash
# Find the ids
curl -s -H "Authorization: Bearer $TOKEN" "$URL/users"
curl -s -H "Authorization: Bearer $TOKEN" "$URL/roles"

# Give a user another role
curl -s -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"role_ids": ["<role id>"]}' "$URL/users/<user id>/roles"

# Set a temporary password; the user must change it. It is read from a file, not typed in the command
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d @password.json "$URL/users/<user id>/reset-password"      # {"new_password": "..."}
```

## 21. Routine

| When | Do |
|---|---|
| Every day | Look at **Notifications**, offline hosts and *Known exploited* |
| Every week | Approve and follow the scheduled patch jobs; restart outdated services |
| Every month | Check **Compliance**, accepted CVEs that end soon, and send the report |
| Every quarter | Review users, roles and API tokens; test restoring a [backup](../operations/disaster-recovery.md); upgrade Invoker Patch |

## 22. Questions and problems

| Question | Answer |
|---|---|
| I cannot approve my own job | Intended. Someone else has to do it. |
| A page or button is missing | Your role does not include it. |
| A host is *Offline* | On the host: `systemctl status invoker-agent` and `journalctl -u invoker-agent`. Check TCP 8443 to the server. |
| A host is *Not assessed* | Open its *Vulnerabilities* tab. Often the source for its distribution has not been loaded yet. |
| Times are wrong, or in another time zone | *Settings > Time* |
| The dry-run found nothing for a CVE | The mirror of the host does not have the fix yet. |
| `plan_changed` | The updates changed after the approval. Click **Plan again**. |
| *Restart needed* stays after patching | The service still runs old files. See [Service restarts](#10-service-restarts). |
| A CVE is still open after patching | Wait for the next inventory, or click **Reassess now**. Check that the host installed the fixed version. |
| No message arrives | Open the alert under **Notifications** and read *Way to the channels*. *Delivered* means that the service took it: for email, look in the spam folder too. More: [An alert did not arrive](../operations/notifications.md#an-alert-did-not-arrive). |
| Who tells me that the Invoker server itself is down? | A service outside it. Set `watchdog_url`, see [Notifications](../operations/notifications.md#is-alerting-itself-working). |
| Two machines show as one host | See [Cloned machines and identity](#cloned-machines-and-identity). |
| Can I undo a patch? | Not automatically. The job shows what is possible before the approval. Use snapshots. |
| Lost phone, and no other administrator | On the server: [reset two-factor login](../deployment/README.md#two-factor-login). |
| *the database cannot be reached* | PostgreSQL is down or restarting. Nothing is lost: pages work again when it is back, and hosts send their reports again. |
| The server does not start after a move or restore | Its keys are missing. Restore the state archive too, see [restoring](../operations/disaster-recovery.md#restoring-onto-a-new-host). |
| Problems with the installation | [Installation tutorial](../deployment/install.md#8-troubleshooting) |

## 23. Terms

| Term | Meaning |
|---|---|
| Agent | The small program on each managed host |
| Advisory | A vendor's notice about a fix, such as RHSA or USN |
| Batch, canary | A group of hosts patched together; the first group, as a test |
| CVE | The public number of a security flaw |
| Dry-run | A rehearsal that shows the plan and changes nothing |
| Finding | One CVE in one package on one host |
| Inventory | What a host reports about itself, normally once an hour |
| Verified | Confirmed by a new inventory, not only by the installer |
