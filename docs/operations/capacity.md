# Capacity and load testing

These are measured numbers from one test machine, not guarantees. Repeat the
test on your own hardware before you rely on a size (see "Running the test").

## What was measured

`invoker-loadgen` enrolls N simulated agents with one enrollment token and
then uses the real mTLS agent channel the way `invoker-agent` does:
a heartbeat every 60 s and a gzip inventory report (800 RPM packages, 1 % of
them changing between reports) on the agent's schedule. Every simulated agent
becomes a real host row, so the database grows as in production.

Test machine (2026-12-21): 4 vCPU Intel Xeon 2.1 GHz, 15 GiB RAM, PostgreSQL 16
on the same machine, `database.max_connections = 20`, release builds. The load
generator ran on the same 4 cores, so the API had less CPU than it would on its
own host. The CVE intelligence sync was off, so vulnerability assessment had no
advisories to match: assessment CPU is not part of these numbers.

| Scenario | Agents | Heartbeats | Inventory | Result |
|---|---|---|---|---|
| Normal schedule | 100 | 1.7/s, p50 3.5 ms, p99 8.3 ms, 0 errors | 100 first reports, p50 54 ms | API 27 MiB RSS, 33 MB database |
| Inventory 6× faster than default | 1,000 | 16.7/s, p50 3.3 ms, p99 8.6 ms, 0 errors | 1,000 first reports, p50 54 ms, p99 60 ms | API ~15 CPU-s per 4 min, 77 MiB RSS, 239 MB database |
| Whole fleet reconnects at once (every agent sends its first full report within one minute) | 5,000 | 82/s, p50 55 ms, p99 121 ms, 1 error in 49,532 | 4,994 of 5,000 first reports stored within 10 min, half within 90 s; 6,966 reports deferred with 429 and retried | API avg 0.6 cores, peak RSS 496 MiB; worker 16 MiB; database 1.15 GB |

The 5,000-agent heartbeat latency includes a new TLS handshake per heartbeat
(see "Idle connections" below); the 100 and 1,000 runs reused connections.

Enrollment: 5,000 agents enrolled with 16 in parallel, p50 45 ms, p99 300 ms,
0 errors.

## Bottlenecks found and fixed

1. **Idle agent connections used up the connection limit.** Every agent kept
   its keep-alive connection open between heartbeats, so 5,000 agents needed
   5,000 sockets and the listener (`agent.max_connections = 4096`) dropped the
   rest: 29 % of heartbeats failed with "tls handshake eof". The listener now
   closes a connection after `agent.idle_timeout_secs` (default 30 s) without a
   request, and the agent drops pooled connections after 20 s so it never sends
   on a socket the server is closing. After the fix: 1 failed heartbeat in
   49,532.
2. **A reconnect storm took every database connection.** 5,000 full first
   reports in one minute held all 20 pool connections and other requests failed
   with "pool timed out" (4,693 internal errors). Inventory writes are now
   limited to `agent.max_concurrent_inventory` (default 8) at a time; a report
   that cannot start within 5 s gets 429 with `Retry-After: 30`, and the agent
   retries later (it keeps the report in its offline spool). Heartbeats and the
   dashboard keep the remaining connections. The metric
   `invoker_inventory_backpressure_total` counts deferred reports.

## What the numbers mean for sizing

- With the default schedule (inventory hourly) 5,000 agents send about 1.4
  reports per second. The measured inventory throughput under a full burst was
  8.3 reports per second, about 6 times that.
- Heartbeats are cheap (a few ms with a warm connection); the handshake per
  minute costs more CPU than the request itself.
- Storage: about 230 KB per host with 800 packages after the first report,
  growing with package history (see `retention.md`).
- The first full report of a new host is the most expensive write (all
  packages inserted). Plan enrollment of large fleets in batches, or accept that
  some hosts show their first inventory a few minutes later.

## Vulnerability assessment with the full catalogue (measured 2026-12-22)

Same machine. The load database received a copy of a real CVE catalogue
(84,293 CVEs, 179,216 vendor advisories, 4.0 million advisory package rows
from OSV for Debian, Ubuntu, Red Hat, Rocky and AlmaLinux) and every simulated
host reported the real package list of an Ubuntu 24.04 server (849 packages).
One worker process assessed the queue.

| | 200 hosts | 1,000 hosts |
|---|---|---|
| Findings per host | 7,788 (1,551 CVEs) | 7,788 |
| First assessment, whole fleet | about 1 s per host | 1,000 hosts in 16 min (about 1 s per host), worker 114 CPU-s |
| Re-assessment of an unchanged host, before the fix below | 0.9 s, rewrote all 7,788 findings and 10,600 evidence rows | |
| Re-assessment of an unchanged host, after the fix | 0.5 s, 0 rows written | |
| Database size | 2.7 GB | 8.6 GB (findings 5.5 GB, evidence 1.7 GB) |
| Agent channel during the run | 0 errors | 0 errors; all first reports stored within 60 s, heartbeat p99 56 ms |

What these numbers say:

- **Storage is the first limit, not CPU.** A real Ubuntu server has thousands
  of (CVE, package) findings, many of them without a fix yet. At about 7 MB of
  findings and evidence per host, 5,000 such hosts need roughly 35-40 GB for
  findings alone. Plan PostgreSQL storage for that; resolved
  findings are purged after `retention.inventory_history_days`. Other distributions were not measured;
  the count depends on how many unfixed problems their advisories list.
- **Assessment time scales with hosts, about 0.5-1 s per host per worker.** A
  full re-assessment (it runs after a vendor advisory sync that changed data) of 5,000 hosts takes
  about 40 minutes with one worker. Several workers share the queue safely
  (leases with `SKIP LOCKED`), so add worker processes to shorten it.
- The 5,000-host assessment run was not done here because the test machine's
  disk holds only about 2,000 such hosts. The per-host time did not grow from
  200 to 1,000 hosts after the fixes below.

Bottlenecks found and fixed in this run:

1. Every re-assessment rewrote every finding (to move "last detected") and
   deleted and re-inserted all evidence, even when nothing had changed: 1.6
   million updates and 4.2 million evidence row writes for 200 unchanged hosts.
   Unchanged findings and evidence are now left alone; "last detected" of an open
   finding is the host's last successful assessment.
2. Removing stale evidence was planned as a scan of the whole fleet's evidence
   table for every host (470 ms per host at 200 hosts, growing with the fleet).
   It now goes through the primary key (30 ms).

## Host metrics (measured 2026-12-26)

4 vCPU, 15 GiB RAM, PostgreSQL 16, release builds, everything on one machine.
1,000 simulated agents sent a heartbeat every 15 s for 90 s, first without and
then with one metric sample after each. That is 66 samples per second, what
4,000 hosts send at the default of one a minute.

| | Without metrics | With metrics |
|---|---|---|
| Heartbeat p50 / p99 | 2.5 / 5.4 ms | 2.4 / 5.6 ms |
| Metric report p50 / p99 | | 2.3 / 5.0 ms, 0 errors in 5,994 |
| First inventory p50 / p99 (all 1,000 in the same run) | 50 / 65 ms | 51 / 205 ms |
| CPU time of the API | 11.9 s | 15.7 s |

Storage, with indexes: 218 bytes for each sample and 247 bytes for each hour of a
host. With the default retention that is about 4.4 MB of samples and 1.1 MB of
hourly figures for each host, so 5.5 GB for 1,000 hosts.

Dashboard queries with 1,000 hosts, 1.4 million samples (one day) and 2.2 million
hourly rows (90 days), over HTTP, typical of five calls:

| Query | Time |
|---|---|
| Overview, host list | 5 ms, 8 ms |
| One host, 24 hours or 90 days | 6 ms |
| Whole fleet, 24 hours / 7 days | 17 ms / 0.13 s |
| Whole fleet, 30 days / 90 days | 1.1 s / 6.3 s, after the fix below 0.5 s / 1.0 s |

Bottleneck found and fixed: the fleet chart joined the hours to the hosts and
counted distinct hosts, which sorted every row. It now reads the hosts first and
groups by host. The dashboard also reloads only the 24-hour chart by itself.

The simulated agents reused their connections. Not measured: metrics of more than
1,000 hosts at once, and PostgreSQL on its own machine.

### Alerts and forecast

Same machine, release build, 5,000 hosts with 5 filesystems each, 30 days of
history (750,000 rows, 104 MB) and samples of 4 hours, all in one pass:

| Work of the worker | How often | Time |
|---|---|---|
| Resource alerts | every minute | 0.10 to 0.13 s |
| Forecast of 25,000 filesystems | every hour | 1.6 to 1.8 s |

## Identity of hosts (measured 2027-01-02)

Each request of an agent is checked against the machine that holds the identity of
the host (ADR-0027). Measured before and after on the same machine (4 vCPU,
everything on it), release builds, a new database each time. All agents enroll at
once, then send heartbeat and metrics every 15 seconds for 45 seconds (100 agents:
20 seconds). No errors and no machine refused in any run.

| Typical / 99th percentile, ms | 100 before | 100 after | 500 before | 500 after | 1,000 before | 1,000 after |
|---|---|---|---|---|---|---|
| Enrollment | 56 / 289 | 96 / 444 | 43 / 297 | 72 / 457 | 43 to 46 / 282 to 288 | 74 to 75 / 472 to 474 |
| Heartbeat | 5.2 / 9.4 | 7.2 / 83 | 4.8 / 14 | 4.4 / 8.6 | 4.4 to 4.5 / 13 to 15 | 4.9 / 15 to 16 |
| Metrics | 7.7 / 16 | 11 / 28 | 9.2 / 19 | 8.4 / 15 | 11 / 21 to 24 | 14 / 24 to 25 |
| Inventory | 50 / 52 | 50 / 162 | 53 / 119 | 50 / 86 | 51 / 58 to 60 | 52 / 60 to 62 |

At 1,000 agents the API used 14.5 s of CPU time before and 15.0 s after and 90 MB
of memory, the worker 2.8 and 2.9 s and 19 MB, with 39 database connections both
times. Enrolling writes more and takes about 30 ms longer; a host does it once.

The list of 200 out of 1,000 hosts took 21 ms before. Looking for hosts with the
same name made it 125 to 136 ms, and the filter *Identity problem* 0.9 s, because
row level security kept an index on `lower(hostname)` from being used. With a
stored column for it: 25 ms, and 30 ms with the filter.

## Customers

Keeping customers apart in the database (ADR-0010) costs a statement each time a
connection is taken, and a check for each row that is read or written. Measured
before and after on the same machine (4 vCPU, everything on it), release build.

1,000 agents that enroll at once, then heartbeat and metrics every 15 seconds,
for 60 seconds; two runs each, no errors:

| | Before | After |
|---|---|---|
| Heartbeat, typical / 99th percentile | 2.4 / 6 to 11 ms | 3.9 / 34 to 38 ms |
| Metrics, typical / 99th percentile | 2.2 / 6 to 7 ms | 5.7 / 34 to 37 ms |
| Inventory, typical / 99th percentile | 50 / 60 to 187 ms | 51 / 448 to 575 ms |
| CPU of the API | 12.6 s | 14.0 s |

The slowest inventories fall into the first seconds, when all hosts report for
the first time. They no longer wait for each other there, so more of them compete
for the four cores. That this also explains the slower heartbeats is likely, not proven.

Dashboard with 1,000 hosts, 300,000 findings and 1.6 million packages, typical
of several calls:

| Query | Before | After |
|---|---|---|
| Overview | 35 ms | 45 ms |
| Packages | 0.74 s | 1.13 s |
| Vulnerabilities, summary | 0.19 s, 0.77 s | 0.22 s, 0.79 s |
| Compliance summary, hosts | 1.1 s, 0.12 s | 0.96 s, 0.14 s |
| Metrics of the fleet, 30 days | 0.23 s | 0.23 s |
| Vulnerability report | 0.90 s | 0.87 s |

Two bottlenecks were found and fixed on the way. Every inventory updated the row
of its operating system, so all hosts with the same system waited for each other
(3 seconds with the first version of this change). And PostgreSQL overrated the
cost of the checks and compiled each query first (JIT), which took up to 20 times
as long as the query; JIT is off for these connections.

All hosts belonged to one customer. Not measured: hundreds of customers.

## Security events

Measured on 2026-12-26 with a release build: API, PostgreSQL 16 and the sender on one
machine with 4 cores. Four senders posted batches of 500 events of about 0.6 KB for 25
seconds. Then the table was filled to 3.6 million events in seven days, about 1.1 million
of them in the last 24 hours, and each search was run three times (median).

| Action | Result |
|---|---|
| Receive and store (webhook) | 22,700 events a second; 81 ms for a batch of 500, at most 275 ms |
| Space with indexes | 1.1 KB for each event: about 1.1 GB a day for a million events |
| Newest events, 24 hours and 7 days | 8 ms, 10 ms |
| Figures and chart, 24 hours and 7 days | 1.9 s, 5.7 s |
| One address, 7 days | 0.43 s |
| Figures of one user, 7 days | 25 ms |
| Text that does not occur, 24 hours and 7 days | 4.2 s, 14 s |

The way repeats without a usable time are found was changed after this. Receiving was then
measured again, old and new in turn on the same machine: 29,200 events a second before
and 29,500 to 30,500 after, so it costs nothing that can be measured.

Receiving is not the limit, reading is. Searches end after 15 seconds, which text over
the whole week nearly reached here. Up to about a million events a day this works well
for a day and with a filter for longer. Beyond several million a day, raise the
severity from which sources send, or change the store
([ADR-0014](../architecture/adr/0014-security-event-store.md)).

Not measured: syslog at this rate, many customers, and searches while events arrive.

## External checks

Action: 2,000 checks that are due at the same moment (1,000 ports, 1,000 websites
over plain HTTP), all answered at once by the same machine. Limit: every check is made
within its shortest interval, 60 seconds. Measured on 2026-12-26 with one worker
(debug build, 4 CPUs, PostgreSQL on the same machine):

| | |
|---|---|
| All 2,000 checks made and stored | in about 3 seconds |
| CPU time of the worker | 8 seconds |
| Memory of the worker | 42 MB before, 46 MB after |

Slow targets decide in practice. A worker makes 32 checks at the same time and waits
up to 15 seconds for each, so by calculation about 128 targets a minute that do not
answer at all fill one worker. Checks are then made late, not lost; more workers
share them. Certificates and domains over real networks were not measured.

## Network devices

Action: 99 devices with 24 ports each, read every minute over SNMP version 3 with SHA-256
and AES-128. Limit: every device is read once in its interval. 100 devices are the most one
customer can have. Measured on 2026-12-27 over one minute, with one worker (debug build,
4 CPUs, PostgreSQL and one stand-in switch for all devices on the same machine):

| | |
|---|---|
| Devices read in the last interval | 99 of 99 |
| CPU time of the worker | 8.4 seconds a minute |
| Memory of the worker | 52 MB |
| Stored traffic | about 220 bytes for each port and step |

By calculation, a port that is always up needs about 1.4 MB with the default retention
(2,016 steps of 10 minutes and 4,320 hours). A worker reads 16 devices at the same time and
gives up a silent one after 9 seconds, or 27 when its name has three addresses, so about
100 silent devices a minute fill one worker. Real switches, which answer more slowly, were
not measured.

## Incidents

Action: putting events that open [incidents](incidents.md) into them. Limit: as fast as one
source may send, 6,000 events a minute. Measured on 2026-12-26 with 20,000 events of severity
*high*, sent within 5 seconds (debug build, one worker, 4 CPUs, PostgreSQL on the same machine):

| Events | Placed |
|---|---|
| Spread over 1,000 hosts, one incident for each | in 41 s, about 480 a second |
| All about one host | in 40 s, about 500 a second |

That is about 29,000 events a minute. Receiving was not slowed down by it: events wait in a
queue. Only one worker places events, so more workers do not help; send less severe events
to search only.

## Two API servers

Action: 1,000 hosts that enroll at once and then send heartbeat and metrics every 5 seconds, for 40 seconds, while one
dashboard asks for the overview five times a second. All through nginx, on one machine with 4 cores that also runs PostgreSQL,
two workers and the simulated hosts. Limit: no errors. Measured on 2026-12-27, release build, two runs each in turn:

| | One server | Two servers |
|---|---|---|
| Heartbeat, typical / 99th percentile | 4.4 to 5.1 / 188 to 193 ms | 5.9 to 6.2 / 1,193 to 1,198 ms |
| Metrics, typical / 99th percentile | 5.2 to 6.2 / 484 to 713 ms | 7.0 to 7.1 / 1,123 to 1,227 ms |
| First inventory, typical | 3.7 to 4.0 s | 3.1 to 3.9 s |
| Overview, typical / 99th percentile | 46 / 528 to 586 ms | 57 / 665 to 883 ms |
| CPU of the API | 17.6 to 17.9 s | 8.9 to 9.6 s each |

On one machine a second server makes nothing faster: the four cores are the limit, and two servers let twice as many
inventories in at once. The work is split evenly. A second server is for a failure or for a second machine, not for speed on the
same one. Repeat it with `tests/failure/run.py --servers 1 --agents 1000 --seconds 40`.

## Every page and query

Action: every read of the dashboard API with its filters, 191 requests, and the queries of the worker.
Limit: a page of the dashboard within half a second, reports and searches through millions of rows
within two. Measured on 2026-12-28 on one machine with 4 cores and PostgreSQL 16, each request five
times (typical value), as an administrator. The database had 1,000 hosts and about 20 million
rows: 300,000 open and 300,000 resolved findings, 800,000 packages, 1.5 million audit entries,
200,000 alerts, 400,000 deliveries, 2 million security events and 90 days of metrics.

| Request | Before | After |
|---|---|---|
| Findings of one host | 1.6 s | 0.03 s |
| Findings of one host as CSV | 8.3 s | 0.05 s |
| Compliance summary | 2.0 s, at times 17.7 s | 0.59 s |
| Compliance report | 2.4 s | 0.94 s |
| Vulnerabilities, summary | 1.0 s | 0.44 s |
| Vulnerabilities, list with a filter | 0.93 to 1.1 s | 0.36 to 0.47 s |
| Vulnerabilities, list without a filter | 0.33 s | 0.47 s |
| Packages | 1.5 s | 0.50 s |
| Overview | 1.0 s | 0.52 s |
| Audit log | 0.56 s | 0.29 s |
| Notification deliveries, channels | 0.40 s, 0.23 s | 0.17 s, 0.08 s |
| Metrics of the fleet, 90 days | 1.4 s | 0.77 s |
| Figures of security events, 24 hours and 6 days | 0.63 s, 3.9 s | 0.37 s, 1.5 s |

What was slow, and what changed:

1. **PostgreSQL switched to a general plan after the fifth call of a query.** Such a plan does not know
   the customer or the filter, and read whole tables. Requests of people and the worker now plan each query for its values. Reports of hosts keep
   the general plan: with 1,000 hosts that enroll at once, planning each time made a first inventory take 0.8 s instead of 0.06 s.
2. **The check of the customer read the parent table first** for findings' evidence, transactions of patch jobs and
   incidents. It now looks up only the rows that are asked for.
3. Missing indexes: the newest entries of the audit log, alerts and deliveries, dead deliveries of a channel, and jobs
   that a host has not answered. The worker read all jobs ever made every few seconds for the last one.
4. Four summaries read the same rows several times and now do so once.

The answers before and after were compared and are the same. Still over the limit: the compliance summary (0.59 s), the
overview (0.52 s), and a word that is rare in 2 million events (1.3 s). A CSV export of 100,000 rows takes about 3 s.
All hosts belonged to one customer.

The agent channel is as fast as before: 1,000 hosts that enroll at once and send heartbeat and metrics every 15 seconds,
two runs each in turn, no errors:

| | Before | After |
|---|---|---|
| Heartbeat, typical / 99th percentile | 6.1 to 6.7 / 63 to 77 ms | 7.4 to 7.5 / 35 to 75 ms |
| First inventory, typical / 99th percentile | 58 to 77 / 765 to 1,106 ms | 61 to 66 / 111 to 896 ms |
| CPU of the API | 14.7 to 15.8 s | 14.8 to 15.5 s |

### History charts (measured 2026-12-27)

In the database alone, 1,000 hosts with 90 days of hourly figures and 250,000 alerts, one call each:

| Query | Time |
|---|---|
| Fleet over 90 days, CPU and memory only (before) | 1.00 s |
| Fleet over 90 days, also load, disk and network | 1.26 s |
| Problems by day, 90 days | 47 ms |
| Newest 20 problems | under 1 ms |
| Filesystems of one host by day, 90 days | 2 ms |

The 90 days of the whole fleet are only read when somebody chooses that period; the dashboard starts with 24 hours.

### Availability (measured 2026-12-28)

1,000 hosts with 400 days and 100 websites with 9,600 hours each, on the same machine, one run of each query:

| Query | Time |
|---|---|
| Counting the last minute for all hosts, once a minute | 81 ms |
| Report of 30 days | 30 ms |
| Report of 366 days | 190 ms |
| Days of the 25 rows of a page | 1 ms |

### Newest samples (measured 2026-12-28)

The scan for limits and changes, once a minute, with 1,000 hosts: reading the samples 19 ms, writing what is remembered
10 ms.

Which hosts are in maintenance, asked by that scan and by the overview, with 1,000 hosts and 200 open periods at once:
175 ms. Comparing every host with every period, as first written, took 510 ms.

### History of devices (measured 2026-12-28)

1,000 hosts with 5 devices each (2 disks, 2 filesystems, 1 network card), 20 hours of 5-minute rows and 14 days of
hourly rows, filled with SQL:

| What | Result |
|---|---|
| Size of a row with its indexes | 218 bytes for 5 minutes, 253 bytes for an hour |
| Growth | about 300 MB a day for 14 days, and 30 MB a day for 180 days: 10 GB in the end |
| Chart of a device, 24 hours | 1.7 ms |
| Chart of a device, 90 days (14 of them filled) | 1.2 ms |
| Names a host has used in this hour, asked with each report | 0.2 ms |

### Monitoring of 0.8.0 (measured 2026-12-28)

1,000 simulated hosts for 7 minutes on 4 cores, each with one sample a minute, every third with 3 containers. Added with
SQL: 180 days of uptime and 14 days of hourly container figures.

| What | Result |
|---|---|
| Storing a report with metrics, devices and containers | 20 ms, 95 % within 29 ms, slowest 44 ms; no error in 6,993 |
| Processor time of the API server | 47 s, with enrollment |
| Containers, in any order | 20 ms |
| Availability, on the page and as CSV | 61 ms and 55 ms |
| Problems and their history | 11 ms and 6 ms |
| Overview | 74 ms |
| Every chart of one host | below 10 ms |

### Applications and the servers table (measured 2026-12-28)

3,012 hosts with 27 days of uptime and 151 applications, nearly all of 100 hosts, added with SQL on 4 cores while other
tests ran; best of 4, unoptimized build.

| What | Result |
|---|---|
| Servers table, by fullest partition | 83 ms |
| The same, searched by IP address, and of one application | 25 ms and 16 ms |
| All applications with their hosts (1.6 MB) | 191 ms |
| Availability of hosts, and of the parts of applications | 407 ms and 485 ms |
| Availability of each application | 760 ms |

### Alert dependencies (measured 2026-12-28)

3,000 silent hosts behind one switch, 200 dependencies and 100,000 old alerts, added with SQL on 4 cores; second of two
runs, unoptimized build. Limit: half a second for each. The first version looked through all outages again for each host;
the sets are now hashed, and chains are followed only through things that are in front of something.

| What | First version | Now |
|---|---|---|
| Open alerts, first page | 8.6 s | 84 ms |
| Problems on the dashboard | 21.5 s | 172 ms |
| All alerts, first page | 8.6 s | 139 ms |
| List of dependencies | 187 ms | 79 ms |
| Finding the alerts that wait, also done by the worker | not measured | 76 ms |

The connections of the product turn off the just-in-time compilation of PostgreSQL. With it, this query takes seconds
even in a small database. Up to 0.8.0 the worker, and the API without the role `invoker_tenant`, did not turn it off.
With it on, the list of 2 alerts takes 4.3 s, and 37 ms now. `.cargo/config.toml` sets the same for the tests, so
`no_connection_compiles_queries` in `apps/worker/tests/tenants.rs` turns it on to see that the product turns it off.

### Release 0.9.0 (measured 2026-12-29)

1,000 simulated hosts and a real agent for 200 seconds on 4 cores, 800,000 packages, 3 service checks on every host;
release build, best of 3 for pages.

| What | Result |
|---|---|
| Heartbeat | 48 ms, 95 % within 53 ms, slowest 57 ms; no error |
| Storing an inventory | 49 ms, 95 % within 56 ms, slowest 130 ms; no error in 1,000 |
| Storing a report with metrics | 19 ms, 95 % within 29 ms, slowest 41 ms; no error in 3,330 |
| Processor time of the API server | 25 s, with enrollment |
| Packages | 0.40 s |
| 100 other reads of the dashboard, except those below | below 40 ms |

Results of service checks were slow at times: PostgreSQL expected a handful of results and, depending on its statistics,
read all of them again for each host. They are now always looked up by key.

| What | Before, with the bad plan | Now, 3,000 results | Now, 99,000 results |
|---|---|---|---|
| Failing results | 465 ms | 14 ms | 265 ms |
| List of service checks | 65 ms | 8 ms | 228 ms |
| Overview | 198 ms | 42 ms | 163 ms |

### Release 0.10.0 (measured 2026-12-29)

1,000 simulated hosts for 150 seconds on 4 cores, 800,000 packages, 1,058 open problems; release build, best of 3 for pages.
The hosts ran on the same machine as the server.

| What | Result |
|---|---|
| Heartbeat | 46 ms, 95 % within 52 ms, slowest 223 ms; no error in 2,498 |
| Storing an inventory | 48 ms, 95 % within 53 ms, slowest 77 ms; no error in 1,000 |
| Storing a report with metrics | 16 ms, 95 % within 25 ms, slowest 56 ms; no error in 2,498 |
| How to fix, for one problem | 3 to 6 ms |
| Overview | 34 ms, 49 ms while the hosts report |
| Alerts, hosts, availability, runbooks | below 30 ms |
| Packages | 0.18 s, 0.83 s while all hosts report |

### Release 0.11.0 (measured 2027-01-02)

1,000 simulated hosts for 150 seconds on 4 cores, 800,000 packages; release build, PostgreSQL with `fsync = off`, best of 3
for pages. The hosts ran on the same machine as the server.

| What | Result |
|---|---|
| Heartbeat | 50 ms, 95 % within 56 ms, slowest 63 ms; no error in 2,498 |
| Storing an inventory | 53 ms, 95 % within 58 ms, slowest 81 ms; no error in 1,000 |
| Storing a report with metrics | 27 ms, 95 % within 48 ms, slowest 163 ms; no error in 2,498 |
| Overview | 58 ms, 67 ms while the hosts report |
| Hosts with an identity problem | 29 ms, 35 ms while the hosts report |
| Hosts, alerts, state of alerting, availability, runbooks | below 30 ms |
| Packages | 0.42 s, 0.59 s while all hosts report |
| API server, with enrollment | 29 s of processor time, 92 MB of memory |

### A whole fleet goes down (measured 2027-01-02)

All simulated hosts stopped at the same moment, so each of them is one `host.offline` and one email. Release build of the
worker, one worker, one email channel, Postfix on the same machine (4 vCPU, 15 GiB RAM, `fsync = off`), heartbeat every 15
seconds, `offline_after_secs = 45`, `offline_alert_minutes = 1`.

| Hosts | Alerts | Emails in the mailbox | First alert to last email | Worker CPU | Worker memory | Database connections, all |
|---|---|---|---|---|---|---|
| 100 | 100 | 100 | 61 s | 0.2 s | 20 MiB | 38 |
| 500 | 500 | 500 | 72 s | 0.6 s | 25 MiB | 39 |
| 1,000 | 1,000 | 1,000 | 98 s | 1.1 s | 28 MiB | 39 |

Two scans, a minute apart, find them, because hosts do not report at the same second. That is most of the time. Messages
go out in batches of 50 every five seconds, about 10 a second. A mail server on the internet takes longer for each: with
one second for each message, 1,000 would take about 18 minutes. For such a case put what the hosts are reached through under
[dependencies](alert-dependencies.md), so that one outage is one message.

## Not measured yet

- Assessment of 5,000 hosts in one run (disk, see above).
- API servers and PostgreSQL on separate machines, which several API servers are for.
- Patch rollout of many hosts at once.
- Dashboard pages other than the overview while the fleet is under load.

## Running the test

Use a throwaway database and server only; every simulated agent becomes a host.

```sh
cargo build --release -p invoker-api-server -p invoker-worker -p invoker-loadgen
# env file with INVOKER_DATABASE__URL pointing at a database named *load*,
# agent channel enabled on 127.0.0.1:28443, see the variables in the script
LOAD_ENV=/tmp/load/env.sh BIN=target/release \
  deploy/scripts/load-test.sh burst 5000 600 60 3600

# With a real catalogue and real packages: copy the CVE data from another test
# database and report a package list exported from a real host.
LOAD_INTEL_FROM=invoker_test ASSESS_WAIT_SECS=3600 \
  LOADGEN_ARGS="--packages-from ubuntu-24.04-packages.json --os ubuntu:24.04" \
  deploy/scripts/load-test.sh assess 1000 120 60 3600
```

The script drops and recreates the database named in `LOAD_DB` (it refuses a
name without `load`), starts the API and worker, creates an enrollment token,
runs `invoker-loadgen` and writes `result-NAME.json`, CPU seconds and database
size into `LOAD_DIR`. `invoker-loadgen --help` lists the knobs (agents,
intervals, package count, change ratio).
