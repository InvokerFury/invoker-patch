# Host metrics

Agents of version 0.7 and later measure the resource use of their host. The
dashboard shows it under *Monitoring → Resource usage* and on the *Metrics* tab of a
host. The permission is `metrics.read`; users limited to host groups see only
their hosts.

## What is measured

| Figure | Source | Notes |
|---|---|---|
| CPU | `/proc/stat` | Percent of all processor time between two samples. "Used" leaves out idle time and waiting for disks. Time taken by the hypervisor counts as used |
| Load | `/proc/loadavg` | |
| Memory | `/proc/meminfo` | Used = total minus available, so the page cache does not count |
| Pressure | `/proc/pressure` | Needs a kernel with PSI. RHEL and its rebuilds need the boot option `psi=1` |
| Disks | `/proc/diskstats` | Whole disks. LVM, RAID and loop devices are left out, because they repeat the same requests |
| Filesystems | `statvfs` | Percent as `df` shows it: space reserved for root counts as used. Local filesystems only: a network filesystem can hang the agent, and one that is read-only cannot fill up |
| Network | `/proc/net/dev` | Without loopback and container ends. Totals of a host count physical interfaces, or all when it has none |
| TCP | `/proc/net/snmp` | Open connections, and the share of segments sent again |
| Processes | `/proc/<pid>` | The 8 that use the most CPU and the 8 that use the most memory, at most 20 in all, by name. Arguments are never read: they can hold passwords. Only the newest list is kept |

| Kernel | `/proc/stat`, `/proc/loadavg`, `/proc/sys/fs/file-nr` | Processes and threads, open files and their limits; context switches, interrupts and new processes per second. Agents from 0.8 on, like the four rows below |
| Start | `btime`, `boot_id` | Since when the host runs |
| Clock | the time in the agent's request | Difference to the clock of the Invoker server, whole seconds. Good to about 1 second |
| Users | `/run/systemd/sessions` | Open sessions of users. Not available without systemd-logind |
| Accounts | SHA-256 of `/etc/passwd` | Only to notice a change. The content is never sent |

Containers have [figures of their own](docker.md#cpu-and-memory). Not measured yet: SMART, disk temperature. Cores have no history of their own.

### History of one device

Choose the name of a filesystem, disk or network card on the *Metrics* tab of a host to see it over 1 hour to 90 days:

| Device | Charts |
|---|---|
| Filesystem | Space used, inodes used |
| Disk | Time busy, read and written, time per request |
| Network card | Received and sent, use of its speed where the driver knows it, errors per second |

The server keeps means and the highest sample for 5 minutes and for each hour, as long as the
metrics of the host ([retention](retention.md)). It uses what agents from 0.7 on already send, so
only the server needs the new version. The history starts with that upgrade. A host
keeps figures of at most 256 devices in one hour, and none of a device with a name longer than 1,024 bytes. API: `GET /api/v1/hosts/{id}/devices/history?kind=&name=&range=`
with `metrics.read`.

What the kernel does not offer is shown as not available, never as 0.

## States

| State | Meaning |
|---|---|
| Critical | CPU, memory or the fullest filesystem is at least 90 % used |
| Warning | at least 80 % |
| Normal | below that |
| No recent data | no sample for `agent.offline_after_secs` (5 minutes by default), or for three intervals if that is longer |
| Not reporting | never sent a sample: an older agent, or metrics are off |

The CPU figure for the state is the mean of the last 15 minutes. These limits are
fixed; those of the alerts can be set.

## Alerts

| Kind | When | Ends |
|---|---|---|
| `host.cpu_high` (medium) | the mean of 15 minutes is at least 90 % | below 85 % |
| `host.load_high` (medium) | the mean load of 15 minutes is at least 2 for each processor core | below 1.8 |
| `host.memory_high` (high) | the mean of 15 minutes is at least 90 % | below 85 % |
| `host.swap_high` (medium) | the mean use of swap in 15 minutes is at least 80 % | below 75 % |
| `host.disk_full` (high) | a filesystem is at least 90 % used | below 85 % |
| `host.disk_filling` (medium) | a filesystem is expected to be full within 7 days | expected later than 10.5 days, or no longer expected |

These look at the newest sample, one scan a minute:

| Kind | When | Ends |
|---|---|---|
| `host.limit_near` (high) | processes with their threads, or open files, are at 80 % of what the kernel allows for 5 minutes | below 75 % for 5 minutes |
| `host.inodes_low` (high) | a filesystem has used 90 % of its inodes (`disk_alert_percent`) | below 85 % |
| `host.disk_slow` (medium) | a request to a disk takes 50 ms or more for 15 minutes, or none comes to an end | below 40 ms for 5 minutes |
| `host.disk_read_only` (high) | a filesystem is read-only, and its line in `/etc/fstab` does not ask for that | writable again |
| `host.interface_down` (medium) | a network card that was up in the last 7 days has no link in two samples, or is gone | up again, or after the 7 days |
| `host.interface_busy` (medium) | a network card uses 90 % of its speed in one direction for 15 minutes. Only where the driver knows the speed; most virtual machines do not | below 85 % for 5 minutes |
| `host.interface_errors` (medium) | 2 or more errors a second on a network card for 15 minutes. Dropped packets do not count | below 1.6 for 5 minutes |
| `host.clock_off` (medium) | the clock differs by 30 seconds or more for 5 minutes. From 5 minutes on, the server refuses the agent and the host becomes offline | below 15 seconds for 5 minutes |

And these are told once, without an end, and at most one of a kind every 10 minutes for each host; a change in between is told when they are over:

| Kind | When |
|---|---|
| `host.rebooted` | the host was started again. Medium, or info when Invoker patched it in the last hour |
| `host.accounts_changed` | `/etc/passwd` is not the same as in the sample before. Medium, or info around patching, because packages bring accounts |
| `host.system_changed` (info) | the name or the version of the operating system changed |

Cards without a device (bridges, bonds, containers) raise no alert. Name others in `ignored_interfaces`. After a gap in
the samples the 5 and 15 minutes start again.

`host.offline` (high) is about the host itself: it has not been heard of for 5 minutes. It ends with the next
heartbeat. After the Invoker server was away the count starts again, so its restart or upgrade does not report
every host as offline.

There is one alert for each host, or for each filesystem. It ends 5 points below
the limit, so a value that moves around the limit does not alert again and again.
While a host is silent, or has measured for less than 10 minutes, its open alerts
stay as they are. A filesystem that is over its limit does not get a new
`host.disk_filling` on top, and a date that becomes uncertain does not end one.
Open alerts show the present figures; a changed figure sends no new message.

- With more than 7 minutes between samples the mean covers two intervals instead
  of 15 minutes.
- A filesystem that is no longer in the samples ends its alert after 30 minutes,
  with the title *is no longer reported*. It was unmounted, or the kernel made it
  read-only after a disk error.
- A host has at most 10 open alerts of a kind.

Rules without a choice of event kinds send these alerts too.

## Compared with Zabbix

What the Linux template of Zabbix 7.0 watches, and where it is here:

| Zabbix watches | Here |
|---|---|
| Agent available, host reachable | `host.offline`, *Availability (SLA)* |
| CPU use, times by kind, load per core | charts, `host.cpu_high`, `host.load_high` |
| Memory, swap | charts, `host.memory_high`, `host.swap_high` |
| Space and inodes of filesystems, read-only | *Filesystems*, `host.disk_full`, `host.inodes_low`, `host.disk_read_only`, and a forecast |
| Disk traffic, use, queue, waiting time | *Disks*, `host.disk_slow` |
| Network traffic, errors, drops, speed, link | *Network interfaces*, `host.interface_*` |
| Processes, open files, context switches, interrupts | charts, `host.limit_near` |
| Uptime, reboot, clock, logged-in users | tiles, `host.rebooted`, `host.clock_off` |
| `/etc/passwd`, name and system changed | `host.accounts_changed`, `host.system_changed` |
| Packages changed | *Changes* of the host, with every package by name |
| A text in a log file | [*Service checks*](service-checks.md#log-files) |
| systemd services, ports, processes, web pages, certificates | *Service checks*, *Websites & domains*, `host.service_failed` |
| Network devices over SNMP | *Network devices* |
| Dependencies between alerts | [*Notifications > Dependencies*](alert-dependencies.md) |
| History of each filesystem, disk and network card | choose its name on the *Metrics* tab of a host |

Not here: a history for each core; an alert when a card changes to a lower speed;
own scripts as a measurement, which is left out on purpose because Invoker never runs free-form commands on a host.

## When a filesystem will be full

The worker notes the use of every filesystem at the end of each day (UTC) and
calculates the forecast every hour. It is plain statistics, no AI:

- The mean change per day over the last 30 days at most gives the expected date.
- How much the days differ gives the interval: with 80 % certainty the
  filesystem is full between the two dates shown.

| Shown | Meaning |
|---|---|
| A date | the growth is larger than what chance explains |
| Full now | nothing is left |
| Not within 90 days | it does not grow, or there is room for longer |
| Use varies too much to say | it may fill up, but its days differ too much for a date. Common with backups that come and go, or after one large copy or clean-up |
| Needs 8 full days of history | a new host or filesystem |

The forecast assumes that the coming days are like the past ones. It does not know
about a planned migration, or a job that runs once a month. Inodes, memory and
processors have no forecast.

## Settings

The limits of the alerts can be changed in *Notifications > Alert limits*, for all hosts or for a host group. This needs
`notifications.write` and applies within a minute. What is set there wins over the values below, which are the defaults
of the server. For a host in several groups, the limit that alerts first applies. See
[ADR-0025](../architecture/adr/0025-alert-limits.md).

```toml
[agent]
metrics_interval_secs = 60    # 0 = off, otherwise 15 to 3600

[notifications]
cpu_alert_percent = 90        # 50 to 100, 0 = off
memory_alert_percent = 90
disk_alert_percent = 90
disk_full_alert_days = 7      # at most 60, 0 = off
load_alert_per_core = 2.0     # 0.5 to 100, 0 = off
swap_alert_percent = 80       # 50 to 100, 0 = off
kernel_limit_alert_percent = 80
interface_alert_percent = 90
interface_errors_alert = 2.0  # per second, 0 = off
ignored_interfaces = []       # names, * only at the end
disk_latency_alert_ms = 50    # at most 1000000, 0 = off
clock_alert_secs = 30         # 5 to 240, 0 = off
offline_alert_minutes = 5     # at most 1440, 0 = off

[retention]
metrics_days = 14             # every sample; at least 2, 0 = keep
metrics_hourly_days = 180     # hourly figures; 0 = keep. Filesystems by day the same, but at least 31
```

Agents take over a new interval with their next heartbeat. Charts up to 24 hours
are drawn from samples, longer ones from the hourly figures.

## When something is missing

- **A gap in a chart**: the host was off, or away for so long that the agent
  dropped its oldest samples. It keeps 120, which is two hours at the default.
- **"server skipped metric samples" in the agent's log**: the samples were
  already stored, or their time is more than a day old or five minutes ahead.
  Check the clock of the host.
- **429 answers and `invoker_metrics_backpressure_total` rising**: the database
  is too slow for the number of hosts. Raise the interval first. See
  [capacity](capacity.md#host-metrics-measured-2026-12-26).

API: `GET /api/v1/hosts/{id}/metrics`, `/api/v1/hosts/{id}/forecasts`,
`/api/v1/aiops/overview`, `/api/v1/aiops/hosts`, `/api/v1/aiops/metrics` and
`/api/v1/aiops/forecasts`.
