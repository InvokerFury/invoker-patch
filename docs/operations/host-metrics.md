# Host metrics

Agents of version 0.7 and later measure the resource use of their host. The
dashboard shows it under *AIOps → Infrastructure* and on the *Metrics* tab of a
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

Not measured yet: single processes, SMART, disk temperature, containers.

What the kernel does not offer is shown as not available, never as 0.

## States

| State | Meaning |
|---|---|
| Critical | CPU, memory or the fullest filesystem is at least 90 % used |
| Warning | at least 80 % |
| Normal | below that |
| No recent data | no sample for `agent.offline_after_secs` (5 minutes by default), or for three intervals if that is longer |
| Not reporting | never sent a sample: an older agent, or metrics are off |

The CPU figure for the state is the mean of the last 15 minutes. The limits are
fixed for now and do not raise alerts yet.

## Settings

```toml
[agent]
metrics_interval_secs = 60    # 0 = off, otherwise 15 to 3600

[retention]
metrics_days = 14             # every sample; at least 2, 0 = keep
metrics_hourly_days = 180     # hourly figures; 0 = keep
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

API: `GET /api/v1/hosts/{id}/metrics`, `/api/v1/aiops/overview`,
`/api/v1/aiops/hosts` and `/api/v1/aiops/metrics`.
