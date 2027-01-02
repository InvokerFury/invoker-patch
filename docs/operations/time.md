# Time zone, format and time servers

*Settings > Time* needs `settings.write` and belongs to the whole installation. In the API:
`GET` and `PUT /api/v1/time-settings`. The audit log records `time_settings.update`.

## Time zone and format

The start value is `Asia/Jakarta`, `2026-12-28 14:30`. The setting counts for everyone, whatever the browser uses.

| In the chosen time zone | Always UTC |
|---|---|
| Every time in the dashboard, and what you enter in the audit log filter, in reports and for a single maintenance period | The API, and CSV files |
| Alerts in every channel, emailed reports, PDF reports | Days that are counted: availability, compliance history, filesystem history. The dashboard marks them with *UTC* |
| The start value for new report schedules, patch schedules, and maintenance that repeats every week | The audit feed to a SIEM, and the database |

A change shows at once for the person who makes it, for others when they load the page again, and in alerts within
15 seconds. Alerts that were already raised keep their text. Schedules and maintenance windows that exist keep the time
zone that they were made with.

After a time you see `WIB`, `WITA`, `WIT` or `UTC`, and for other zones their name, because short names such as `IST` are
not unique.

Hosts are not touched: an agent uses the clock and the time zone of its own system.

## Time servers (NTP)

The worker compares the clock of its machine with time servers, every 5 minutes unless you choose another interval:

- **The time servers (NTP) of the system**: those in the settings of chrony, ntpd or systemd-timesyncd.
- **My own time servers (NTP)**: up to 4 names or addresses, such as `id.pool.ntp.org` or `10.0.0.1`. A port can follow:
  `ntp.example.com:1123`.
- **Nothing**.

The page shows the difference for each server. The middle one counts, so with three servers one wrong server does no
harm. From 10 seconds on, measured twice, the alert `server.clock_off` is raised. It ends below 5 seconds.

**Invoker compares and warns. It does not set the clock**, because that needs root, and two programs that set one clock
disturb each other. To change the servers that set it, edit the file of the service that the server has, and restart it:

| Service | File | Line |
|---|---|---|
| chrony | `/etc/chrony.conf` (Red Hat family), `/etc/chrony/chrony.conf` (Debian, Ubuntu) | `server 10.0.0.1 iburst` |
| systemd-timesyncd | `/etc/systemd/timesyncd.conf` | `NTP=10.0.0.1` |

Notes:

- The questions go out on UDP port 123, never through the [outbound proxy](proxy.md). Without an answer the page says
  *Not known* and why. That raises no alert.
- In a container the worker cannot read the settings of the system. Enter your own servers; the clock is the same.
- With [several servers](../deployment/several-servers.md), each machine with a worker has its own line. The clock of a
  machine with only the API or the database is not compared.
