# Service checks

A service check says what must work on which hosts. Each host checks itself with
every heartbeat (every 60 seconds by default), and an alert is raised when a check
fails twice in a row. Find them under *Monitoring → Service checks*, and on the
*Services* tab of a host. Agents of version 0.7 and later run them; a check of a log
file needs version 0.9 or later.

Without a check, only services that systemd reports as *failed* raise an alert
(`host.service_failed`). A service that somebody stopped, or that hangs, does not.

## What can be checked

| Check | Works when |
|---|---|
| Service | systemd reports it as active |
| Process | a process with this name runs, as `ps -e` shows it. The kernel keeps 15 characters. Not possible where `/proc` is mounted with `hidepid`: the check then fails and says so; use a service or port check |
| TCP port | a program accepts a connection on the port |
| Web page | a GET request to a port of the host answers with the status you set, or with 200 to 399. Redirects are not followed |
| TLS certificate | the certificate on the port lasts longer than the number of days you set |
| Log file | the text you set was not written into the file during the last minutes, 15 by default |

A web page or certificate check can name a host, for servers with several sites. The
name is only part of the request: the connection always goes to the host itself.
HTTPS does not look at who issued the certificate, only the certificate check looks
at its end.

Choose a host group, an environment, both or neither. A new host gets the checks
that apply to it with its first heartbeats. A customer can have 100 checks.

## Log files

The check fails when a line with the text is written, for example `Out of memory` in
`/var/log/messages`, and works again when it was not found for the number of minutes
you set (5 to 1440). The alert names the check and when the text was last found.

- The text is plain text of 3 to 200 characters, not a pattern. Whether upper and
  lower case are the same can be chosen for the letters A to Z.
- Only what is written after the host got the check counts. After a restart the agent
  goes on where it was, so what was written in between counts too.
- If heartbeats are set further apart than the minutes, a find lasts for two of them, so
  that the alert is raised.
- Rotated files are followed: the rest of the old file is read when it is still in the
  same directory, is not compressed and its name starts with the old name, as
  `messages-20261228` and `app.log.1`. A file that is emptied in place (`copytruncate`)
  is read from its start. If it is longer than before by the next look, what was written
  in its first part is missed.
- A file that does not exist fails the check, so that a wrong path is noticed.
- One run reads 16 MB of new text at most. If a file grows faster, the oldest part is
  skipped, and the result says so.

**Which files.** The agent opens only regular files in `/var/log`, also when the path is
a link. To allow more, add the directory on the host, which the server cannot do, and
restart the agent:

```toml
# /etc/invoker-agent/agent.toml
log_dirs = ["/var/log", "/opt/shop/logs"]
```

An empty list turns these checks off on the host. Never add a directory with
passwords or keys: lines are not sent, but whoever may create checks can learn whether
a text they already guess is written there.

## States

| State | Meaning |
|---|---|
| Working, Failing | the last result |
| No result yet | the host got the check a moment ago, or the check was changed |
| Host is silent | no result for `agent.offline_after_secs` (3 minutes by default), or for three intervals if that is longer |
| Agent too old | this version of the agent does not know the check. No alert is raised for it |

## Alerts

`host.check_failed` has the severity of the check. There is one for each check and
host. A failing check is tried again after 2 seconds, and two heartbeats in a row
have to fail, so that a restart does not send one. From a stop to the alert it
takes up to about three minutes.

- The alert ends when the check works, is deleted or turned off, or no longer
  covers the host.
- While a host is silent its open alerts stay, and no new ones come.
- An open alert follows changes of the check. Another severity sends it again.
- A service that has its own check raises no `host.service_failed` as well. One that
  was already open stays until the service is no longer failed.

Nothing is restarted. That needs a request and an approval, see
[service restarts](service-restarts.md).

## Not covered

- Messages that are only in the systemd journal. Debian 12 and later write no
  `/var/log/syslog` unless `rsyslog` is installed.
- Log files with the date in their name, unless a link with a fixed name points to
  the newest one.

- Other computers and addresses: the agent only looks at its own host. The server
  checks those, see [external checks](external-checks.md).
- Mail and database servers that start TLS inside their own protocol (STARTTLS).
- How long a service was down in the past, and which service needs which other.

## Permissions and API

`metrics.read` shows checks and results; users limited to host groups see those of
their hosts. `hosts.write` creates, changes and deletes them, which the audit log
records (`service_check.create`, `service_check.update`, `service_check.delete`).

```
GET    /api/v1/aiops/checks
POST   /api/v1/aiops/checks          {"name": "Web server", "probe": {"kind": "service", "name": "nginx"}}
PUT    /api/v1/aiops/checks/{id}
DELETE /api/v1/aiops/checks/{id}
GET    /api/v1/aiops/checks/results  ?state=failing&agent_id=…&check_id=…&search=…
```

| `kind` | Fields |
|---|---|
| `service`, `process` | `name` |
| `port` | `port` |
| `http` | `port`, `path`; optional `tls`, `host`, `status` |
| `certificate` | `port`, `days`; optional `host` |
| `log` | `path`, `text`; optional `ignore_case` (`false`), `minutes` (`15`) |

More fields of a check: `severity` (`high`), `group_id`, `environment`, `enabled`.
