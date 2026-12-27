# Service checks

A service check says what must work on which hosts. Each host checks itself with
every heartbeat (every 60 seconds by default), and an alert is raised when a check
fails twice in a row. Find them under *Infrastructure → Service checks*, and on the
*Services* tab of a host. Agents of version 0.7 and later run them.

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

A web page or certificate check can name a host, for servers with several sites. The
name is only part of the request: the connection always goes to the host itself.
HTTPS does not look at who issued the certificate, only the certificate check looks
at its end.

Choose a host group, an environment, both or neither. A new host gets the checks
that apply to it with its first heartbeats. A customer can have 100 checks.

## States

| State | Meaning |
|---|---|
| Working, Failing | the last result |
| No result yet | the host got the check a moment ago, or the check was changed |
| Host is silent | no result for `agent.offline_after_secs` (5 minutes by default), or for three intervals if that is longer |
| Agent too old | the agent is older than 0.7 and does not run checks |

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

More fields of a check: `severity` (`high`), `group_id`, `environment`, `enabled`.
