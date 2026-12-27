# Service restarts

An update replaces files on disk, but a running service keeps the old ones in memory. A fixed `openssl` only protects nginx after nginx restarts. The agent finds such services. They are listed on the *Services* tab of a host as *Restart needed*, and the alert `host.services_outdated` reports them.

## Restart them from the dashboard

1. Someone with `patches.plan` opens the *Services* tab, chooses *Request restart* and picks the services.
2. A second person with `patches.approve` approves it under *Patch jobs > Service restarts*. The requester cannot, unless `patching.allow_self_approval` is on. A [policy](approvals.md) can approve restarts outside production instead, or forbid them.
3. The host collects the job when it checks in, normally within a minute, and restarts the services one after the other. Each is interrupted for a moment.
4. The result is shown per service: *Restarted* (and still running five seconds later), *Not needed*, *Refused by the host* or *Failed*. A new inventory follows and shows whether old files are still in use.

An approval is valid for one hour, or a little longer while the host still works on another job. A host that is offline longer restarts nothing when it comes back. A request nobody decides closes after 7 days. A host has one open request at a time.

## What it cannot do

There is no operation to start, stop or change a service, and no free command. The agent decides on the host:

- It restarts only services that its own check finds using replaced files at that moment.
- It never restarts services that the running system depends on: D-Bus, `systemd-*`, network and storage services, container and virtual machine runtimes, login and desktop sessions, `auditd`, and the agent itself. Reboot the host for those, or restart them on the host.
- A service that was stopped meanwhile stays stopped.

A restart can fail like any other, for example when the configuration was changed but never loaded. The service may then be down: *Failed* shows the message from systemd, and the alert `service_restart.failed` is sent.

This needs agent 0.6 or later on a host with systemd.

## API

| Call | Effect |
|---|---|
| `GET /api/v1/service-restarts?status=open&agent_id=` | Requests; `open` is waiting, queued and running |
| `POST /api/v1/service-restarts` | `{"agent_id", "services": ["nginx"], "note"}` |
| `POST .../{id}/approve`, `/reject`, `/cancel` | Decide, or withdraw until the host has collected it |

Every step is in the audit log as `service_restart.*`.
