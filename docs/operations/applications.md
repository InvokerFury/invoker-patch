# Applications

An application gives a name to the servers, websites and domains that belong together. *Monitoring > Applications* shows
each of them with the state of its parts, the IP addresses of its servers and the uptime of the current month.

## Add one

1. Open *Monitoring > Applications* and click **Add application**.
2. Give it a name, and choose its servers and its websites, ports, certificates and domains. One of them is enough.
3. Click **Save**.

A server or website can belong to several applications. Deleting an application only removes the grouping: its servers,
websites and their history stay. A host that is revoked no longer shows, but stays part of the months in which it was
measured.

## What it shows

| State | When |
|---|---|
| All up | Every server is heard of, every check works, and there is no open alert |
| Needs a look | An open monitoring alert about a part, or a check without an answer |
| Not all up | A server is offline or a check fails |
| Not checked | It has only paused checks, so nothing is known |

- IP addresses are those the agent reports, IPv4 first. Addresses that work on one link only (`fe80::`) are left out.
- The servers table on the dashboard and on *Resource usage* can be filtered by application.
- *Availability (SLA) > Applications* compares each application with the target; click one for its parts. The uptime is
  that of all parts together, the *lowest part* is the one that did worst. Certificates and domains have an expiry date
  and no uptime. See [availability](availability.md).

## Who may see and change them

Reading needs `metrics.read`, changing them `hosts.write`, like host groups. Every change is in the audit log. An
application gives nobody access to a host. Users limited to host groups see no applications, because they name hosts
that such a user must not know of.

A customer has at most 200 applications, with 500 servers and 500 checks each.

## API

- `GET`, `POST /api/v1/applications`; `PUT`, `DELETE /api/v1/applications/{id}` with `name`, `description`, `agent_ids`
  and `check_ids`.
- `GET /api/v1/aiops/hosts?application_id=...`: its servers with their load.
- `GET /api/v1/availability/applications?from=...&to=...&target=99.9`: uptime of each application.
