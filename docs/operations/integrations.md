# Integrations (optional)

Invoker Patch works on its own. Integrations only **read** from tools you
already run and show their context next to the hosts Invoker Patch
manages. Nothing is ever written to the external system, and a broken or
slow integration never blocks inventory, assessment or patching.

| Integration | What it adds |
|---|---|
| Zabbix | Host availability and active problems (triggers in the problem state) |
| Grafana | See [metrics.md](metrics.md): Prometheus metrics and an example dashboard |

Configure integrations in the dashboard under **Settings → Integrations** or
with the API (`/api/v1/integrations`). Reading the configuration needs
`settings.read`; creating, changing, testing, syncing and linking need
`integrations.write` (administrators only by default). A host's external
context needs `hosts.read`. Every change is in the audit log, never with the
credential.

## Credentials

Credentials (the Zabbix API token) are write-only. They are encrypted with
the secrets master key (`[secrets]`, see [deployment](../deployment/README.md))
bound to the integration's id, and the API only ever returns a masked hint
such as `••••5f33`. `invoker-api rotate-secrets` re-encrypts them together
with the notification credentials.

Give the integration a read-only account in the external tool.

## Transport

- `https` is required; plain `http` is accepted only to `localhost`.
- Certificates are always verified. For a server with a private CA, paste
  the CA certificate (PEM) into the integration's **CA certificate** field.
  There is no option to skip verification.
- Redirects are not followed, responses are capped at 32 MiB and each call
  times out after 60 seconds.
- External text (host names, problem titles) is stored and shown as plain
  text, cut to fixed lengths. It is never interpreted.

## Polling

The worker polls each enabled integration at its `poll_interval_secs`
(default 300). Each poll replaces the list of external hosts (hosts no
longer in the external system are removed), links new hosts to agents and
imports events. A failed poll keeps everything stored, records the error on
the integration and retries after 1, 2, 4 ... minutes up to the poll
interval. **Sync now** in the dashboard (or `POST /api/v1/integrations/{id}/sync`)
polls right away; **Test** polls once without saving anything.

Metric: `invoker_integration_polls_total{kind,result}`.

## Host correlation

External hosts are linked to enrolled agents automatically:

1. **Host name**: the external technical or visible name equals the agent's
   host name, or its short form before the first dot (case-insensitive), and
   only one agent matches.
2. **IP address**: one of the external host's IPs is reported by exactly
   one agent.

Ambiguous matches are left unlinked; nothing is guessed. Each agent links to
at most one external host per integration.

Operators can override per external host: link it to a chosen host
(**manual**), mark it as not ours (**excluded**, never linked automatically),
or hand it back to automatic correlation. Linking an agent manually frees
it from any other external host, which becomes excluded.

## Zabbix

Requirements: Zabbix 5.4 or later (API tokens). Tested against the 7.0 API.

1. In Zabbix, create a user with read access to the host groups you want
   (a user role with API access limited to `host.get` and `trigger.get` is
   enough), then create an API token for it under *Users → API tokens*.
2. In Invoker Patch, add a Zabbix integration:

| Setting | Meaning |
|---|---|
| `url` | Frontend URL, e.g. `https://zabbix.example.com/zabbix`, or the full `.../api_jsonrpc.php` |
| `min_severity` | Lowest trigger severity imported: 0 not classified, 1 information, 2 warning (default), 3 average, 4 high, 5 disaster |
| `host_group_ids` | Only these host groups (empty = everything the token can read) |
| `poll_interval_secs` | 60-86400, default 300 |
| `ca_pem` | Optional private CA certificate |

The token is sent in the `Authorization: Bearer` header. The worker reads:

- `host.get`: technical and visible name, interface IPs, availability
  (any interface available = available; all unavailable = unavailable;
  otherwise unknown) and whether monitoring is disabled.
- `trigger.get`: monitored triggers in the problem state at or above
  `min_severity`, skipping dependent triggers. Each problem occurrence (its
  last event) is one event per host. Severities map to
  disaster → critical, high → high, average → medium, warning → low,
  information and not classified → info.

Because Zabbix returns every open problem, a stored problem that is no
longer returned is marked resolved. Resolved events are deleted after
`retention.integration_events_days` (default 90).
