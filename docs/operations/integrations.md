# Integrations (optional)

Invoker Patch works on its own. Integrations only **read** from tools you
already run and show their context next to the hosts Invoker Patch
manages. Nothing is ever written to the external system, and a broken or
slow integration never blocks inventory, assessment or patching.

| Integration | What it adds |
|---|---|
| Zabbix | Host availability and active problems (triggers in the problem state) |
| Wazuh | Wazuh agent status and recent security alerts |
| Grafana | See [metrics.md](metrics.md): Prometheus metrics and an example dashboard |

Configure integrations in the dashboard under **Platform > Integrations** or
with the API (`/api/v1/integrations`). Reading the configuration needs
`settings.read`; creating, changing, testing, syncing and linking need
`integrations.write` (administrators only by default). A host's external
context needs `hosts.read`. Every change is in the audit log, never with the
credential.

## Dashboard

**Integrations** in the sidebar lists every connection with its last poll, status and error. Administrators
(`integrations.write`) can add, edit, test, sync now and delete. **Hosts** on a row shows the external hosts
from the last poll and how each is linked: automatic (host name or unique IP), manual, or excluded ("Not
ours"). A manual link or exclusion survives later polls; "Automatic" hands the host back to correlation.

On a host page, **Monitoring & security** shows the linked external hosts and their open Zabbix problems and
recent Wazuh alerts. Credentials are never shown again after they are saved; leave the field empty to keep
the stored value.

## Credentials

Credentials (the Zabbix API token, the Wazuh passwords) are write-only. They are encrypted with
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

The dashboard no longer offers new Zabbix connections, because Invoker watches hosts itself. An existing one keeps
working and can be changed or deleted under *Integrations*; a new one can be made through the API only.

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

## Wazuh

Requirements: Wazuh 4.x. Invoker Patch complements Wazuh; it does not replace it.

1. Create a read-only Wazuh API user (a role allowing `agent:read`).
2. Optionally, for alerts, create a Wazuh indexer user that can read the
   alerts indices (`wazuh-alerts-4.x-*`).
3. Add a Wazuh integration:

| Setting | Meaning |
|---|---|
| `api_url` | Wazuh server API, e.g. `https://wazuh.example.com:55000` |
| `api_username` | API user |
| `indexer_url` | Wazuh indexer, e.g. `https://wazuh.example.com:9200`. Leave empty to import agents only |
| `indexer_username` | Indexer user (required with `indexer_url`) |
| `alerts_index` | Index pattern, default `wazuh-alerts-4.x-*` |
| `min_rule_level` | Lowest rule level imported, default 7 |
| `initial_lookback_hours` | How far back the first poll reads alerts, default 24 |
| `poll_interval_secs` | 60-86400, default 300 |
| `ca_pem` | Optional private CA certificate (Wazuh installs its own CA by default; paste `root-ca.pem`) |

The credential is a small JSON document:
`{"api_password": "...", "indexer_password": "..."}` (the indexer password
only when `indexer_url` is set).

The worker reads:

- **Agents**: a token from `POST /security/user/authenticate?raw=true`
  (HTTP basic), then `GET /agents` page by page (up to 50,000). The manager
  (agent `000`) is skipped. Agent status maps to availability:
  `active` → available, `disconnected` → unavailable, otherwise unknown.
  Agents are linked to hosts by name or IP like any external host.
- **Alerts**: `POST <indexer>/<alerts_index>/_search` for alerts with
  `rule.level` at or above `min_rule_level`, oldest first, from the last
  alert seen (up to 10,000 per poll; the rest follow on the next poll).
  Levels map to 13+ → critical, 10-12 → high, 7-9 → medium, 4-6 → low,
  lower → info. Each alert keeps its rule id, description, groups, MITRE
  technique ids and log location.

Alerts are point-in-time events: they are shown in the host's history but
are never counted as open problems, and they are deleted after
`retention.integration_events_days`.

The same alerts are also stored as [security events](security-events.md), with
their addresses, user and original, where they can be searched. An alert that is
older than seven days when it is read is left out there.
