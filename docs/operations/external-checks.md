# External checks

The server itself checks websites, TCP ports, SSL certificates and the registration
of domains. Find them under *Monitoring → Websites & domains*. No agent is needed. For
what runs inside a host, use [service checks](service-checks.md).

## What can be checked

| Check | Works when | How often |
|---|---|---|
| Website | a GET request is answered with the status you set, or with 200 to 399. Redirects are not followed. With HTTPS the certificate must be one that browsers trust | every minute to every day, 5 minutes if not set |
| TCP port | a program accepts a connection | the same |
| SSL certificate | it lasts longer than the number of days you set, is for this name, and browsers trust it | every hour to every day, 6 hours if not set |
| Domain | its registration lasts longer than the number of days you set | every 6 hours to every day, a day if not set |

For a server with a private or self-signed certificate, choose *Accept a certificate
that browsers do not trust*. Of a certificate check, the end then still counts. To
have the server trust a private issuer, add it to the certificates of its operating
system.

A customer can have 100 checks. The content of a page is not read or stored. Do not
put a password or token into the address of a website: everybody with `metrics.read`
sees it.

## States

| State | Meaning |
|---|---|
| Working, Failing | the last result |
| Unknown | the registry of a domain gives no answer or no end date. It is asked again after an hour. No alert is raised, unless a date found earlier is near |
| No result yet | the check is new or was changed |

A website or port has 15 seconds to answer. After a first failure the check is made
again within a minute.

## Alerts

After two failures in a row a check raises one alert with its severity:
`external.unavailable` for websites and ports, `external.certificate` or
`external.domain`. It ends when the check works, or is turned off or deleted. An open
alert follows changes; another severity sends it again.

A certificate or domain raises one alert when it comes near its end, not one each
day. Use *Escalate* in the alert rule to be reminded.

## Uptime

Uptime is the part of the checked time in which a website or port answered as
expected, for the last 24 hours and 30 days. The time between two
checks counts as what the first of them found, so a figure appears after the second
check. Times in which no worker ran do not count. *History* shows it with the time to answer, by hour or in steps of six hours.
The hourly figures are kept for `retention.availability_days` (800), for [availability reports](availability.md).

## From where

All checks come from the worker, so they show the view of the server. When its own
connection to the internet is down, every outside check fails.

- The first customer, who runs the installation, can check internal addresses. Other
  customers reach public addresses only, unless `customers.private_destinations` is
  on.
- With an [outbound proxy](proxy.md) the checks go through it, apart from what it
  lists as reached directly. A port check then shows whether the proxy can connect. Names of
  other customers must be known to the DNS of the server.
- Without a proxy, a domain check needs HTTPS to `data.iana.org` and to the registry,
  and port 43 for those that answer only over WHOIS.

## Domains

The end date comes from the registry over RDAP; its address is in the list of IANA.
If there is none, WHOIS is asked. Enter the domain as it was registered:
`example.co.id`, not `www.example.co.id`. Some registries, such as that of `.de`,
publish no end date. Dates in which day and month could be mixed up are not used.

## Not covered

- Content of a page, logins and steps over several pages.
- Certificates of mail and database servers that start TLS inside their own protocol
  (STARTTLS). Port 465 or 993 works.
- UDP ports, ping, and checks from several places.
- Whether a certificate was revoked.

## Permissions and API

`metrics.read` shows checks, `hosts.write` creates, changes, deletes and starts them.
The audit log records `external_check.create`, `external_check.update` and
`external_check.delete`. Users limited to host groups do not see them.

```
GET    /api/v1/aiops/external-checks
POST   /api/v1/aiops/external-checks          {"name": "Shop", "target": {"kind": "website", "url": "https://www.example.com/"}}
PUT    /api/v1/aiops/external-checks/{id}
DELETE /api/v1/aiops/external-checks/{id}
POST   /api/v1/aiops/external-checks/{id}/run
GET    /api/v1/aiops/external-checks/{id}/history  ?days=30
```

| `kind` | Fields |
|---|---|
| `website` | `url`; optional `status`, `any_certificate` |
| `port` | `host`, `port` |
| `certificate` | `host`, `port`, `days`; optional `any_certificate` |
| `domain` | `domain`, `days` |

More fields of a check: `severity` (`high`), `interval_secs`, `enabled`. The worker
counts `invoker_external_checks_total{kind,result}`.
