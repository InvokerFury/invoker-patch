# Alert dependencies

When a switch fails, the servers behind it are silent too. *Notifications > Dependencies* tells Invoker what is reached
through what, so you get one message about the switch, not one for everything behind it.

## Set one up

1. Click *Add dependency* and choose what is **in front**: a network device, a host, or a website or port.
2. Choose what is **reached through it**: hosts, host groups, websites, ports and other network devices.
3. Make sure that an [alert rule](notifications.md#alert-rules) covers the alert about what is in front. Otherwise
   nobody hears of the outage. The same happens while that rule is muted.

Each thing in front has one dependency; change it to add more. Dependencies can follow each other: core switch, access
switch, server, website. Nothing can be behind itself.

Leave out what has a second way. One thing in front that is down is enough for messages to wait.

## What happens

| The thing in front | Message about something behind it |
|---|---|
| Is down | Waits until it is back |
| Has not been checked since the alert | Waits until it answers, 15 minutes at most |
| Came back | Waits 5 more minutes, so that the rest can come back too. A website, port or device that was not checked since waits for its next check, one hour at most |
| Works, or is no longer watched | Is sent |

Only messages that something cannot be reached wait: a silent host (`host.offline`), a website or port that fails
(`external.unavailable`) and a network device that does not answer (`network.device_down`). Everything else is sent at any time.

What was sent before the thing in front failed is not explained by it: it stays a problem of its own, and escalation goes on.

In a chain, a thing in the middle may be silent without an alert of its own, for example because it is no longer read.
Messages behind it still wait for the outage further in front.

The alerts themselves are always recorded. In the list they are marked *Open, message waits*, and their details name what is in
front. While the outage in front is known, the dashboard lists only that one as a problem. What ends while it waits is not sent, and
neither is its end. Escalation starts when the message is sent. The uptime in the [SLA report](availability.md) counts
as always.

A website counts as down also when it answers with the wrong status. Put a port in front, not a website, if other things only
need the machine.

A host is reported as silent after `notifications.offline_alert_minutes` (3). With more than 15 minutes there, or with 0,
a host in front is noticed too late, or never, to hold anything back. The same goes for a
network device, website or port that is checked less often than every 10 minutes.

A host group that a dependency names cannot be deleted.

## API and permissions

| Request | Permission |
|---|---|
| `GET /api/v1/alert-dependencies` | `notifications.read` |
| `POST /api/v1/alert-dependencies`, `PUT`, `DELETE .../{id}` | `notifications.write` |

```json
{"front": {"kind": "device", "id": "..."}, "agent_ids": ["..."], "group_ids": [], "check_ids": [], "device_ids": []}
```

`kind` is `device`, `host` or `check` (a website or port). There can be 200 dependencies, with 500 things of each kind.
Each change is audited (`alert_dependency.create`, `.update`, `.delete`). `GET /api/v1/alerts?held=true` lists what is
held back now, by an outage in front or by [maintenance](maintenance.md). `behind` names what is in front, also while it is
not certain yet whether that is down.
