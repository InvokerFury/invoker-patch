# Security incidents

> The dashboard has no pages for this any more: the focus is on monitoring. The API below,
> the collection and the stored data stay. Where this page names a page or a button, use the API.

An incident holds the [security events](security-events.md) that belong together, says
how urgent it is, and keeps what people found and decided. The most urgent open ones come first.

## What opens an incident

Events of severity *high* and *critical* open one. Change that for each source under
*Event sources → Open incidents*, also for a Wazuh integration: from *low* on, or *None*.
A person can open one from the details of any event with *Open as incident*.

Rules of Wazuh of level 10 to 12 are *high*, from 13 on *critical*. Invoker has no
detection rules of its own.

## What belongs together

An event joins an open incident when both are at most 24 hours apart and share one of
these, on the same host:

| Reason shown | Meaning |
|---|---|
| Same rule, same host | The same rule of the same source |
| Same outside address, same host | The same public source address. Internal addresses do not count, because a proxy hides many users behind one |
| Linked by the source | The source gave both the same correlation id |

Events without a host are grouped by user, then by address. An attack on several hosts
therefore opens an incident for each. The first 500 events are kept with the incident,
also after the events themselves are deleted; all are counted.

## Priority

A sum from 0 to 100. The page lists its parts.

| Part | Points |
|---|---|
| Severity critical, high, medium, low | 65, 50, 35, 20 |
| 10 events or more, 100 or more | 5, 10 |
| Several different rules | 5 |
| Host of criticality critical, high | 10, 5 |
| Open vulnerability on the host that is known to be exploited; otherwise one of critical risk | 10; 5 |

It is worked out again whenever an event joins.

## Work on an incident

1. **Assign** it to somebody who may work on incidents.
2. Set **Investigate**, and **Mark contained** when it can do no more harm. Add comments;
   they cannot be changed later.
3. **Close** it with what it was and what you found: *Real attack*, *False alarm* (it did
   not happen, or not like that) or *Harmless activity* (it happened and was allowed).

A closed incident takes no more events. If it happens again, a new one opens and shows the
earlier ones with their verdicts. A closed one can be opened again with a reason.

Invoker does not block, isolate or change anything because of an incident.

## AI triage

If [AI](ai.md) is turned on, *Ask the AI* on an open incident gets a suggestion: a real attack,
a false alarm, or harmless activity. Say what you know, such as that a scan was planned, or leave
it empty. The result comes in the language that you write in.

It shows the facts with links to the events, what speaks against the verdict, what is not known,
and what you can do. **You decide:** the AI cannot close the incident, block or change anything.

*Needs a person* stands there instead of a verdict when

- the AI says itself that the records do not decide it,
- it named no event of this incident that shows its verdict,
- it finds the incident harmless or a false alarm, but names no earlier one on this host with the
  same rules that a person closed that way. Attackers write part of the events, so an event cannot declare itself harmless,
- or its confidence is low.

What it leaned to is shown with the reason. More:

- The AI gets the main fields of the events, not the events as received, and no comments.
- Events that join later are not part of it. The page says so; ask again.
- One triage of an incident at a time. The last five are shown.
- The verdict of each goes into the record. The rest is deleted with the
  [questions to the AI](ai.md#records), after 90 days by default.
- Your text is seen by everybody who sees the incident. The result is hidden from those who may
  not see everything it is based on, such as the vulnerabilities of the host.

## Mute a rule

*Mute rule* next to an event keeps its rule from opening incidents, on that host or on
every host, for 1 to 365 days, with a reason. The events are still stored and can be
searched. *Muted rules* shows how many events each mute held back, and ends one early.
Muting hides attacks that this rule would show: prefer one host and a short time.

## Alerts

`security.incident` is raised once for each open incident, again when it becomes more
severe, and ends when a person closes it. At most 20 new incidents of a customer alert in
an hour, the most urgent first, and as many critical ones besides. The others alert later
if they are still open. All are in the list at once.
Send them to people with a rule under [notifications](notifications.md).

## Permissions and API

`security_events.read` reads incidents. `incidents.write` (administrators, security
analysts) works on them. Users limited to host groups see and work on incidents of their
hosts; muting needs a user without that limit. A triage needs `incidents.write` and `ai.use`. Which events open incidents is set with
`security_sources.write`. The audit log has `incident.open`, `incident.status`,
`incident.assign`, `incident.comment`, `incident_mute.create` and `incident_mute.delete`.
Why it is built this way: [ADR-0016](../architecture/adr/0016-incidents.md), and for the
triage [ADR-0017](../architecture/adr/0017-incident-triage.md).

```
GET    /api/v1/soc/incidents               ?status=open&severity=high&unassigned=true&search=…
POST   /api/v1/soc/incidents               {"event_id": "…"}
GET    /api/v1/soc/incidents/{id}
POST   /api/v1/soc/incidents/{id}/status   {"status": "closed", "verdict": "benign", "note": "…"}
POST   /api/v1/soc/incidents/{id}/assignee {"user_id": "…"}
POST   /api/v1/soc/incidents/{id}/comments {"text": "…"}
GET    /api/v1/soc/incidents/{id}/triages
POST   /api/v1/soc/incidents/{id}/triages  {"question": "Is this the scan that we planned?"}
GET    /api/v1/soc/mutes
POST   /api/v1/soc/mutes                   {"event_id": "…", "every_host": false, "days": 7, "reason": "…"}
DELETE /api/v1/soc/mutes/{id}
PUT    /api/v1/soc/sources/{id}/incident-severity  {"incident_severity": "critical"}
```
