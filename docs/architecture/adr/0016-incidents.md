# ADR-0016: Fixed rules put security events into incidents

Status: Accepted (2026-12-26)

## Context
One attack causes many events. An alert for each of them hides the attack and wears
people out. Wazuh, Suricata and firewalls already detect; what is missing is one case
that a person works on, with what belongs to it, how urgent it is and what was decided.

The open-source project AiSOC was studied for this. Grouping, an explained priority,
verdicts and a record of every step are ideas that fit. It is licensed under AGPL-3.0:
nothing of its code or texts was used.

## Decision
- **No detection rules of our own.** Sources detect. Each source has a severity from
  which on its events open incidents (`high` at first, or off).
- `store` puts these events into a queue in the same statement that stores them. The
  worker empties it, so receiving events never waits for grouping.
- An event joins an open incident of the last 24 hours that shares a **key**: the same
  rule of the same source, the same public address, or a correlation id of the source.
  Every key is about one host. A busy rule or address therefore does not pull the whole
  fleet into one incident. Internal addresses are no key: many users share a proxy.
- The reason why an event joined is stored and shown.
- The **priority** is a sum of points, each with its reason: severity, number of events,
  several rules, criticality of the host and its open vulnerabilities, with those known
  to be exploited first. No model takes part in it.
- Only a person changes the status. Closing needs a **verdict** and a note. A closed
  incident takes no more events; a new one shows the earlier ones with their verdicts.
- A noisy rule is **muted** until a date, on one host or all, with a reason. Its events
  are stored as before, and the mute counts what it held back.
- Every step is a row that the database refuses to change.
- Evidence is copied, at most 500 events for each incident, because events are deleted
  earlier than incidents. All are counted.
- One alert for each open incident, and at most 20 for new incidents of a customer in an
  hour, with 20 more places for critical ones. The others follow later if they are still
  open.

## Alternatives
- **Grouping by a model or by similarity.** Nobody could say why two events belong
  together, and an attacker writes part of the text.
- **Neo4j, Kafka and OpenSearch**, as AiSOC uses. More to run than the platform itself.
- **Own correlation rules.** Repeats what Wazuh does. Can be added on top of the queue.

## Consequences
- An attack that moves from one host to another becomes several incidents. They can be
  found by address under *Security events*.
- Events without a host are grouped by user, then by address.
- One worker at a time places events. The measured rate is in
  [capacity](../../operations/capacity.md#incidents).
