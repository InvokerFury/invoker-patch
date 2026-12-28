# ADR-0026: Alerts wait behind the outage that explains them

Status: proposed (2026-12-28)

## Context

When a switch fails, every host and website behind it is reported too. The one message that matters is lost among them.

## Decision

- A dependency says that hosts, host groups, checks and network devices are reached through one host, check or network
  device. It is set by a person; nothing is guessed.
- Only alerts that something cannot be reached wait: `host.offline`, `external.unavailable`, `network.device_down`. A
  full disk is never explained by a switch.
- They are recorded and shown as always. Only their deliveries wait, with the status `held`, like in a
  [maintenance period](0024-maintenance-periods.md), and are routed again when nothing explains the problem any more.
- An alert may be raised before that of the thing it depends on, because things are checked at different times. So it
  waits until that thing has answered after the alert, or is down itself, but for 15 minutes at most.
- After the thing answers again, alerts behind it wait 5 more minutes, for what is behind it to come back.
- An alert waits only when the chain ends in an outage that does not wait itself for another dependency. Things that depend on each other in a circle,
  for example after a change of a host group, are therefore all sent.

## Consequences

- An outage behind a dependency can be told up to 15 minutes later than without one.
- Whoever is told by no rule about the thing in front is not told about what is behind it either.
