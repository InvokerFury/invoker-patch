# ADR-0026: Alerts wait behind the outage that explains them

Status: accepted (2026-12-28)

## Context

When a switch fails, every host and website behind it is reported too. The one message that matters is lost among them.

## Decision

- A dependency says which hosts, host groups, websites, ports and network devices are reached through one host, website,
  port or network device. People set it; nothing is guessed.
- Only alerts that something cannot be reached wait: `host.offline`, `external.unavailable`, `network.device_down`. A
  full disk is never explained by a switch.
- They are recorded and shown as always. Only their deliveries wait, with the status `held`, like in a
  [maintenance period](0024-maintenance-periods.md), and are routed again when nothing explains the problem any more.
- Things are checked at different times, so an alert may be raised before that of the thing in front. It waits until
  that thing has answered after the alert, or is down itself, but for 15 minutes at most.
- After the thing in front answers again, alerts behind it wait 5 more minutes, for what is behind it to come back,
  and longer when that was not checked since, but one hour at most.
- What was told before the outage in front goes on as it was, also its escalation.
- An alert waits for an outage only when the chain ends in one that does not wait itself. The API refuses circles, but a change
  of a host group can still make one; what is down in it is then sent.
- Of several things in front, one that is down is enough. What has a second way is left out by the person who sets it up.

## Consequences

- A real outage behind a working dependency is told once that has answered, usually after one interval of its check, and
  after 15 minutes at the latest.
- Whoever is told by no rule about the thing in front is not told about what is behind it either. The page says so.
