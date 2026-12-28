# ADR-0025: Alert limits in the dashboard, with the configuration as default

Status: accepted, 2026-12-28

## Context

The limits of the alerts on hosts were settings of the server's configuration file. Changing one needed access to the
server and a restart, and it applied to every host. A database server that uses 95 % of its memory on purpose alerted
all the time, or the limit was too high for all the others.

## Decision

- The twelve limits keep their names and their place in the configuration. A value set in the dashboard wins over it.
  Nothing changes for an installation that sets none.
- Limits are set for all hosts of a customer, or for a host group. A group sets only what differs.
- When several groups of a host set the same limit, the one that alerts first applies: the lowest figure, or the most
  days until a disk is full. *Off* applies only when no other group sets a figure. So no group makes a host quieter than
  another of its groups wants it.
- The time after which a silent host alerts cannot be shorter than the time after which it counts as offline.
- One list in `crates/config` has the names and ranges. The configuration, the API and the worker use it.
- The worker reads the limits at every scan, once a minute. No restart is needed.
- A host group with its own limits cannot be deleted: its hosts would alert at other limits without a word.

## Consequences

- A problem that is open ends when the figure is clearly below the new limit, as before, or when the alert is turned
  off. It is not sent again.
- Limits for a single host are not possible; a group with one host does the same.
- How long a figure must be over its limit, the lists of ignored services and network cards, and the EPSS limit stay in
  the configuration.
- The colours of the dashboard still begin at 80 % and 90 %. They show how full something is, not what alerts.
