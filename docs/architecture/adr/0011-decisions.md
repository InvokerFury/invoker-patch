# ADR-0011: One record of decisions, checked by the database

Status: Accepted (2026-12-26)

## Context
Patch jobs, service restarts and accepted CVEs each had their own approval with
the same rule: not by the person who asked. Agent updates had none on record.
AI, runbooks and responses to incidents will ask for actions too. Each new way
to ask must not become a new way around the approval.

## Decision
- `decisions` holds every approval and rejection: what, for which hosts, how
  risky, who asked, and who or what decided. Rows cannot be changed or deleted.
- A decision is made by a **person**, by a **policy**, or **directly** for an
  agent update, which one person with `agents.update` may start as before.
- PostgreSQL refuses a job that changes a host without a decision that approved
  exactly that: the digest of the package plan, the names of the services, the
  agent release, or the reboot, for that host and its customer. Whatever code
  creates the job, this check is the last one.
- What still waits is read from the requests themselves. A second copy could
  differ from them.
- A **policy** names an action, hosts and a mode: nothing is carried out, a
  person approves, or the policy approves. The strictest one that covers a host
  wins. Without one a person decides.
- A policy approves only when the risk is not high, within its number per day
  and its maintenance window. Risk comes from code (`crates/policy`): patch
  jobs, production, a host without an environment, high or critical criticality,
  databases, remote access and firewalls are high.
- An autonomous policy needs a second person before it acts, and again after
  every change. API tokens cannot change or approve policies.
- The existing routes, their answers and their rules stay as they are.

## Consequences
- An action added later needs a kind here, its risk, and a line in the check.
  A job of an unknown kind is refused.
- `allow_self_approval` counts for policies too, as for every other approval.
- Decisions made before this version were copied from the three old records.
  Agent updates from before are not in it.
- Jobs queued before the upgrade run without a decision. A worker of an older
  version cannot start patch jobs on the new database.
