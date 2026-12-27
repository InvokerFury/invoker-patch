# ADR-0013: Runbooks are lists of typed steps

Status: Accepted (2026-12-26)

## Context
People want to look into a host and repair it from the dashboard, and a
diagnosis needs logs. The usual answer is a script that the server sends to the
host. Then whoever controls the server, a stolen session or a model that obeys
an attacker controls every host, and nobody can tell from a script what it does.

## Decision
- **A closed list of steps** in the agent protocol (`runbook.rs`). A step is a
  program with fixed arguments. From the server come only a checked service
  name, a number, or a choice from a list. A runbook is data: up to ten steps.
- **One signed job** carries all steps, like every other operation (ADR-0004).
  Older agents do not announce that they can do it and never get one.
- **The run keeps its steps.** It is approved for exactly those. Changing the
  runbook makes a new version and touches no request.
- **Reading starts at once, changing needs a decision** (ADR-0011). Whether a
  step changes the host is part of its type. PostgreSQL checks it again: it
  refuses a job without a decision on record, one whose steps differ from the
  run, and one that is said to only read but has any step not on its own list.
- **No way around other policies.** A restart in a runbook follows the policies
  for restarts as well as those for runbooks. The strictest wins.
- **Output is treated as hostile and private.** It is limited on the host,
  cleaned of known secrets before it is stored, shown as text, and deleted after
  30 days. The AI gets it only when the customer allows that.
- **The AI can only name a runbook.** Code checks that the runbook exists and
  fits. A person opens the form and sends it under their own permissions.

## Consequences
- Something the list lacks needs a new step in the agent and a release. This is
  slower than a script and is the price of the rule against free commands.
- A new step that changes a host is refused by the database until its trigger
  knows it, which is the safe side.
- There is no rollback, because a restart has none. A step that changes a
  configuration would have to bring its own way back.
