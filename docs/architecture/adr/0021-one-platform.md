# ADR-0021: One overview, and a new name only where people read it

Status: Accepted (2026-12-27)

## Context
Patching, monitoring, security operations and compliance grew as pages next to each other. Nobody
could see on one page how all of them are, and the product was still called Invoker Patch.

## Decision
- `GET /api/v1/overview` answers the first page. It uses the same queries as the pages behind
  the cards, and a test compares them. A part that the caller may not read is null; a part with nothing
  in it has zeros. Whoever may read none of them gets 403.
- There is no overall health score. A number made of patching, incidents and controls would hide what is
  wrong, and nobody could check it. The page shows counts, each with a link.
- A card says *Not available* when nothing is set up or measured. No check at all is not "0 failing".
- The menu is grouped by module and has only pages that exist. Addresses did not change.
- The assistant opens beside every page. It takes the host from the address of a host page and offers
  questions that fit the page. The content of the page is not sent: the AI looks records up through its tools,
  with the rights of the person, as on *Ask AI*. It has no button that carries something out.
- The name Invoker Unified Platform is used where people read it: dashboard, login apps, PDF reports,
  API description, guides. What programs read keeps its name: `invoker-*` packages, services and commands, certificate
  names, the subject prefix `[Invoker Patch]`, and vendor and product in CEF. Renaming those would break agents, mail
  filters and SIEM rules and gain nothing.

## Alternatives
- **The dashboard asks every module itself.** Eight requests instead of one, and each page would have to
  know the rules for limited users again.
- **Send the open page to the AI.** More context, but also whatever stands on the page, including text that an
  attacker wrote into a log, without the limits of the tools.

## Consequences
- A new module adds a part to the overview, a card and a permission to the test.
