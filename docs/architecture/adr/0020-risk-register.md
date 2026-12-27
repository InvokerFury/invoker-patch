# ADR-0020: Accepting a risk needs a second person and an end

Status: Accepted (2026-12-27)

## Context
PCI DSS 12.3 and ISO/IEC 27001 (6.1, 8.2, 8.3) ask for risks that are assessed, treated and
reviewed. Many of them have nothing to do with a host: a supplier, a building, a person who
leaves. A CVE exception already covers one finding on hosts.

## Decision
- One register for each customer. People write and rate the risks. The platform suggests none.
- Likelihood and impact go from 1 to 5, before the measures and with them. The code
  multiplies them. Low is up to 4, medium up to 9, high up to 15, critical above. The limits are
  the same for everybody, so that figures can be compared.
- What is left cannot be more than what was there, and less needs a measure in words.
- *Accept* needs a reason, a review within a year and a second person. That person agrees to
  the version they have read: a change since then is refused. Nobody who worked on the decision can agree, not even to a later
  correction by somebody else, also when `patching.allow_self_approval` is on.
- Another rating, text, treatment, reason or date is a new decision, which needs a date that has not
  passed, and removes the agreement. The plan, the owner and the linked controls are not part of it.
- Nothing is deleted. A risk that is gone is closed with a reason and can be opened again. Every
  decision stays in a history that the database refuses to change.
- Figures of the register are evidence for the controls about risks, every week. No control
  becomes implemented because of them.

## Alternatives
- **A matrix that each customer sets up.** More to explain and to test, and reports of two customers
  would mean different things. It can be added later without changing the ratings.
- **Risks made from CVEs or findings by themselves.** The register would fill with copies of lists that
  exist already, and nobody would read it.

## Consequences
- A register with one administrator cannot accept risks. The page says that it waits.
- Two people who change the same risk at the same time: the last one wins, and the history shows both.
