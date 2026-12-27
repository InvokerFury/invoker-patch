# Risk register

*Compliance > PCI DSS & ISO 27001 > Risks* holds what could go wrong, how bad it would be, who looks
after it and what is done. It serves PCI DSS 12.3 and ISO/IEC 27001 6.1, 8.2 and 8.3. Reading needs
`reports.read`, changing `frameworks.write`. Users who are limited to host groups do not see it.

## Rate a risk

| | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|
| Likelihood | Rare | Unlikely | Possible | Likely | Almost certain |
| Impact | Hardly any | Minor | Moderate | Major | Threatens you |

Likelihood times impact is the level: low up to 4, medium up to 9, high up to 15, critical above.
Rate it before any measure, then write down the measures you have and rate what is left. Lists, the
matrix and reports use what is left, or the first rating while nobody has rated that.

## Decide

| Treatment | Meaning |
|---|---|
| Mitigate | Make it smaller. Write the plan down |
| Avoid | Stop what causes it |
| Transfer | Insurance or a contract |
| Accept | Live with it. Needs a reason, a review within a year and a second person |

An accepted risk shows *Waits for a second person* until somebody with `frameworks.write` agrees who did not work on
that decision. If everybody did, choose another treatment, save, and accept it again. Another
rating, reason or date has to be agreed to again. Once the review date has passed, the risk
shows *Review overdue*. To renew it, set another date.

A risk that is gone is closed with a reason. It is never deleted, and emptying the reason opens it
again. Every rating and decision stays in the history. Each customer can have 1000 open risks.

## Controls, evidence and reports

Link a risk to the controls that treat it. The page of a control shows its risks and can add one. Once
a week the figures of the register become evidence for the controls about risks. This does
not show that every risk was found.

*Reports > Risk register* gives all open risks as CSV or PDF, also on a schedule. The CSV has all columns. With the treatment,
plan, owner and date it is a risk treatment plan.

**Do not write card numbers, passwords or keys into a risk.** Text that looks like one is refused.

## API

`GET` and `POST /api/v1/compliance/risks`, `GET` and `PUT /compliance/risks/{id}`,
`POST /compliance/risks/{id}/approve`.

## Not included

- Alerts when a review is overdue. The page shows it.
- Own scales or limits, and risks in money.
- Risks that the platform finds by itself. Accept a single CVE under [Exceptions](exceptions.md).
