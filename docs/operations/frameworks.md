# PCI DSS and ISO 27001

*Compliance > PCI DSS & ISO 27001* helps to prepare for PCI DSS 4.0.1 and
ISO/IEC 27001:2022: what each control needs, what shows that it is met, and what is
still missing. It is your own assessment. **It is not a certification**, and an
assessor or certification body decides for itself. You need the text of the standard;
the lists here hold numbers and short descriptions in our own words.

Reading needs `reports.read`, changing `frameworks.write` (administrators and security
analysts). Users who are limited to host groups do not see these pages, because the
figures cover all hosts.

## Judge a control

| Status | Meaning |
|---|---|
| Not assessed | Nobody has looked yet |
| Not implemented | It is missing |
| Partially implemented | Some of it is there |
| Implemented | It is met. Needs a statement and valid evidence |
| Not applicable | Needs a reason, and a second person who agrees |
| Needs review | Somebody has to look again |

A control that was judged *implemented* counts as *needs review* once none of its
evidence is valid, and so does *not applicable* until the second person agrees. A review
that is overdue has the same effect on implemented, partial and not applicable controls.
The page says why. *Ready* is the share of implemented controls among those that apply.

Every judgement stays on record. Another status, statement or date is a new one. For *not
applicable* the second person then has to agree again. The person who judged can never be the
second person, also when `patching.allow_self_approval` is on. *Compare with* shows which controls were judged
differently on an earlier day.

## Evidence

| Kind | Shows |
|---|---|
| Technical | What a system measured or how it is set |
| Organizational | Policies, training, reviews, contracts, access to rooms |
| External assessor | A report or test by somebody from outside |

- Add a file (at most 10 MB, 1 GB in total for each customer), a link or a note, the
  controls it is for, and the last day on which it counts. Files can be PDF, PNG, JPEG, DOCX, XLSX, PPTX,
  ODT, ODS, ODP, ZIP or text (TXT, CSV, LOG, JSON, XML, MD, YAML), and the content has to fit the name.
  Invoker does not scan them for viruses.
- The content and the last day cannot be changed. *Check that nothing changed* calculates its SHA-256 again.
- *Restricted* evidence is visible only with `frameworks.write`.
- A review accepts or rejects it. Rejected evidence does not count. The person who
  added it may also review it; the record shows both names.
- **Never upload card numbers, passwords or keys.** Text that looks like one is refused.
  Files are not searched.
- Evidence is deleted 3 years after it ended (`retention.evidence_days`).

### What the platform collects

Once a week the worker records figures of what it really has, valid for 30 days:
accounts, audit log, CIS benchmarks, capacity, certificates, approved changes,
incidents, inventory, monitoring, network devices, patching, the [risk register](risks.md), security
events and vulnerabilities. *Collect now* does it at once, at most once an hour. An area without
data gives no evidence.

These figures are a start. They cover hosts and accounts that Invoker knows, and no
control becomes implemented because of them.

## Findings

A finding is something missing for a control, with severity, plan, owner and due date.
Resolving it needs a note of what was done.

## Reports

*Reports > PCI DSS assessment* and *ISO 27001 assessment* give every control with
status, statement, owner, dates and numbers of evidence and open findings as CSV or PDF, also on a
schedule. The ISO report has what a statement of applicability needs.

## API

`GET /api/v1/compliance/frameworks`, `/compliance/frameworks/{framework}/controls`,
`/compliance/evidence`, `/compliance/findings`; `{framework}` is `pci_dss` or
`iso_27001`. All routes are in the OpenAPI document.

## Not included

- Turning a finding into a risk. Add it to the [risk register](risks.md) by hand.
- Alerts when evidence ends or a review is overdue. The pages show both.
- The single requirements below the PCI DSS sections.
- Own tools for policies, internal audits and management reviews. Keep their results
  as evidence.
