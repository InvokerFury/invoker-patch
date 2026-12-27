# ADR-0019: PCI DSS and ISO 27001 are judged by people, from evidence

Status: Accepted (2026-12-27)

## Context
Customers prepare for PCI DSS 4.0.1 and ISO/IEC 27001:2022. The platform holds
figures that help them: patching, vulnerabilities, accounts, approvals, monitoring.
Most controls also need policies, training or a locked door, which no software sees.

## Decision
- The catalogues are code (`crates/compliance`), not rows. Each customer has the same
  ones, and they change with a release. They hold numbers and our own short
  descriptions. The texts of the standards are protected and are not copied.
- PCI DSS is kept at the level of its 63 sections, ISO 27001 at 23 clauses and
  the 93 controls of Annex A.
- Judgements belong to a framework **and a version**. A new edition starts with its own
  rows, so that earlier assessments keep their meaning.
- Only people judge. No collector sets a status.
- *Implemented* needs evidence that is valid. When the last of it ends, is rejected or
  removed, the control counts as *needs review*, without anybody changing it. An overdue review does the same.
- *Not applicable* needs a reason and a second person. Until then it counts as
  *needs review*.
- Evidence is content that never changes: a trigger refuses it, and a SHA-256 over all
  parts is checked on request. Another state of things is another piece of evidence.
- One piece of evidence can serve many controls of both frameworks. Its kind says
  who shows it: a system, the organization, or somebody from outside.
- Collectors run in the worker for each customer once a week. Without data they give
  nothing, not a zero.
- Files are in PostgreSQL: at most 10 MB each and 1 GB for each customer. They follow
  the same backup and the same separation of customers.

## Alternatives
- **Every PCI DSS requirement of the lowest level.** About 250 lines that make little
  sense without the protected text. Assessors use the official template for these.
- **A status calculated from figures.** It would turn green because a function exists.
- **Files in an object store.** One more service to install, back up and separate.

## Consequences
- The product helps to prepare an assessment. It never says that somebody complies.
- Whoever can run SQL on the database can replace evidence together with its digest.
  The digest is also in the audit log, which can be sent to a SIEM.
