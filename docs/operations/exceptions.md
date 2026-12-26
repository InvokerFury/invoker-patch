# Accepted CVEs

Some CVEs stay unpatched on purpose: the service is not reachable, another control protects the host, or the update must wait. Accept such a CVE instead of ignoring it.

## How it works

1. Someone with `vulnerabilities.triage` opens *Vulnerabilities > Accepted CVEs* (or *Accept this finding* in a finding's details) and gives the scope, a reason and an end after 1 to 365 days. The scope is one host, a host group or all hosts, for one package or every affected package. A group means its members at the time of the approval: a host added later is not covered, because nobody decided about it. *All hosts* also covers hosts you enroll later.
2. A second person with the same permission approves or rejects it. The requester cannot, unless `patching.allow_self_approval` is on.
3. Within a minute the findings are marked as accepted.

An accepted finding is **not** closed or hidden. It stays on the host under *Status: Accepted*, on the CVE page and in reports. It is left out of open and risk counts, remediation targets, compliance and alerts. Every overview shows the number of accepted findings next to the open ones, so a compliance figure never improves silently.

## When it ends

The findings count as open again when

- the end date is reached,
- someone with `vulnerabilities.triage` ends it,
- the CVE enters the CISA KEV catalogue after it was accepted. It can be accepted again, knowingly,
- the host is revoked, the group is deleted, or a host leaves the group (for that host).

The original detection date is kept, so a finding can be past its target at once. Except for the manual end, the alert `exception.ended` tells you. An alert rule limited to hosts, groups or environments matches when the exception touches one of them. `exception.approval_needed` tells approvers about a new request. Both are normal event kinds for [alert rules](notifications.md).

To extend an exception, request the same one again. Approving it replaces the old one.

## API

| Call | Effect |
|---|---|
| `GET /api/v1/vulnerability-exceptions?status=active` | Requests and exceptions in force; also `requested`, `approved`, `rejected`, `withdrawn`, `ended` |
| `POST /api/v1/vulnerability-exceptions` | Request one |
| `POST .../{id}/approve`, `/reject`, `/end` | Decide, or end it early. `end` also withdraws your own request |
| `GET /api/v1/hosts/{id}/vulnerabilities?status=accepted` | Accepted findings of a host |

Every step is in the audit log as `vulnerability_exception.*`.
