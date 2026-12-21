# Platform risk score

Every open finding gets a platform risk score from 0 to 100, a level and an
itemised explanation. Source data is never changed: CVSS, EPSS, KEV and the
vendor's rating stay in their own fields and are shown next to the score.

## Formula

| Factor | Points | Source |
|---|---|---|
| Severity | CVSS base score × 6 (0–60) | NVD (preferred CVSS version) |
| …or, before NVD scores it | critical 54, important 42, moderate 27, low 12 | Highest vendor rating among the matching advisories |
| …or, with neither | 24 | Treated as medium until scored |
| Known exploited | +25 | CISA KEV |
| Ransomware use | +5 | CISA KEV `knownRansomwareCampaignUse` |
| Exploit probability | +15 (EPSS ≥ 50%), +10 (≥ 10%), +4 (≥ 1%) | FIRST EPSS |
| Asset criticality | critical +10, high +5, medium 0, low −10 | Host setting |
| Internet-facing | +10 | Host setting (unknown counts as not exposed) |
| No fix released | −5 | Vendor advisory |
| Fix only with Ubuntu Pro | −2 | Vendor advisory |
| Other vendor's data | × 0.7 | Oracle Linux / CentOS Stream findings |
| Versions not comparable | × 0.8 | Assessment |
| Past the SLA target | +5 | SLA policy below |

The total is clamped to 0–100. Levels: **critical** ≥ 80, **high** 60–79,
**medium** 35–59, **low** < 35.

CVSS alone never makes a finding critical; evidence of exploitation (KEV,
EPSS) or host context is needed. For example a CVSS 9.8 finding is 59
(medium) on an ordinary host, 84 (critical) once listed in KEV, and 79 (high)
on an internet-facing business-critical host without exploitation evidence.

Each finding's `risk_factors` lists every line that contributed, with the
points and a sentence, so the score can be reproduced by hand.

## SLA targets

Remediation targets are configured per level (`[risk.sla]`, defaults: critical
1 day, high 7, medium 30, low 90) and count from first detection. A finding
open past its target gains 5 points (which can move it up one level) and is
counted as overdue on the host and in the summary. These defaults are a
common starting point, not a compliance requirement.

## When scores change

- After every assessment of a host.
- When CISA KEV, FIRST EPSS or NVD data changed since the last pass, and at
  least every 6 hours so SLA deadlines take effect (worker).
- Immediately when an operator changes a host's criticality or internet
  exposure (`PATCH /api/v1/hosts/{id}/context`, audited).

Only rows whose score, level, due date or explanation changed are written.
Measured on the real Ubuntu host from the assessment page: rescoring 7,788
findings reads them in about 15 ms of database time.

## Limitations

- Red Hat, Debian and Ubuntu OSV records carry no vendor severity, so before
  NVD scores a CVE those findings use the "unscored" value (24).
- Internet exposure and criticality are operator-supplied; nothing is
  discovered automatically yet.
