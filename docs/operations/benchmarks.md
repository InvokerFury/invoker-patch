# CIS benchmark scans

*Operations > CIS Benchmarks* shows how far each host follows the recommendations of the Center for Internet Security for its system. The check is done on the host by [OpenSCAP](https://www.open-scap.org/) with the rules of the [SCAP Security Guide](https://github.com/ComplianceAsCode/content). Two profiles are available: **Level 1 Server** (the sensible base) and **Level 2 Server** (stricter, can get in the way of applications).

**A scan only checks.** Invoker Patch has no operation that changes a host to pass a rule. Fix what you decide to fix yourself, test it first, and scan again.

## Prepare a host

The host needs the agent of 0.5.0 or later and two packages, which Invoker Patch does not install by itself:

| System | Command |
|---|---|
| RHEL, Rocky, AlmaLinux, CentOS Stream | `dnf install openscap-scanner scap-security-guide` |
| Debian | `apt install openscap-scanner ssg-debian` |
| Ubuntu | `apt install openscap-scanner ssg-debderived` |

A patch job of the kind *Install packages* does the same for many hosts. The page shows a host as ready after its next inventory, at most an hour later.

If a host still says **No CIS content**, the package of the distribution has no rules for that version. This is so for Ubuntu 24.04, whose package ends at 22.04. Take `ssg-<system>-ds.xml` from a [release of the SCAP Security Guide](https://github.com/ComplianceAsCode/content/releases), for example `ssg-ubuntu2404-ds.xml`, and copy it to `/usr/share/xml/scap/ssg/content/`. Some systems have content without a CIS profile, such as Oracle Linux; a scan then fails with that message.

## Scan

- **Scan all hosts** or **Scan now** on the *CIS benchmark* tab of a host. This needs `benchmarks.scan`, which administrators, security analysts and patch operators have. Results need `vulnerabilities.read`.
- **Automatic scans** checks each host that is online every day, week, 30 or 90 days. A failed scan is tried again after the same time. A host with a patch job that is being planned, approved or running is left out until the job is done. Only users who can see all hosts can change this.
- A scan takes some minutes and runs with low priority, at most half of the memory and at most one hour. A patch job for the same host waits until it is done. A dry-run does not fail because of that, but an apply can miss its maintenance window, so do not start scans by hand right before one. Queued patch jobs go before queued scans.

## Read the result

- **Score**: 0 to 100, computed by OpenSCAP. It weighs rules by group, so it is not the share of passed rules.
- **Failed**: the host does not follow the recommendation. The CIS section is shown when the content names it.
- **Not decided**: the check ended with an error or has to be done by a person.
- Rules that do not apply to the host, for example for software that is not installed, are only counted.

The rules shown belong to the latest scan that worked. The last 30 scans of a host and profile, and always the latest that worked, are kept for the course of the score. *Reports > CIS benchmarks* exports the results as CSV or PDF, also on a schedule.

The result is a technical check against open rules. It is not a certification by CIS, and an auditor may ask for more.

API: `GET /api/v1/benchmarks/summary`, `/benchmarks/hosts`, `/benchmarks/rules`, `/hosts/{id}/benchmark`, `POST /api/v1/benchmarks/scans`, `PUT /api/v1/benchmarks/schedule`.
