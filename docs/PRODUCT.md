# Product

What Invoker Unified Platform is for, and the rules a change must not break. The feature
list is in the [README](../README.md).

## Purpose

Show which Linux servers are exposed, why, and fix them with approved and
verified patching.

**Invoker Patch** does this. Two more modules work on the same servers:
**Invoker AIOps** watches them and helps to find and fix operational problems, and
**Invoker SOC AI** does the same for security events. Together they are Invoker
Unified Platform. What exists, what is missing
and the order of work are in the
[plan](architecture/unified-platform.md).

It is for the people who run Linux servers of the RHEL family, Debian and
Ubuntu: administrators who patch, a second person who approves, and auditors
who need evidence.

## Principles

1. **Never claim more than is known.** An unknown value is shown as unknown, a
   stale source as stale. A finding is fixed only after a new inventory and
   assessment, never because a command returned 0.
2. **The distribution decides.** Findings compare the vendor's own advisories
   and version rules, so backported fixes count.
3. **Nobody patches alone.** Dry-run, approval by a second person, then exactly
   the approved plan. A host refuses anything else. A policy that two people
   agreed on can approve restarts of services outside production.
4. **No remote shell.** Agents run a closed set of typed, signed operations.
5. **Every important action leaves an audit record** that cannot be edited.
6. **Integrations are optional.** The product works without Grafana, Zabbix,
   Wazuh, OpenBao, a SIEM or a ticket system.
7. **AI is optional and only proposes.** Permission, policy and approval are
   decided by code. Monitoring and patching work without any AI provider.
8. **Compliance is evidence, not a claim.** The product never says that an
   organization is certified or compliant with a standard.

## Out of scope

- Monitoring of network devices beyond what operations needs. They are read over
  SNMP and never changed.
- Browser SSH, remote desktop or any free-form command on a host.
- Changing containers, scanning inside images, and fixing CIS findings on a host.
- Windows, FreeBSD and package managers other than dnf, yum and apt.
- Automatic rollback of packages.

## Related documents

- Interface rules: [development/ui-redesign.md](development/ui-redesign.md)
- Threats, controls and known gaps: [security/threat-model.md](security/threat-model.md); tests against the lists of OWASP: [security/testing.md](security/testing.md)
- Architecture: [architecture/overview.md](architecture/overview.md) and the
  decisions in [architecture/adr](architecture/adr)
- AI, its limits and what is sent: [operations/ai.md](operations/ai.md)
- Service checks: [operations/service-checks.md](operations/service-checks.md)
- External checks (websites, ports, certificates, domains):
  [operations/external-checks.md](operations/external-checks.md)
- Applications: [operations/applications.md](operations/applications.md)
- Availability (SLA): [operations/availability.md](operations/availability.md)
- Maintenance periods: [operations/maintenance.md](operations/maintenance.md)
- Alert dependencies: [operations/alert-dependencies.md](operations/alert-dependencies.md)
- Network devices over SNMP:
  [operations/network-devices.md](operations/network-devices.md)
- Security events: [operations/security-events.md](operations/security-events.md)
- Security incidents: [operations/incidents.md](operations/incidents.md)
- PCI DSS and ISO 27001: [operations/frameworks.md](operations/frameworks.md)
- Risk register: [operations/risks.md](operations/risks.md)
- Runbooks: [operations/runbooks.md](operations/runbooks.md)
- Approvals and policies: [operations/approvals.md](operations/approvals.md)
- Several customers in one installation: [operations/tenants.md](operations/tenants.md)
- Time zone, format and time servers: [operations/time.md](operations/time.md)
- Measured speed and limits: [operations/capacity.md](operations/capacity.md)
