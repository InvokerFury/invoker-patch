# Product

What Invoker Patch is for, and the rules a change must not break. The feature
list is in the [README](../README.md).

## Purpose

Show which Linux servers are exposed, why, and fix them with approved and
verified patching.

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
   the approved plan. A host refuses anything else.
4. **No remote shell.** Agents run a closed set of typed, signed operations.
5. **Every important action leaves an audit record** that cannot be edited.
6. **Integrations are optional.** The product works without Grafana, Zabbix,
   Wazuh or OpenBao.

## Out of scope

- Network monitoring: SNMP, topology, NOC functions.
- Browser SSH, remote desktop or any free-form command on a host.
- Changing containers, scanning inside images, and fixing CIS findings on a host.
- Windows, FreeBSD and package managers other than dnf, yum and apt.
- Automatic rollback of packages.

## Relation to PatchMon

PatchMon is a reference for behaviour only. It is AGPL-3.0: never copy its
code, schema text, assets or name into this repository.

## Related documents

- Interface rules: [development/ui-redesign.md](development/ui-redesign.md)
- Threats, controls and known gaps: [security/threat-model.md](security/threat-model.md)
- Architecture decisions: [architecture/adr](architecture/adr)
- Measured speed and limits: [operations/capacity.md](operations/capacity.md)
