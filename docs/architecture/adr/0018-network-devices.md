# ADR-0018: The worker reads network devices over SNMP

Status: Accepted (2026-12-27)

## Context
Switches, routers and firewalls run no agent. SNMP is what nearly all of them have in
common. Operations needs to know that a device or an uplink is down, and what goes
through a port.

## Decision
- The worker reads the devices itself, as it does with
  [external checks](0015-external-checks.md): own tables, claims with `SKIP LOCKED` and
  a lease, public addresses only for customers other than the operator.
- It only reads. The code has no way to send a SET request.
- Versions 2c and 3. Version 1 has no 64 bit counters; MD5 and DES are broken.
- The library is `async-snmp`: no `unsafe` code of its own, it compares digests in
  constant time and clears keys from memory. `snmp2` writes through a shared reference
  with `unsafe` and compares digests with `==`.
- Only the standard tables SNMPv2-MIB and IF-MIB, which every maker fills.
- A port is known by its name, not its number, because a restart may change the number.
- Counters are stored with the port, and rates come from the running time that the
  device reports. A counter that went back, a restart, a gap of more than three
  intervals or a 32 bit counter that may have started again more than once gives no
  figure instead of a wrong one.
- Ports raise alerts only when a person watches them: on an access switch most ports
  go down every evening.
- Traffic is kept in PostgreSQL in steps of 10 minutes and of an hour, written
  together. Nothing has to be summed up later.

## Alternatives
- **Traps.** They get lost, need an open port and differ for each maker. Asking also
  shows that a device is dead.
- **An SNMP exporter and Prometheus.** Two more programs to install, with alerts and
  permissions of their own.
- **Reading from hosts with an agent.** Would let one host reach the management
  network of others, which the agent refuses by design.

## Consequences
- The worker needs UDP port 161 to the devices. A proxy does not help.
- Processor, memory and temperature are missing until tables of single makers are added.
