# ADR-0027: A host is its certificate, and only one machine may use it

Status: accepted (2027-01-02)

## Context

Enrolling a machine whose machine-id was known continued the host with that id. Machines cloned from one Proxmox or KVM
template share the machine-id, so the second took over the first. A machine cloned after it was enrolled has a copy of
the certificate, and both reported as one host without anybody noticing.

## Decision

- The agent UUID in the client certificate is the only identity. The server makes it. Machine-id, VM UUID, host name and
  MAC addresses are signs: they are shown and compared, and never decide which host a machine is.
- Enrolling makes a new host. It continues one only with a proof of its key, or with a token that an administrator made for
  that host.
- Each request names the running system (boot id, machine-id, VM UUID, name). The server lets one system at a time use a
  certificate. A new boot id is a reboot; an earlier one that comes back shows that there are two.
- Another VM UUID, or another name where there is no UUID, waits until the present system has been silent for the time
  after which a host counts as offline. So a moved server goes on without help.
- Nothing is merged, deleted or enrolled by itself. A refused machine needs a token, because a certificate must not be
  enough to add hosts.

## Consequences

- A reinstalled machine needs a recovery token to keep its history.
- A copy that shares even the VM UUID or has none can deliver a report before it is found.
- This finds accidents. Somebody who steals a key can also send the signs of the original; revoking is the answer to that.
- Each request reads one more row by index; only a change of the system writes.
