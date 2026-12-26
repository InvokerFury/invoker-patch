# ADR-0015: The worker checks websites, ports, certificates and domains

Status: Accepted (2026-12-26)

## Context
Service checks run on a host and look only at that host. They do not show what
users see from outside, and an address without an agent has no check at all. The
end of a domain registration can only be asked at its registry.

## Decision
- The worker makes these checks itself. They belong to a customer, not to a host,
  and have their own table (`external_checks`). The agent does not change.
- A check is a typed target: website, port, certificate or domain. One crate,
  `invoker-external-checks`, reads what a person enters and makes the check, so
  that the API and the worker agree.
- Workers claim due checks with `SKIP LOCKED` and a lease, 32 at a time for each
  worker. A result is stored only while its claim is valid: a check that was
  changed meanwhile does not take an old result.
- Connections follow the existing rules: public addresses only for customers other
  than the operator, and the outbound proxy, with a tunnel for what is not HTTP.
- A certificate is read whatever its state, so that its end is known also when it
  is not trusted. Trust is judged separately, with the roots of the system.
- Domains are asked over RDAP, with the server from the list of IANA, then over
  WHOIS. Without a date the state is *unknown*, which is neither good nor a
  failure. A date found earlier goes on to count.
- Uptime is stored by hour as seconds up and down, not as counted checks, because
  a failing check is made again sooner. The time until the next check counts as what
  the last one found.

## Alternatives
- **Probes from hosts with an agent.** Would let one host scan the network of
  another, which the agent refuses by design. Can be added later for customers
  whose internal addresses the server cannot reach.
- **Only WHOIS.** Its text differs for each registry, and it is not encrypted.
- **A separate monitoring product.** A second thing to install, with its own users
  and alerts.

## Consequences
- What is measured is the view from the server: when its own connection is down,
  every outside check fails.
- Internal addresses of other customers cannot be checked, unless
  `customers.private_destinations` is on.
