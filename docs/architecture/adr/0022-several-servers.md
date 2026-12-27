# ADR-0022: Several API servers share the database, not memory

Status: accepted (2026-12-27)

## Context

One API server was assumed. Hosts and users lose the service while it restarts, and two of them
would each have counted wrong passwords for themselves. A server that starts without its key files made new
ones, which goes unnoticed until every host is refused.

## Decision

- Any number of `invoker-api` and `invoker-worker` processes use one PostgreSQL. No further service such as Redis is needed.
- What protects accounts is shared: wrong passwords and codes are counted in `login_attempts`. A guess is
  recorded before the password is checked, under a lock for its key, so guesses on two servers cannot pass together. The key is a
  digest, because people type passwords into the field for the name.
- What only protects one process stays in its memory: slots for searches, password checks and inventories, and the limits
  of enrollment and events. So does the list of seen request numbers of hosts: a copy needs the certificate of the host.
- All servers use copies of the same key files. The database holds their public fingerprints (`server_keys`), and a
  server with other keys, or without them, does not start. `accept-new-keys` is the way out when they are lost.

## Consequences

- Each login writes a row, which is deleted after the period of the limit.
- PostgreSQL stays the single point of failure. Its replication is the operator's choice and not part of Invoker.
- An installation that lost its keys before this version records the new ones at the first start.
