# ADR-0010: Customers share one installation, kept apart by the database

Status: Accepted (2026-12-26)

## Context
One installation serves many customers (SaaS, MSP, MSSP). Every query was
written for one organization. A query that forgets the customer would show one
customer's data to another, and new queries are written all the time.

## Decision
- A customer is a row in `tenants`. Data that exists already belongs to the
  first one, the **operator** of the installation.
- Tables such as users, hosts, jobs and the audit log carry `tenant_id`. The others belong to a customer through a parent,
  such as a host. What comes from outside and is the same for everybody is
  shared: CVEs, advisories, agent releases. Nothing that a host reports is
  written to a shared table, and the role cannot write those that feeds fill.
- PostgreSQL enforces it. While the API works for a user or an agent, its
  connection uses the role `invoker_tenant`, for which row level security
  counts, and the setting `invoker.tenant` names the customer. The connection
  pool sets both each time a connection is taken, so a handler cannot forget it.
- Until it is known who sent a request, the connection sees no customer's rows.
  Code that needs more says so with `scope::platform`: finding a session, a
  user name or a certificate, and work of the operator.
- Permissions are checked as before. Row level security is a second line and
  does not replace them.
- The worker serves all customers and is not limited. Work started for one
  customer (schedules, reports, integrations) runs limited to it.
- Settings that all customers share (branding, proxy, audit forwarding, agent
  releases, feeds, benchmark schedule) can only be changed by the operator.
- The operator manages customers but cannot open their data. That takes an
  account of the customer.

## Alternatives
- **A `WHERE tenant_id` in every query**: one forgotten line is a leak, and no
  test proves that the next query has it.
- **A schema or database for each customer**: migrations, connection pools and
  shared CVE data multiplied by the number of customers.
- **One installation for each customer**: remains possible and needs nothing.

## Consequences
- The database needs the role `invoker_tenant`. Without it an installation works
  as before but refuses a second customer.
- A new table has to be protected or listed as shared, or a test fails. Its
  migration ends with `SELECT invoker_grant_tenant_role();`.
- User names and email addresses are unique in the whole installation.
- Queries cost more: see [capacity](../../operations/capacity.md#customers).
