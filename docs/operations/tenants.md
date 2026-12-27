# Customers

One installation can serve many customers. Each has its own users, custom roles, hosts, groups, jobs, schedules, alerts, channels, integrations, reports and audit log, and sees nothing of the others. With one customer nothing changes: everything belongs to the first one, called *Default*, which you can rename.

Users of the first customer run the installation: they are its **operator**. Only they see *Customers* and can change what everybody shares: branding, outbound proxy, audit forwarding, agent releases, CVE feeds and the benchmark schedule. Managing customers needs the permission `tenants.write`, which the administrator role has.

## Add a customer

*Customers > Add customer* asks for a name and the first administrator. That person signs in on the same address, chooses a password, adds users and enrolls hosts. An enrollment token decides which customer a host belongs to.

The operator cannot open a customer's data. If you manage hosts for a customer, ask for an account there. User names and email addresses are unique in the whole installation, so one person needs a different user name and email address for each customer.

If a customer has no administrator left who can sign in:

```sh
invoker-api create-admin --customer "Acme" --username acme-admin2
```

## Pause a customer

*Pause* signs everybody of the customer out and stops its API tokens, patch schedules, reports, integrations and notifications. Its hosts get no new jobs. A patch job that is running does not reach its remaining hosts, which end as failed. Hosts keep reporting and nothing is deleted.

After *Resume*, missed patch schedules wait for their next regular run. A report that was due is sent at once. Jobs that had not been handed out yet are handed out if their time has not run out. Alerts from the time of the pause are listed but were not sent. Messages that were already waiting to be sent when the pause began follow after it.

There is no button to delete a customer.

## What the server connects to

Notification channels and integrations make the server connect to an address that somebody entered. For customers other than the operator this has to be an address of the public internet: private networks, the server itself and the metadata service of a cloud are refused, also when a name leads there. If your customers may reach your network, for example through a VPN, allow it:

```toml
[customers]
private_destinations = true
```

The setting counts for the API and the worker (`INVOKER_CUSTOMERS__PRIVATE_DESTINATIONS=true`; with Docker Compose, set it for both services in a `docker-compose.override.yml`). With an outbound proxy, the proxy looks names up itself, so let it refuse internal destinations too.

## The database role

PostgreSQL keeps customers apart with the role `invoker_tenant`. New installations have it, and Docker Compose creates it by itself. An installation with systemd that was made before this version needs it once, before the second customer:

```sh
sudo -u postgres psql -c 'CREATE ROLE invoker_tenant NOLOGIN' -c 'GRANT invoker_tenant TO invoker'
sudo systemctl restart invoker-api invoker-worker
```

For another database, run the two statements as its administrator and replace `invoker` with the user in the database URL. Without the role the API writes a warning when it starts, everything works for one customer, and adding a second one is refused. With several customers and without the role, the API does not start.

The role belongs to the PostgreSQL server and is not part of a backup of the database. `restore.sh` creates it, or prints the statements when it may not.

## Limits

- The benchmark schedule, branding and audit forwarding are the same for all customers. A SIEM that receives the audit log gets the records of all of them.
- Single sign-on uses one provider, that of the operator. New accounts it creates belong to the operator. A customer's user can connect an existing account.
- When somebody picks a user name or email address that another customer uses, the answer is that it is taken.

API: `GET` and `POST /api/v1/tenants`, `PATCH /api/v1/tenants/{id}`.
