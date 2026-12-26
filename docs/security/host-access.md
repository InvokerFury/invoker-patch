# Access per host group

A role says what a user may do. Host access says on which hosts. By default a user reaches all hosts.

*Users > Host access* limits a user to the hosts of one or more groups. It needs `users.write` and every permission the user's roles grant, takes effect with the next request, and is written to the audit log (`users.host_access_change`). Nobody can change their own access.

API: `PUT /api/v1/users/{id}/host-access` with `{"restricted": true, "group_ids": ["..."]}`, or `{"restricted": false}` for all hosts.

## What a limited user sees

| Area | Behaviour |
|---|---|
| Hosts, packages, repositories, vulnerabilities, compliance, reports | Only their hosts. Totals and percentages count only those. |
| Other hosts | Answered like a host that does not exist. |
| Patch jobs | Only jobs whose hosts are **all** theirs, because a job is approved as a whole. They can create, approve, start and cancel such jobs if the role allows it. |
| Accepted CVEs | Those of their hosts and groups, which they can request and decide if the role allows it. One for all hosts is visible, because it changes their numbers, but only unlimited users decide it. |
| Service restarts | Only those of their hosts. They can ask and decide if the role allows it. |
| Patch schedules and host groups | Only those of their groups, read-only. |
| CVE intelligence | Everything. It is public data; the affected hosts are limited. |
| Package trend on the dashboard | Not available. It is recorded for the whole fleet. |

These permissions cover the whole platform and do not work for a limited user, whatever the role grants: alerts and notification channels, alert rules, audit log, users, roles, settings, integrations, CVE synchronisation, enrollment, agent updates, maintenance windows, scheduled reports, and changing hosts or groups. A limited user could otherwise widen the limit, for example by moving a host into the group.

The account of a limited user stays protected by all permissions of its roles: only someone who holds them too can reset its password or two-factor login, because the limit can be lifted later.

## Good to know

- API tokens have the limit of their owner.
- A user without a group sees no host. Deleting a user's last group therefore removes access; it never widens it.
- When a host leaves a group, its earlier patch jobs disappear for users limited to that group.
- A host page names all groups of that host, also those the user has no access to.
- Alert messages go to channels, not to users. A channel receives whatever its alert rules select, so use the group filter of the rule for a team's channel.
- A user created by single sign-on starts with access to all hosts, with the role that the provider's groups give. Limit the user afterwards.
- A limited administrator does not count as the last administrator that must remain.
- A patch schedule acts with the rights of the user who saved it last. If that user becomes limited, it plans nothing more and raises `patch.schedule_missed` until someone else saves it.
- A scheduled report covers the scope it was saved with and keeps going to its recipients. Check the recipients when you limit a user.
