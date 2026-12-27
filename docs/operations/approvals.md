# Approvals and policies

*Approvals* shows what waits for a person, what was decided, and the policies. Requests are decided where they are made: at the patch job, the service restart, the runbook, the accepted CVE or the policy.

| Tab | Shows | Permission |
|---|---|---|
| Waiting | Requests you may see, oldest first. *Review* means that you may decide it | `patches.read` or `vulnerabilities.read` |
| Decisions | Every approval and rejection, with the person or policy. Entries cannot be changed or deleted | `policies.read` |
| Policies | How actions are approved | `policies.read`; `policies.write` to change and approve |

Users limited to host groups see only *Waiting*, for their own hosts.

## Policies

Without a policy a person approves every action. A policy covers one kind of action, on all hosts or on those of a group, an environment or both.

| Mode | Service restarts | Runbooks that change a host | Patch jobs |
|---|---|---|---|
| A person approves | Excludes hosts from an automatic policy | The same | The same as without a policy |
| Nothing is carried out | Refused, also requests that already wait and restarts in a runbook | Refused, also requests that already wait | A freeze: plans can be made, but not approved or started |
| Approved automatically | Carried out without a second person | Carried out without a second person, unless a policy for restarts asks for one | Not possible |

[Runbooks](runbooks.md) that only read need no approval and follow no policy.

If several cover a host, the strictest wins. A freeze does not stop a patch job that already runs or waits for its maintenance window; cancel it.

An automatic policy

- needs an environment that is not production, and may have a host group and a maintenance window,
- approves at most the number you set in any 24 hours,
- acts only after a second person approved it, and has to be approved again after every change. If it was changed during the review, the approval is refused,
- keeps its maintenance window: the times of the window cannot be changed while the policy is on, only turned off. A host that has not collected the restart when the window closes does not carry it out.

These always need a person, whatever a policy says: hosts in production (a part of the name is `prod…`, `prd…`, `live`, `dr` or `disaster…`, as in `eu_prod`, but not `non-prod` or `pre-prod`), hosts without an environment, hosts with high or critical criticality, and known databases, directories, clusters, message queues, SSH, VPNs and firewalls. Your own services are not known here: give their hosts high criticality or exclude them with a policy. If your production has another name, do not name it in an automatic policy. The request then says why it waits.

Whoever may edit hosts (`hosts.write`) can move a host to another environment or group, and with it under an automatic policy. The change is in the audit log.

## The last check

The database refuses a job that installs packages, reboots, restarts services or updates an agent, unless a decision on record approved exactly that for that host. If you see `no decision covers this … job` in a log, report it: some code tried to go around the approval.

## API

| Call | Effect |
|---|---|
| `GET /api/v1/approvals` | What waits, with `can_decide` |
| `GET /api/v1/decisions?action=&basis=` | The record; `basis` is `person`, `policy` or `direct` |
| `GET`, `POST /api/v1/policies`, `PUT`, `DELETE .../{id}` | Policies: `name`, `action`, `mode` (`recommend`, `approval`, `autonomous`), `group_id`, `environment`, `maintenance_window_id`, `max_per_day`, `enabled` |
| `POST /api/v1/policies/{id}/approve`, `/reject` | Decide about an automatic policy; send its `updated_at` as you reviewed it |

Policies cannot be changed with an API token. Every change is in the audit log as `action_policy.*`; a restart that a policy approved is there as `service_restart.approve` by the system.
