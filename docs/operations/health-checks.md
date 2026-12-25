# Health checks after patching

A patch job can install the right packages and still leave a website down. Health checks say what must work on the hosts of a group, so a broken update stops at the first hosts instead of reaching all of them.

## Set them

*Host groups > Health checks*, for example services `nginx, php-fpm` and ports `80, 443`. It needs `hosts.write`. A group has at most 20 checks; a host in several groups gets the checks of all of them, at most 50.

| Check | Passes when |
|---|---|
| Service | systemd reports the service as active, or its socket waits to start it |
| TCP port | Something listens on the port and accepts a connection from the host itself |

Checks are typed. There is no way to run a command or script, or to reach another address. A firewall or load balancer in front of the host is not covered: the check says that the service answers on the host, not that users can reach it.

## What happens in a patch job

1. The agent runs the checks just before the update and records the result.
2. After the update, the packages are verified as before. If a reboot was authorised and is needed, the host reboots and has 30 minutes to come back after it collected the reboot. This part also applies to hosts without checks.
3. The agent runs the checks again. Services get up to two minutes to start, and everything must then keep working for 15 seconds, so a service that crashes again and again fails.
4. The host is **Verified** when everything works. If something that worked before fails now, or the host gives no answer, it is **Health failed**.

A host with *Health failed* counts toward *Maximum failures* of the job. With the default of 0, no further host is patched. The alert `patch.health_failed` names the check, and the host's panel in the job shows the results before and after.

Cancelling a job withdraws a reboot the host has not collected yet. Hosts that are already patched are still checked.

A check that already failed before the update is shown but does not stop the rollout, because patching did not cause it. The packages stay installed: nothing is rolled back automatically.

Changes to a group's checks apply to hosts that have not started yet. The checks need agent 0.6; a host with an older agent is patched without them, and the panel says that they were skipped.

## API

`PUT /api/v1/host-groups/{id}/health-checks` with `{"checks": [{"kind": "service", "name": "nginx"}, {"kind": "port", "port": 443}]}` replaces the list. The audit log records the change, and `patch_target.health_failed`.
