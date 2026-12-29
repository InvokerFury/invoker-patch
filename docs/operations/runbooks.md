# Runbooks

A runbook is a list of up to 10 fixed steps that a host carries out: read the log of a service, test a
configuration, restart a service or turn it off. *AIOps > Runbooks* holds the library and the runs.

There is no step for a command, a script or a path of your own. This is on purpose.

| Step | What the host does | Changes the host |
|---|---|---|
| Show the state of a service | `systemctl status` | no |
| Read the log of a service | The newest 1 to 500 lines of the journal | no |
| List the busiest processes | Those with the highest CPU use in two seconds and those with the most memory; names, never the arguments | no |
| Measure the largest directories | In `/var`, `/var/log`, `/var/lib`, `/var/cache`, `/home`, `/opt`, `/srv` or `/usr` | no |
| Test a configuration | The own test of Nginx, Apache, HAProxy, PHP-FPM (every installed version) or the SSH server | no |
| Restart a service | Also starts one that is enabled but stopped. See below for what is refused | **yes** |
| Turn off a failed service | Stops it from starting with the host and forgets its failure. Only one that failed or is stopped, never one that runs. Removes nothing | **yes** |
| Turn on a service | Starts it now and with the host. The way back from turning it off | **yes** |
| Delete downloaded packages | What DNF, YUM or APT keeps after an installation, by its own `clean` command | **yes** |
| Shorten the system log | Deletes the oldest archived journal files until 500 MB are left. They are gone for good: if you have to keep logs, send them elsewhere first | **yes** |
| Set the clock right | Turns synchronization on (`timedatectl set-ntp true`), waits up to 90 seconds for a time server and sets the clock at once. It uses the time servers the host is set up for | **yes** |
| Check that a service runs, or that a port answers | On the host itself | no |

A restart, test or check that fails ends the run. A step that only reads may fail and the run goes on, but the
run then counts as failed.

The host refuses to restart

- services that the system depends on, such as D-Bus, the network and container engines,
- anything that installs packages, such as `apt-daily-upgrade` or `dnf-automatic`: use a [patch job](patching.md),
- tasks that end by themselves (`Type=oneshot`, or started by a timer),
- a service that is stopped and not enabled,
- another name of a service. Use its own name, for example `ssh` instead of `sshd` on Debian and Ubuntu.

The host also refuses to turn on or off what protects it or lets people sign in, such as SSH, a VPN, a
firewall or fail2ban, under any of its names, and services that do not start by a setting of their own (static or
masked units, or started by a socket).

## From a problem

*How to fix* next to a problem on the dashboard, and the same alert in *Notifications*, show what the problem means,
the steps to repair it, and buttons for what the platform can do. The texts are fixed for each kind of alert; no AI
writes them. You see a button only if you may run runbooks on that host.

- What only reads, such as *Read its log*, starts with one click.
- What changes the host first shows what the host will do. Then *Ask for approval* sends the request. The button is
  *Run now* if you may approve and the server allows people to approve their own requests
  (`patching.allow_self_approval`, off by default; it holds for patch jobs too). Turn it on only where one person
  runs the platform alone.
- The panel follows the run and shows the result and the output of each step.

| Problem | Button |
|---|---|
| A service failed | *Read its log*, *Restart it*, *Turn it off* |
| Disk full or filling up | *Make room* (packages and system log; only if they are on the filesystem that is full), *See what takes the space* |
| Clock is wrong | *Set the clock right* (below 5 minutes: from there on, server and host refuse each other) |
| CPU, load, memory, swap, kernel limits, slow disk | *See what is busy* |

Other problems have steps only: a cable, a certificate, a domain or a host that does not answer cannot be repaired
from here. Containers are only read, never restarted.

## Run

1. *Run runbook* on the page or on a host. Choose the host, the runbook and, where it is open, the service.
2. The form shows every step as the host will carry it out.
3. A runbook that only reads starts at once. One that changes the host is a request: a second person approves
   it, or for a restart a [policy](approvals.md) for *Runbook* does.
4. The host collects it with its next heartbeat. The panel of the run then shows each step and its output.

- The run keeps the steps as they were requested. A later change of the runbook does not change them.
- One run at a time for each host. It waits while another job runs on the host.
- An approval is valid for one hour. A request that nobody decides closes after 7 days.
- A policy that forbids service restarts also forbids runbooks with a restart, and one that asks a person for
  restarts also does so here. What is high risk, for example a host in production or a database, always needs a person.
- Everything but a restart always needs a person. A policy can forbid it, but not approve it.
- A restart has no way back. The steps after it check the result; they do not undo it.

Needs agent 0.7 on a host with systemd, and 0.10 to turn services on or off, make room or set the clock. For other hosts a run is refused with this reason.

## Own runbooks

*Add runbook*, or *Make a copy* of one from the library. Leave the service empty where each run should choose it.
Every change makes a new version, and *Details* shows all of them with their author. The runbooks that come with
the platform cannot be changed.

## What is stored

Output can hold what programs write to their log, so

- known forms of passwords, tokens, keys, email addresses and card numbers are replaced before it is stored.
  This does not find every secret;
- each step keeps at most its last 16 KB;
- it is deleted after `retention.runbook_output_days` (30). The run stays, with which steps worked;
- alerts name the step that failed, never what it printed;
- the AI reads it only when *The AI may read what runbooks printed* is on in *AI Settings*. It is off by default.

A [diagnosis](ai.md#diagnosis) can suggest a runbook. *Prepare* opens the filled-in form; a person sends it. The AI
cannot start or approve one.

## Permissions

| Permission | Allows | Built-in roles |
|---|---|---|
| `runbooks.read` | Library, runs and output | administrator, security analyst, patch operator |
| `runbooks.run` | Run or request, cancel | the same |
| `runbooks.approve` | Approve and reject requests of others | administrator |
| `runbooks.write` | Add, change and delete runbooks | administrator |

Give `runbooks.read` with care: logs can say more than the dashboard does. Users limited to host groups see and
run them on their own hosts.

Audit log: `runbook.*` for the library and `runbook_run.*` for runs. Alerts: `runbook.approval_needed` and
`runbook.failed`.

## API

```
GET, POST   /api/v1/runbooks
PUT, DELETE /api/v1/runbooks/{id}            PUT with the version that you read
GET         /api/v1/runbooks/{id}/versions
GET, POST   /api/v1/runbook-runs             {"agent_id": "...", "runbook_id": "...", "version": 1, "service": "nginx"}
GET         /api/v1/runbook-runs/{id}        with the output
POST        /api/v1/runbook-runs/{id}/approve, /reject, /cancel
```

`GET /api/v1/alerts/{id}/fix` gives the steps and actions for an alert, or `null` if it has none. Needs
`notifications.read`.

Steps in JSON: `{"step": "service_log", "service": "{service}", "lines": 200}`. `{service}` stands where a run
names the service.

## Not covered

- No run starts by itself, from an alert or on a schedule.
- No step deletes files, changes a configuration or signs in to a database.
- The configuration test of Nginx runs as root and can create log files that are missing.
