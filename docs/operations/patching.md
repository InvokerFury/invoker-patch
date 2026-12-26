# Patch jobs

How Invoker Patch applies OS updates, and the safeguards at each step.

## Lifecycle

| Step | Who | What happens |
|---|---|---|
| 1. Create | `patches.plan` | Choose hosts and a selection: all updates, security updates, kernel, packages, vendor advisories, CVEs, or packages to install or remove. CVEs (and advisories on Debian/Ubuntu) are resolved per host into the packages that fix them. |
| 2. Plan | agents | Every host runs a **dry-run** (`dnf --assumeno` / `apt-get -s`) and reports the exact transaction plus a SHA-256 digest of it. Nothing is changed. |
| 3. Review | anyone with `patches.read` | Per-host package changes, removals, failures to plan. |
| 4. Approve | `patches.approve` | Must be a **different user** from the creator (unless `patching.allow_self_approval`). Plans that remove packages need a job created with `allow_removals`. Jobs that may reboot need an approver with `reboot.authorize` who ticks the authorization. The approval records the digest approved for every host. |
| 5. Start | `patches.execute` | Hosts are ordered by criticality (lowest first) and split into a canary batch and batches. |
| 6. Roll out | worker | Inside the maintenance window, the worker hands each host a signed **apply** job carrying its approved digest. The canary batch must be verified, back from its reboot and healthy before the next batch starts; no more than `max_parallel` hosts run at once. |
| 7. Apply | agent | The agent re-simulates first and refuses (`plan_changed`) if the transaction differs from the approved digest, would remove packages that were not allowed, or `/` or `/var` has less than 500 MiB free. It records the package database before and after. |
| 8. Verify | worker | After a fresh inventory, every planned build must be installed (and removals gone). Exit code 0 alone never verifies a host. |
| 9. Reassess | worker | Patched hosts are queued for a new vulnerability assessment; findings are marked fixed only by that assessment. |
| 10. Reboot | worker | Only when the job allows reboots, the approver authorised them, the packages are verified and the host reports that it needs one. |
| 11. Check health | agent, worker | The host must come back from its reboot and pass the [health checks](health-checks.md) of its groups. Only then it is **Verified** and the next batch starts; otherwise it is **Health failed** and counts as a failure. |

Every step is written to the audit log (`patch_job.*`, `patch_target.*`, `agent_job.*`).

## Safety limits

- Hosts accept only typed, Ed25519-signed operations addressed to them, signed with the key pinned at enrollment. There is no remote shell.
- `max_failures` (default 0): once more hosts than this fail, hosts not yet started are skipped and the job stops.
- `apply_timeout_minutes` (default 120): a host that does not report in time is marked `timed_out`. If its result arrives later it is still recorded and verified, and the job's final status is recomputed.
- A dry-run that is collected but never answered fails after its deadline plus 30 minutes.
- Cancelling withdraws queued work. A host already applying is not interrupted, because breaking a package transaction is unsafe; it finishes and is verified.
- Re-planning voids the approval.
- **Installing** needs exact package names; a name that only matches something else fails the plan.
- **Removing** needs `allow_removals`. Only installed names are accepted, dependents appear in the plan, dependencies that become unused stay, and configuration files are kept on Debian/Ubuntu.
- The agent refuses any transaction, whatever was approved, that would remove packages a host needs to boot, be reached or be managed (for example `systemd`, `glibc`/`libc6`, `openssh-server`, `sudo`, the package manager, the boot loader). Install and remove jobs also may not remove kernels.
- Kernel jobs upgrade the installed kernel packages (on Debian/Ubuntu the metapackages such as `linux-image-generic`). The new kernel is used after a reboot.

## Retrying failed hosts

Nothing is retried automatically: a failed package transaction needs a look first. **Retry failed hosts** (`POST /patch-jobs/{id}/retry`) creates a new job with the same settings for the hosts that failed, could not be planned or were skipped. It is planned and approved again.

Kernel, install and remove jobs need an agent of the same release as the server; an older agent cannot read them and its plan times out.

## Which updates a dry-run sees

A dry-run first downloads the current package list of the host's repositories, even when the cached list has not expired. If that fails, the dry-run fails instead of planning with an old list.

A vendor can publish an advisory before a mirror has the package. The Vulnerabilities tab then shows **Not in repositories** beside the fixed version, with the age of the package list at the last report. When a dry-run for the CVE still finds nothing, the mirror has not received the fix.

"Security updates only" installs what the repositories mark as security updates (`dnf upgrade --security`). Some mirrors offer a fix without marking it. Select the CVE to install those.

## Services that need a restart

Installing a fixed library does not change programs that already run: they keep the old code in memory until they restart. A finding can therefore be fixed on disk while a service is still exposed.

With every inventory the agent looks for running systemd services whose program or shared libraries were replaced on disk. They are shown as **Restart needed** on the Services tab of the host, counted on its overview, and linked from verified hosts of a patch job. The count is the state now, not at the time of the job.

- Nothing is restarted automatically, and findings are not reopened for it: findings follow the installed package version.
- [Request a restart](service-restarts.md) on that tab, restart the services yourself, or reboot the host. For `dbus`, `dbus-broker` and `systemd-logind` a reboot is the safe choice.
- After a restart the host reports again within about 5 minutes. A service that becomes outdated outside a patch job shows with the next inventory (hourly by default).
- Not covered: containers, programs started from a login session or by cron, services in their own root directory, and scripts (for example Python or Java code), because only mapped program files leave a trace.
- **Not checked** means an older agent, or a host where `systemd-run` could not start the check.

The check reads `/proc/<pid>/maps`, which needs `CAP_SYS_PTRACE`. The agent service does not hold that capability; it starts the check as a short transient unit without network access and with a read-only file system.

## Maintenance windows

Weekly windows: days (ISO 1 = Monday … 7 = Sunday), local start time, duration (15 minutes to 24 hours) and UTC offset (e.g. +420 for WIB). Windows may cross midnight. Hosts are only handed an apply job while the window is open, and must collect it before the window closes. A disabled window pauses its jobs.

## Patch schedules

*Patch jobs > Schedules* creates and plans a job for a host group daily, weekly or monthly, in a time zone you choose. **A schedule never installs anything by itself.** Its job is an ordinary one: every host runs a dry-run, and a second person approves the plans.

| Setting | Meaning |
|---|---|
| Updates | Security updates, all updates or the kernel. Named packages, CVEs, installs and removals stay manual. |
| Plan | When the job is created. Choose a few hours to a day before the window: a host refuses to install (`plan_changed`) when its updates changed after the approval. |
| Maintenance window | When hosts may install. |
| Start when approved | The approval also starts the job, which then waits for its window. Needs a window, so an approval in working hours does not patch at once. Without this, someone with `patches.execute` starts the job. |

- Changing a schedule needs `maintenance.write` and `patches.plan`; *Start when approved* also needs `patches.execute`. An approver of such a job does not need that permission.
- Jobs are created in the name of the user who last saved the schedule. That user cannot approve them. If the user is deactivated or loses the permissions, runs fail until someone else saves the schedule.
- The job covers the hosts that are in the group when it is created. Revoked hosts, and hosts without an inventory, are left out.
- A job that nobody approved is cancelled when the next run creates a new one. A run is skipped while the previous job is approved or running.
- `patch.approval_needed` tells approvers that plans are ready, for jobs created by hand too. `patch.schedule_missed` says why a run created no job. Add both to an alert rule to receive them.
- Runs missed while the worker was down are made up for once.
- A group or window that a schedule uses cannot be deleted. Deleting a schedule keeps its jobs.

## Rollback: what is and is not possible

Rollback is **not** universally supported, and Invoker Patch does not attempt it automatically.

- **DNF/YUM (RHEL family):** `dnf history undo` can revert a transaction only if the previous package builds are still available in the enabled repositories (or the local cache). Vendor repositories often keep older builds, but not always. Kernels are installed side by side, so the previous kernel stays bootable.
- **APT (Debian/Ubuntu):** there is no transaction undo. Downgrading needs the old versions in the archive or `/var/cache/apt/archives`, and maintainer scripts (database migrations, configuration changes) are not reversed.
- **Neither** reverts configuration file changes, data migrations made by package scripts, or services restarted during the update.

Recommended: snapshot VMs or file systems before patching critical hosts, use a canary batch, and keep `max_failures` at 0 for production.

## Configuration

```toml
[patching]
# Allow the creator of a job to approve it (not recommended).
allow_self_approval = false
# How long hosts have to collect and answer a dry-run.
dry_run_deadline_minutes = 60
```

## Slow RPM mirrors

dnf keeps using a mirror as long as it delivers 1 kB/s, so one bad mirror can
hold a dry-run until it fails with "dnf timed out after 900s". No package has
changed at that point. Use a nearby or internal mirror, or make dnf switch
sooner in `/etc/dnf/dnf.conf` on the host:

```ini
minrate=100k
timeout=15
```

Pick a `minrate` below the host's real bandwidth, otherwise every mirror fails.
