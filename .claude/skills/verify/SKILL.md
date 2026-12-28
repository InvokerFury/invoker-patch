---
name: verify
description: Run Invoker Patch for real and try to break a change in the browser and the API. Use before opening or updating a pull request that changes the API, worker, dashboard, migrations or agent protocol, and whenever asked to check that something works.
---

# Verify a change in the running product

Tests passing is not enough. Use the change the way an operator would, then
try to break it.

## 1. Start

```bash
.claude/skills/verify/up.sh            # 5 simulated hosts, empty database
.claude/skills/verify/up.sh --intel    # hosts with outdated packages and real Rocky advisories
.claude/skills/verify/up.sh --no-web   # reuse the last dashboard build, or API only
```

The first run builds for about 6 minutes: run it in the background or with a
10-minute timeout. Run it again after every code change, because it builds and
starts from an empty database. It only uses its own PostgreSQL and 127.0.0.1.
Never point these scripts at another server.

`alice` and `bob` are administrators, because a patch job needs a second person
to approve it. Passwords, logs and `env.sh` (settings, database address) are in
`/tmp/invoker-verify`.

## 2. Use it

```bash
node .claude/skills/verify/browse.js / /hosts /vulnerabilities
PHONE=1 node .claude/skills/verify/browse.js /hosts
python3 .claude/skills/verify/api.py bob GET /patch-jobs
```

`browse.js` fails on script errors, failed API answers and sideways scrolling.
Open every screenshot and look at it: a page can pass and still be wrong. For a
flow with clicks, copy `browse.js` to `/tmp/invoker-verify` and add the steps.

## 3. Try to break it

Choose what fits the change:

- Empty, very long and non-ASCII input; the same button pressed twice.
- A user without the permission: the control is hidden **and** the API answers 403.
- Reload or go back in the middle of the flow; two users changing the same thing.
- No data yet, and stale data: the page must say so, never show a zero instead.
- Phone width, and the light theme.
- `ERROR` or `panicked` in `api.log` and `worker.log`.

Simulated hosts send heartbeats, inventories, metrics and results of service
checks. They never answer a patch job, so a dry-run stays pending. Real
transactions, systemd and SELinux are covered by `tests/install` in CI; say so
instead of calling them verified.

## 4. Stop and report

```bash
.claude/skills/verify/down.sh          # keeps the screenshots
```

Report what you did, what you saw, what you could not check, and the screenshot
paths. If it did not start, report the error.
