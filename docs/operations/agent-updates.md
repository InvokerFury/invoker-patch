# Agent self-update

Agents can replace their own binary with a **signed release**. The design
keeps one rule from ADR-0004: the server can never make an agent run code
that the operator did not approve.

## Trust model

| Key | Held by | Signs | Trusted by |
|---|---|---|---|
| Job key | server (`pki/`) | each job | agents (pinned at enrollment) |
| Release key | operator, **offline** | each release manifest | server (`agent.release_keys`) and every agent (`release_keys` in `agent.toml`) |

The server checks a release's signature on upload, and each agent checks it
again against its **own** configured keys before installing. A compromised
server can queue an update job, but it cannot produce a release that an agent
accepts. This was tested: a release signed by a key that only the server
trusted was refused by the agent with "release signature does not match any
trusted release key".

An agent with an empty `release_keys` list refuses every update.

## Publishing a release

On the machine that holds the release key:

```sh
invoker-api agent-release keygen --out release.key     # once; prints the public key
invoker-api agent-release sign --key release.key \
    --binary ./invoker-agent --version 0.10.0 --out release.json
curl -H "Authorization: Bearer $INVOKER_API_TOKEN" -H 'Content-Type: application/json' \
    --data-binary @release.json https://patch.example.com/api/v1/agent-releases
```

- Put the public key in `agent.release_keys` on the server and in
  `release_keys` in each `agent.toml` (`install-agent.sh --release-key <key>`).
- `--version` must equal what `invoker-agent --version` prints; the agent
  smoke-tests the new binary and refuses a mismatch.
- The processor type is read from the binary. For a fleet with x86_64 and ARM
  hosts, sign and upload both agent builds; each host is offered only its own.
- To rotate keys, add the new public key everywhere, sign new releases with
  it, then remove the old key.

Roll a release out from **Agent updates** in the dashboard or with
`POST /api/v1/agent-releases/{id}/rollout` (optionally `agent_ids`). Hosts on
another architecture, on the same or a newer version, or with an update
already in progress are skipped. **Withdraw** stops offering a release and
cancels its queued jobs. Both need the `agents.update` permission
(administrators only by default) and are audited.

## What an agent does

1. The agent service receives the signed `update_agent` job, verifies the
   release (signature with a local key, target, strictly newer version),
   downloads the binary over mTLS (the server serves it only to an agent with
   a queued or running job for that release) and checks size and SHA-256.
2. `invoker-agent-exec@<job>.service` verifies everything again, runs the new
   binary's `--version`, keeps the current binary as
   `invoker-agent.previous`, swaps the new one in with an atomic rename and
   restarts `invoker-agent.service`.
3. The new agent is on probation. Its first accepted heartbeat completes the
   job as succeeded.
4. Rollback, using the previous binary through
   `invoker-agent-rollback.service`:
   - when the new agent keeps crashing (5 starts in 10 minutes, then
     `OnFailure=`), or
   - when it has not reached the server within 10 minutes.
   The restored agent reports the job as failed with the reason.

Downgrades are refused. To go back to an older version, sign it again with a
higher version number.

## Tested

CI repeats the first two cases on every pull request with the shipped systemd
units, on Ubuntu 24.04 and Rocky Linux 9.5, x86_64 and aarch64
(`tests/install/e2e.py`).

| Case | Result |
|---|---|
| 0.1.0 → 0.99.0 on both hosts | confirmed by the server within 18 s |
| 0.99.1 that crashes on start | start limit reached, `invoker-agent-rollback.service` restored 0.99.0; both jobs failed with a reason within 39 s |
| release signed by a key only the server trusts (sandbox without systemd) | refused by the agent before download; nothing changed |

## Limitations

- The probation check runs on failed heartbeats; an agent that hangs
  completely without crashing is not rolled back (systemd keeps it running).
- An agent older than this feature cannot update itself; install the first
  self-updating version with `install-agent.sh`.
