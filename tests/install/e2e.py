#!/usr/bin/env python3
"""End-to-end check of a real installation prepared by setup.sh.

Enrolls two hosts through install-agent.sh, patches both with a second
person's approval, then updates the agents and lets a broken agent release
roll back. Only for throwaway machines.
"""
import atexit, json, pathlib, re, subprocess, sys, threading, time
import urllib.error

from common import BASE, NAME, WORK, Api, run, step, wait

ROOT = pathlib.Path(__file__).resolve().parents[2]
ART = pathlib.Path(sys.argv[1]).resolve()
ROCKY = ["docker", "exec", "rocky-host"]

admin, approver = Api("admin"), Api("approver")


def host(name):
    items = admin("GET", "/hosts?limit=50")["items"]
    return next((h for h in items if h["hostname"] == name), None)


step("live updates arrive through nginx")
LIVE = []


def listen():
    with admin.http.open(f"{BASE}/api/v1/events", timeout=60) as r:
        for line in r:
            if line.startswith(b"data: "):
                LIVE.append(line[6:].decode().strip())


threading.Thread(target=listen, daemon=True).start()
wait("the stream is open", lambda: (len(LIVE) > 0, LIVE), 30)

step("enroll both hosts with install-agent.sh")
token = admin("POST", "/enrollment-tokens", {"name": "install test", "max_uses": 2, "expires_in_hours": 1})
common = ["--server", BASE, "--ca-fingerprint", token["ca_fingerprint"], "--release-key", (WORK / "release.pub").read_text().strip()]
env = f"INVOKER_ENROLL_TOKEN={token['secret']}"
run(["env", env, ROOT / "deploy/scripts/install-agent.sh", "--binary", ART / "invoker-agent", "--api-ca-file", WORK / "ca.pem", *common])
run(["docker", "exec", "-e", env, "rocky-host", "/opt/invoker/deploy/scripts/install-agent.sh",
     "--binary", "/opt/invoker/invoker-agent", "--api-ca-file", "/opt/invoker/ca.pem", *common])
UBUNTU = run(["hostname"])
HOSTS = {UBUNTU: [], "rocky-host": ROCKY}


def reported(name):
    h = host(name)
    return bool(h and h["online"] and h["updates_state"]), h


for name in HOSTS:
    h = wait(f"{name} reports its inventory", lambda: reported(name), 120)
    print(f"    {h['os_name']}, agent {h['agent_version']}, updates {h['update_count']} ({h['security_update_count']} security), state {h['updates_state']} {h['updates_error'] or ''}")
    assert h["updates_state"] == "ok", h
wait("the stream announced the hosts", lambda: (any("hosts" in t.split(",") for t in LIVE[1:]), LIVE), 15)
rocky_id, ubuntu_id = host("rocky-host")["id"], host(UBUNTU)["id"]
for name, expected in ((UBUNTU, {"nginx", "invoker-api", "invoker-agent"}), ("rocky-host", {"invoker-agent"})):
    listed = admin("GET", f"/hosts/{host(name)['id']}/services")["services"]
    running = {s["name"] for s in listed if s["state"] == "running"}
    print(f"    {name}: {len(running)} running services, failed: {[s['name'] for s in listed if s['state'] == 'failed']}")
    assert expected <= running, running
assert host("rocky-host")["security_update_count"] > 0


# From inside the sandbox of the agent's unit, two minutes after the start at the latest.
def measured(name):
    m = admin("GET", f"/hosts/{host(name)['id']}/metrics?range=1h")
    return m["level"] in ("ok", "warning", "critical"), m


for name in HOSTS:
    s = wait(f"{name} sends resource metrics", lambda: measured(name), 180)["sample"]
    print(f"    {name}: CPU {s['cpu']['used']}% on {len(s['cpu']['cores'])} cores, filesystems {[f['mount_point'] for f in s['filesystems']]}, interfaces {[i['name'] for i in s['interfaces']]}")
    assert s["memory"]["total_bytes"] > 0 and s["cpu"]["cores"] and s["interfaces"], s
    # Its root is read-only inside the sandbox, and still a disk that can fill up.
    assert name != UBUNTU or "/" in [f["mount_point"] for f in s["filesystems"]], s

step("rocky-host reaches the server and its repositories through a proxy")
PROXY_LOG = WORK / "proxy.log"
gateway = run(["docker", "network", "inspect", "bridge", "-f", "{{(index .IPAM.Config 0).Gateway}}"])
proxy = subprocess.Popen([sys.executable, ROOT / "tests/install/proxy.py", gateway, "3128", PROXY_LOG, "agent:p@ss/1"])
atexit.register(proxy.kill)
AGENT_TOML = "/etc/invoker-agent/agent.toml"
through = f"http://agent:p%40ss%2F1@{gateway}:3128"
run(["docker", "exec", "-e", f"INVOKER_AGENT_PROXY={through}", "-e", f"INVOKER_PACKAGE_PROXY={through}", "rocky-host",
     "/opt/invoker/deploy/scripts/install-agent.sh", "--upgrade", "--binary", "/opt/invoker/invoker-agent",
     "--no-proxy", "localhost,internal.example"])
assert run([*ROCKY, "stat", "-c", "%a", AGENT_TOML]) == "600"


def proxied():
    return set(PROXY_LOG.read_text().split("\n")) - {""} if PROXY_LOG.exists() else set()


wait("the agent uses it", lambda: (f"CONNECT {NAME}:8443" in proxied(), sorted(proxied())), 60)
seen_at = host("rocky-host")["last_seen_at"]
wait("the host still reports", lambda: ((t := host("rocky-host")["last_seen_at"]) > seen_at, t), 150)

step("install-agent.sh --upgrade replaces program and units, and keeps the identity")
for cmd, src in [([], ROOT), (ROCKY, "/opt/invoker")]:
    binary = f"{src}/invoker-agent" if cmd else ART / "invoker-agent"
    unit = "/etc/systemd/system/invoker-agent-exec@.service"
    before = run([*cmd, "sha256sum", "/var/lib/invoker-agent/agent.key", "/etc/invoker-agent/agent.toml"])
    run([*cmd, "sh", "-c", f"echo '# old unit' > {unit}"])
    run([*cmd, f"{src}/deploy/scripts/install-agent.sh", "--upgrade", "--binary", binary])
    assert "exec-job" in run([*cmd, "cat", unit])
    assert before == run([*cmd, "sha256sum", "/var/lib/invoker-agent/agent.key", "/etc/invoker-agent/agent.toml"])
    assert run([*cmd, "systemctl", "is-active", "invoker-agent"]) == "active"

step("a revoked host enrolls again with --reenroll and keeps its history")
admin("POST", f"/hosts/{rocky_id}/revoke")
revoked = host("rocky-host")
assert revoked["status"] == "revoked"
token = admin("POST", "/enrollment-tokens", {"name": "enroll again", "max_uses": 1, "expires_in_hours": 1})
again = ["docker", "exec", "-e", f"INVOKER_ENROLL_TOKEN={token['secret']}", "rocky-host", "/opt/invoker/deploy/scripts/install-agent.sh",
         "--binary", "/opt/invoker/invoker-agent", "--api-ca-file", "/opt/invoker/ca.pem", *common]
key = run([*ROCKY, "sha256sum", "/var/lib/invoker-agent/agent.key"])
refused = subprocess.run([str(c) for c in again], text=True, capture_output=True)
assert refused.returncode == 2 and "--reenroll" in refused.stderr, refused
assert key == run([*ROCKY, "sha256sum", "/var/lib/invoker-agent/agent.key"])
run([*again, "--reenroll"])
assert key != run([*ROCKY, "sha256sum", "/var/lib/invoker-agent/agent.key"])
back = wait("the host is online again", lambda: ((h := host("rocky-host"))["online"] and h["last_seen_at"] > revoked["last_seen_at"], h), 120)
assert back["id"] == rocky_id

step("vulnerabilities of the Rocky Linux host from the live advisory feed")


def findings(status):
    return admin("GET", f"/hosts/{rocky_id}/vulnerabilities?status={status}&limit=1")["total"]


wait("Rocky advisories are synchronised and assessed", lambda: ((n := findings("open")) > 0, n), 420)
before = findings("open")
print(f"    open findings: {before}")


def patch(name, agent_id, selection):
    step(f"patch {name}: {selection}")
    job = admin("POST", "/patch-jobs", {"name": f"install test {name}", "agent_ids": [agent_id], "selection": selection})
    path = f"/patch-jobs/{job['id']}"

    def reach(*states):
        def probe():
            j = admin("GET", path)
            slim = {k: j[k] for k in ("status", "status_detail", "targets")}
            stuck = j["status"] in ("failed", "completed_with_failures", "rejected", "cancelled")
            if stuck and j["status"] not in states:
                detail = admin("GET", f"{path}/targets/{j['targets'][0]['id']}")
                raise SystemExit(f"job ended as {j['status']}: {json.dumps(detail, indent=1)[:6000]}")
            return j["status"] in states, slim
        return probe

    j = wait("plan from the host", reach("awaiting_approval"), 240)
    print(f"    planned changes: {j['targets'][0]['plan_changes']}")
    admin("POST", f"{path}/approve", {}, expect=403)
    print("  ok: the creator cannot approve the job")
    approver("POST", f"{path}/approve", {})
    admin("POST", f"{path}/start")
    j = wait("applied and verified from a new inventory", reach("completed"), 900)
    t = j["targets"][0]
    assert t["status"] == "verified", t
    return admin("GET", f"{path}/targets/{t['id']}")


def versions(cmd):
    return dict(line.split(" ", 1) for line in run(cmd).splitlines())


checks = [{"kind": "service", "name": "nginx"}, {"kind": "port", "port": 443}, {"kind": "port", "port": 9}]
group = admin("POST", "/host-groups", {"name": "web servers"})["id"]
admin("PUT", f"/host-groups/{group}/members", {"agent_ids": [ubuntu_id]})
admin("PUT", f"/host-groups/{group}/health-checks", {"checks": checks})
dpkg = ["dpkg-query", "-W", "-f", "${Package} ${Version}\n", "jq", "libjq1"]
old = versions(dpkg)
health = patch(UBUNTU, ubuntu_id, {"kind": "packages", "names": ["jq", "libjq1"]})["health"]
for phase in ("before", "after"):
    # Nothing listens on port 9, before and after: that is not the update's fault.
    found = {r["check"].get("name") or r["check"]["port"]: r["ok"] for r in health[phase]}
    assert found == {"nginx": True, 443: True, 9: False}, health
print("  ok: health checks before and after patching")
new = versions(dpkg)
print(f"    {old} -> {new}")
assert all(new[p] != old[p] for p in old)

old = set(run([*ROCKY, "rpm", "-qa"]).splitlines())
patch("rocky-host", rocky_id, {"kind": "security"})
new = set(run([*ROCKY, "rpm", "-qa"]).splitlines())
print(f"    {len(new - old)} new builds installed")
mirrors = {l for l in proxied() if NAME not in l}
print(f"    through the proxy: {sorted(mirrors)}")
assert mirrors, "dnf did not use the proxy"
assert new - old
h = wait("no security update left on rocky-host", lambda: ((x := host("rocky-host"))["security_update_count"] == 0, x), 120)


def outdated(name):
    listed = admin("GET", f"/hosts/{host(name)['id']}/services")["services"]
    return {s["name"]: s["outdated_files"] for s in listed if s["outdated_files"]}


for name in HOSTS:
    listed = admin("GET", f"/hosts/{host(name)['id']}/services")["services"]
    assert all(s["outdated_files"] is not None for s in listed if s["state"] == "running"), listed
stale = outdated("rocky-host")
print(f"    services that still use replaced files: {json.dumps(stale)}")
assert stale and "invoker-agent" not in stale
after = wait("reassessment lowers the open findings", lambda: ((n := findings("open")) < before, n), 180)
print(f"    open findings: {before} -> {after}, resolved: {findings('resolved')}")
for f in admin("GET", f"/hosts/{rocky_id}/vulnerabilities?status=open&limit=20")["items"]:
    print("    still open:", json.dumps(f)[:700])

step("services that run a replaced program are reported and restarted on request")
for name, cmd in HOSTS.items():
    # Not a copy of sleep: Rocky images have one coreutils program that looks at
    # the name it is started with.
    unit = "[Service]\\nExecStart=/opt/stale-test -c \"sleep infinity; :\"\\n"
    run([*cmd, "sh", "-c", f"cp /usr/bin/bash /opt/stale-test && printf '{unit}' | tee /etc/systemd/system/stale-test.service > /etc/systemd/system/stale-bad.service"
         " && systemctl daemon-reload && systemctl start stale-test stale-bad && sleep 1"
         # This one runs, but does not survive a restart.
         " && sed -i 's|^ExecStart=.*|ExecStart=/bin/false|' /etc/systemd/system/stale-bad.service && systemctl daemon-reload"
         " && cp /usr/bin/bash /opt/stale-test.new && mv -f /opt/stale-test.new /opt/stale-test"
         " && systemctl restart invoker-agent"])
for name in HOSTS:
    seen = wait(f"{name} reports it", lambda: ("stale-test" in (o := outdated(name)), o), 120)
    assert seen["stale-test"] == ["/opt/stale-test"], seen


def restart(name, services):
    r = admin("POST", "/service-restarts", {"agent_id": host(name)["id"], "services": services})
    path = f"/service-restarts/{r['id']}"
    admin("POST", f"{path}/approve", {}, expect=403)
    approver("POST", f"{path}/approve", {})

    def ended():
        items = admin("GET", f"/service-restarts?agent_id={r['agent_id']}")["items"]
        now = next(x for x in items if x["id"] == r["id"])
        return now["finished_at"] is not None, now

    done = wait(f"{name} answers", ended, 240)
    return done["status"], {x["service"]: x["result"] for x in done["results"]}


for name, cmd in HOSTS.items():
    pid = run([*cmd, "systemctl", "show", "-p", "MainPID", "stale-test"])
    admin("POST", "/service-restarts", {"agent_id": host(name)["id"], "services": ["invoker-agent"]}, expect=422)
    result = restart(name, ["stale-test"])
    assert result == ("completed", {"stale-test": "restarted"}), result
    assert pid != run([*cmd, "systemctl", "show", "-p", "MainPID", "stale-test"])
    result = restart(name, ["stale-bad"])
    assert result == ("failed", {"stale-bad": "failed"}), result
for name, cmd in HOSTS.items():
    wait(f"{name} reports the restart early", lambda: ("stale-test" not in (o := outdated(name)), o), 480)
    run([*cmd, "systemctl", "stop", "stale-test"])

step("services after a server restart")
run(["systemctl", "restart", "invoker-api", "invoker-worker"])
restarted = time.time()


def back():
    try:
        seen = {n: run([*c, "systemctl", "is-active", "invoker-agent"], check=False) for n, c in HOSTS.items()}
        fresh = all(host(n)["online"] for n in HOSTS) and time.time() - restarted > 35
        return fresh and set(seen.values()) == {"active"}, seen
    except (AssertionError, urllib.error.URLError) as e:
        return False, str(e)


wait("server is back and agents are online", back, 120)


def release(version, binary):
    out = WORK / f"release-{version}.json"
    run(["/usr/local/bin/invoker-api", "agent-release", "sign", "--key", WORK / "release.key",
         "--binary", binary, "--version", version, "--out", out])
    rel = admin("POST", "/agent-releases", json.loads(out.read_text()))
    r = admin("POST", f"/agent-releases/{rel['id']}/rollout", {})
    assert len(r["queued"]) == 2, r

    def finished():
        x = next(x for x in admin("GET", "/agent-releases") if x["id"] == rel["id"])
        return x["jobs_succeeded"] + x["jobs_failed"] == 2, x
    return finished


def agent_versions():
    return {n: run([*c, "/usr/local/bin/invoker-agent", "--version"]).split()[-1] for n, c in HOSTS.items()}


step("signed agent update to 0.99.0 on both hosts")
r = wait("both agents confirm the update", release("0.99.0", ART / "invoker-agent-next"), 240)
assert r["jobs_succeeded"] == 2, r
assert set(agent_versions().values()) == {"0.99.0"}, agent_versions()

step("a signed release that crashes is rolled back by systemd")
broken = WORK / "broken-agent"
source = WORK / "broken-agent.c"
source.write_text("""#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "--version")) { puts("invoker-agent 0.99.1"); return 0; }
    return 1;
}
""")
run(["musl-gcc", "-static", "-o", broken, source])
r = wait("both agents report the failed update", release("0.99.1", broken), 420)
assert r["jobs_failed"] == 2, r
assert set(agent_versions().values()) == {"0.99.0"}, agent_versions()
wait("agents are online again", back, 60)

step("a failed service raises an alert, and is turned off and on again from it")
unit = ("[Unit]\\nDescription=Install test service\\n[Service]\\nExecStart=/bin/false\\n"
        "[Install]\\nWantedBy=multi-user.target\\n")
run([*ROCKY, "sh", "-c", f"printf '{unit}' > /etc/systemd/system/install-test.service && systemctl daemon-reload"
     " && systemctl enable install-test"])
run([*ROCKY, "systemctl", "start", "install-test"], check=False)


def alert(state):
    found = [a for a in admin("GET", f"/alerts?kind=host.service_failed&state={state}")["items"]
             if a["title"] == "rocky-host: service install-test failed"]
    return len(found) == 1, [a["id"] for a in found]


def runbook(book, service=None, on="rocky-host"):
    book = next(b for b in admin("GET", "/runbooks") if book in (b["id"], b["name"]))
    r = admin("POST", "/runbook-runs", {"agent_id": host(on)["id"], "runbook_id": book["id"],
                                        "version": book["version"], "service": service})
    path = f"/runbook-runs/{r['id']}"
    assert r["status"] == "requested", r
    admin("POST", f"{path}/approve", expect=403)
    approver("POST", f"{path}/approve")

    def ended():
        now = admin("GET", path)
        return now["finished_at"] is not None, now

    return wait(f"{book['name']}: the host answers", ended, 300)


def unit_state():
    out = run([*ROCKY, "systemctl", "show", "install-test", "-p", "ActiveState,UnitFileState"])
    return dict(line.split("=", 1) for line in out.splitlines())


# Not at the hourly inventory: the agent notices the change at a heartbeat.
found = wait("the failure is reported early and raises an alert", lambda: alert("open"), 480)
fix = admin("GET", f"/alerts/{found[0]}/fix")
off = next(a for a in fix["actions"] if a["label"] == "Turn it off")
assert off["unavailable"] is None and off["service"] == "install-test", fix
done = runbook(off["runbook_id"], "install-test")
assert done["status"] == "completed", done
assert unit_state() == {"ActiveState": "inactive", "UnitFileState": "disabled"}, unit_state()
wait("the alert closes", lambda: alert("resolved"), 480)
run([*ROCKY, "sh", "-c", "sed -i 's|^ExecStart=.*|ExecStart=/usr/bin/sleep infinity|' /etc/systemd/system/install-test.service"
     " && systemctl daemon-reload"])
done = runbook("Turn on a service", "install-test")
assert done["status"] == "completed", done
assert unit_state() == {"ActiveState": "active", "UnitFileState": "enabled"}, unit_state()
done = runbook(off["runbook_id"], "install-test")
assert done["status"] == "failed" and "it runs" in done["results"][-1]["detail"], done
assert unit_state()["ActiveState"] == "active", "a service that runs is left alone"
run([*ROCKY, "systemctl", "disable", "--now", "install-test"])
run([*ROCKY, "sh", "-c", "mkdir -p /var/cache/dnf/x-0123456789abcdef/packages && touch /var/cache/dnf/x-0123456789abcdef/packages/old.rpm"])
done = runbook("Make room on the disk")
assert done["status"] == "completed" and len(done["results"]) == 2, done
assert run([*ROCKY, "sh", "-c", "find /var/cache/dnf -name '*.rpm'"]).strip() == "", "the packages are gone"
done = runbook("Set the clock right", on=UBUNTU)
assert done["status"] == "completed", done

step("service health")
for unit, cmd in [("invoker-api", []), ("invoker-worker", []), ("invoker-agent", []), ("invoker-agent", ROCKY)]:
    show = run([*cmd, "systemctl", "show", unit, "-p", "ActiveState,NRestarts,MemoryPeak,MemoryMax,Result"]).replace("\n", " ")
    print(f"  {'rocky ' if cmd else ''}{unit}: {show}")
    assert "ActiveState=active" in show
    log = run([*cmd, "journalctl", "-u", unit, "--no-pager", "-o", "cat"])
    bad = [l for l in log.splitlines() if re.search(r"SIGSYS|\boom\b|Permission denied|Read-only file system|panicked", l, re.I)]
    assert not bad, "\n".join(bad[:10])
step("a query that runs out of memory does not stop the agent")
# Put a process that keeps allocating into the agent's cgroup, as dnf would be.
def agent_state():
    out = run([*ROCKY, "systemctl", "show", "invoker-agent", "-p", "MainPID,ActiveState,NRestarts,MemoryMax,OOMPolicy"])
    return dict(l.split("=", 1) for l in out.splitlines() if "=" in l)


before = agent_state()
assert before["MemoryMax"] == str(512 << 20) and before["OOMPolicy"] == "continue", before
cgroup = run([*ROCKY, "systemctl", "show", "invoker-agent", "-p", "ControlGroup", "--value"]).strip()
run([*ROCKY, "systemctl", "set-property", "--runtime", "invoker-agent", "MemorySwapMax=0"])
events = f"/sys/fs/cgroup{cgroup}/memory.events"
hog = "x = []\nwhile len(x) < 2048: x.append(bytearray(b'x' * (1 << 20)))"
run([*ROCKY, "sh", "-c", 'echo $$ > "$1/cgroup.procs" && exec /usr/libexec/platform-python -c "$2"', "sh",
     f"/sys/fs/cgroup{cgroup}", hog], check=False)
kills = int(re.search(r"^oom_kill (\d+)", run([*ROCKY, "cat", events]), re.M).group(1))
assert kills >= 1, "the test process was not killed at the memory limit"
time.sleep(3)
after = agent_state()
print(f"  {kills} killed, agent: {after}")
assert after == before, (before, after)
print("install test passed")
