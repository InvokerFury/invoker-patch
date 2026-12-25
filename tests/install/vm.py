#!/usr/bin/env python3
"""Checks an installation that vm.sh made in a virtual machine, from outside.

Enrolls the machine as its own first host, updates its kernel through a patch
job, lets the job reboot it, and checks that everything comes back.
"""
import http.client, json, re, sys

from common import BASE, WORK, Api, run, step, wait

METHOD = sys.argv[1]
SSH = ["ssh", "-F", WORK / "ssh.conf", "vm"]


def vm(command, **kw):
    return run([*SSH, command], **kw)


admin, approver = Api("admin"), Api("approver")


def host():
    items = admin("GET", "/hosts?limit=5")["items"]
    return items[0] if items else None


step("enroll the machine as its own first host")
token = admin("POST", "/enrollment-tokens", {"name": "vm test", "max_uses": 1, "expires_in_hours": 1})
vm(f"INVOKER_ENROLL_TOKEN={token['secret']} /opt/src/deploy/scripts/install-agent.sh --binary /root/invoker-agent"
   f" --server {BASE} --ca-fingerprint {token['ca_fingerprint']} --api-ca-file /etc/invoker/tls/ca.pem")
h = wait("it reports its inventory", lambda: (bool((x := host()) and x["online"] and x["updates_state"]), x), 300)
print("    invoker processes:", vm("ps -eo label,comm | grep invoker").replace("\n", ", "))
assert h["updates_state"] == "ok", h
assert h["services_to_restart"] is not None, h
print(f"    {h['os_name']}, kernel {h['kernel_version']}, updates {h['update_count']} ({h['security_update_count']} security)")

docker = admin("GET", f"/hosts/{h['id']}/docker")
if METHOD == "docker":
    # The agent reads the engine from its sandbox, with SELinux enforcing.
    names = {c["name"]: c["state"] for c in docker["containers"]}
    print(f"    Docker {docker['version']}: {names}")
    assert docker["error"] is None and names.get("invoker-patch-api-1") == "running", docker

    step("a stopped Docker stays stopped, although its socket would start it")
    vm("systemctl stop docker.service && systemctl is-active docker.socket")
    seen = json.loads(vm("/usr/local/bin/invoker-agent collect"))["docker"]
    print(f"    the agent says: {seen['error']}")
    assert "not running" in seen["error"], seen
    state = vm("systemctl is-active docker.service || true")
    vm("systemctl start docker.service")
    assert state.strip() == "inactive", state

    def back():
        try:
            return bool(admin("GET", "/hosts?limit=5")["items"]), None
        except (OSError, http.client.HTTPException, SystemExit, AssertionError) as e:
            return False, repr(e)

    wait("the server is back", back, 300)
else:
    assert docker["reported_at"] is None, docker

step("kernel update with an authorised reboot")
checks = [{"kind": "service", "name": "sshd"}, {"kind": "port", "port": 22}]
group = admin("POST", "/host-groups", {"name": "health checks"})["id"]
admin("PUT", f"/host-groups/{group}/members", {"agent_ids": [h["id"]]})
admin("PUT", f"/host-groups/{group}/health-checks", {"checks": checks})
old_kernel, old_boot = vm("uname -r"), vm("cat /proc/sys/kernel/random/boot_id")
assert h["kernel_version"] == old_kernel, h
job = admin("POST", "/patch-jobs", {
    "name": "vm test kernel", "agent_ids": [h["id"]], "selection": {"kind": "kernel"}, "reboot": "if_required"})
path = f"/patch-jobs/{job['id']}"


def reach(state):
    def probe():
        try:
            j = admin("GET", path)
        except (OSError, http.client.HTTPException, SystemExit, AssertionError) as e:
            return False, repr(e)  # the server reboots with its host
        if j["status"] in ("failed", "completed_with_failures", "rejected", "cancelled"):
            raise SystemExit(f"job ended as {j['status']}: {admin('GET', f'{path}/targets/' + str(j['targets'][0]['id']))}")
        return j["status"] == state, {k: j[k] for k in ("status", "status_detail", "targets")}
    return probe


j = wait("plan from the host", reach("awaiting_approval"), 600)
print(f"    planned changes: {j['targets'][0]['plan_changes']}")
approver("POST", f"{path}/approve", {}, expect=422)
print("  ok: the job cannot be approved without authorising the reboot")
approver("POST", f"{path}/approve", {"authorize_reboot": True})
admin("POST", f"{path}/start")
j = wait("applied, verified, back from the reboot and healthy", reach("completed"), 1800)
assert j["targets"][0]["status"] == "verified", j
assert vm("cat /proc/sys/kernel/random/boot_id") != old_boot, "completed before the reboot"
detail = admin("GET", f"{path}/targets/{j['targets'][0]['id']}")
for phase in ("before", "after"):
    found = {r["check"].get("name") or r["check"]["port"]: r["ok"] for r in detail["health"][phase]}
    assert found == {"sshd": True, 22: True}, detail["health"]

step("the machine reboots into the new kernel")


def rebooted():
    boot = vm("cat /proc/sys/kernel/random/boot_id", check=False)
    return bool(boot) and boot != old_boot, boot


wait("it has rebooted", rebooted, 420)


def back():
    try:
        x = host()
    except (AssertionError, OSError, http.client.HTTPException) as e:
        return False, repr(e)
    return x["online"] and x["kernel_version"] == vm("uname -r") and not x["reboot_required"], x


h = wait("server and agent started by themselves and report the new kernel", back, 300)
new_kernel = vm("uname -r")
print(f"    kernel {old_kernel} -> {new_kernel}")
assert new_kernel != old_kernel

step("CIS benchmark scan")
vm("dnf -y -q install openscap-scanner scap-security-guide && systemctl restart invoker-agent")
bench = f"/hosts/{h['id']}/benchmark"


def ready():
    b = admin("GET", bench)
    return b["ready"], b


def scanned():
    s = admin("GET", bench)["scans"][0]
    assert s["status"] != "failed", s
    return s["status"] == "completed", s


print("    content:", wait("the host can be scanned", ready, 180)["content"])
asked = admin("POST", "/benchmarks/scans", {"profile": "cis_level1_server"})
assert asked["queued"] == 1, asked
s = wait("the scan has a result", scanned, 1500)
print(f"    {s['benchmark']}: score {s['score']:.1f}, {s['passed']} passed, {s['failed']} failed")
assert s["passed"] > 50 and s["failed"] > 5, s
# The scan must see the mounts of the host, not of a systemd sandbox.
rules = {r["rule_id"]: r["result"] for r in admin("GET", bench)["rules"]}
tmp_mounted = vm("findmnt -n /tmp >/dev/null && echo yes || echo no") == "yes"
assert (rules["partition_for_tmp"] == "pass") == tmp_mounted, (rules["partition_for_tmp"], tmp_mounted)
assert vm("ls -A /var/lib/invoker-agent | grep -c scan || true") == "0"

step("health after the reboot")
print("   ", vm("getenforce"), vm("firewall-cmd --list-ports"))
assert vm("getenforce") == "Enforcing"
units = ["invoker-agent", "nginx", *(["invoker-api", "invoker-worker"] if METHOD == "systemd" else ["docker"])]
for unit in units:
    show = vm(f"systemctl show {unit} -p ActiveState,NRestarts,Result").replace("\n", " ")
    print(f"    {unit}: {show}")
    assert "ActiveState=active" in show
# ausearch exits 1 when there is nothing to show.
denied = vm("ausearch -m avc,user_avc -ts today 2>/dev/null | grep denied", check=False).splitlines()
print(f"    SELinux denials: {len(denied)}")
for line in denied[:20]:
    print("   ", line)
ours = [x for x in denied if re.search(r'comm="(invoker|nginx|postgres|postmaster)', x)]
assert not ours, ours
print(f"virtual machine test passed: {METHOD}")
