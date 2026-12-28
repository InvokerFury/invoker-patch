#!/usr/bin/env python3
"""Several API servers behind nginx, under load, while parts of them fail.

Starts its own PostgreSQL, API servers, two workers, nginx and simulated hosts
on 127.0.0.1, all in a new directory, and removes them at the end. With --faults
it kills an API server, a worker and PostgreSQL without warning, then takes a
backup and restores it into a second installation. It fails when something does
not recover or a figure of the backup differs.

Needs builds (release, or --bin target/debug) of invoker-api, invoker-worker and invoker-loadgen,
nginx with the stream module, and the PostgreSQL server programs.

usage: run.py [--servers 2] [--agents 500] [--seconds 90 | --faults]
"""

import argparse
import glob
import http.cookiejar
import json
import os
import pathlib
import pwd
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
# Below the ports that Linux gives to outgoing connections (from 32768), which
# could take one of them first.
PG_PORT, WEB, AGENTS = 25433, 26080, 26443
USER, PASSWORD = "load-admin", secrets.token_hex(16)


def nginx_conf(run, n):
    """What docs/deployment/several-servers.md shows, with other ports."""
    web = "\n".join(
        f"    server 127.0.0.1:{WEB + 1 + i} max_fails=1 fail_timeout=5s;" for i in range(n)
    )
    agents = "\n".join(
        f"    server 127.0.0.1:{AGENTS + 1 + i} max_fails=1 fail_timeout=5s;" for i in range(n)
    )
    module = next(iter(glob.glob("/usr/lib*/nginx/modules/ngx_stream_module.so")), None)
    load = f"load_module {module};" if module else ""
    return f"""{load}
daemon off; pid {run}/nginx.pid; error_log {run}/nginx.log warn; worker_processes 1;
events {{ worker_connections 8192; }}
http {{
  access_log off; client_body_temp_path {run}/body; proxy_temp_path {run}/proxy;
  fastcgi_temp_path {run}/f; uwsgi_temp_path {run}/u; scgi_temp_path {run}/s;
  upstream invoker_api {{
{web}
  }}
  server {{
    listen 127.0.0.1:{WEB};
    location / {{
      proxy_pass http://invoker_api;
      proxy_connect_timeout 2s;
      proxy_next_upstream error timeout;
      proxy_set_header X-Forwarded-For $remote_addr;
    }}
  }}
}}
stream {{
  upstream invoker_agents {{
{agents}
  }}
  server {{ listen 127.0.0.1:{AGENTS}; proxy_connect_timeout 2s; proxy_pass invoker_agents; }}
}}
"""


class Installation:
    def __init__(self, args):
        self.args = args
        self.run = pathlib.Path(tempfile.mkdtemp(prefix="invoker-failure-"))
        self.run.chmod(0o755)
        self.bin = pathlib.Path(args.bin).resolve()
        self.children = {}
        self.pgbin = max(
            glob.glob("/usr/lib/postgresql/*/bin") + glob.glob("/usr/pgsql-*/bin"),
            key=lambda p: int("".join(c for c in p if c.isdigit())),
        )

    # PostgreSQL refuses to run as root.
    def pg(self, *cmd):
        prefix = ["runuser", "-u", "postgres", "--"] if os.getuid() == 0 else []
        subprocess.run([*prefix, *cmd], check=True, stdout=subprocess.DEVNULL, cwd="/")

    def pg_ctl(self, *cmd):
        self.pg(f"{self.pgbin}/pg_ctl", "-D", f"{self.run}/pg/data", "-w", *cmd)

    def pg_start(self):
        opts = f"-p {PG_PORT} -c listen_addresses=127.0.0.1 -c unix_socket_directories={self.run}/pg"
        self.pg_ctl("-l", f"{self.run}/pg/log", "-o", opts, "start")

    def url(self, db="invoker"):
        return f"postgres://invoker@127.0.0.1:{PG_PORT}/{db}"

    def sql(self, query, db="invoker"):
        r = subprocess.run(
            ["psql", "-qAtX", self.url(db), "-v", "ON_ERROR_STOP=1", "-c", query],
            check=True, capture_output=True, text=True,
        )
        return r.stdout.strip()

    def env(self, i, state="state", db="invoker"):
        return {
            **os.environ,
            "INVOKER_DATABASE__URL": self.url(db),
            "INVOKER_SERVER__BIND": f"127.0.0.1:{WEB + 1 + i}",
            "INVOKER_SERVER__TRUSTED_PROXY_HOPS": "1",
            "INVOKER_AUTH__COOKIE_SECURE": "false",
            "INVOKER_AGENT__ENABLED": "true",
            "INVOKER_AGENT__BIND": f"127.0.0.1:{AGENTS + 1 + i}",
            "INVOKER_AGENT__PUBLIC_ENDPOINT": f"https://127.0.0.1:{AGENTS}",
            "INVOKER_AGENT__SERVER_NAMES": '["127.0.0.1"]',
            "INVOKER_AGENT__PKI_DIR": f"{self.run}/{state}/pki",
            "INVOKER_SECRETS__KEY_FILE": f"{self.run}/{state}/secrets/master.key",
            "INVOKER_INTEL__WORKER_BIND": f"127.0.0.1:{WEB + 50 + i}",
            **{f"INVOKER_INTEL__{f}__ENABLED": "false" for f in ("KEV", "EPSS", "NVD", "ORACLE", "OSV")},
        }

    def start(self, name, cmd, env=None):
        log = open(self.run / f"{name}.log", "ab")
        self.children[name] = subprocess.Popen(cmd, env=env, stdout=log, stderr=log)

    def start_api(self, i, **kw):
        self.start(f"api{i}", [self.bin / "invoker-api", "serve"], self.env(i, **kw))

    def start_worker(self, i):
        self.start(f"worker{i}", [self.bin / "invoker-worker", "run"], self.env(10 + i))

    def kill(self, name, sig=signal.SIGKILL):
        p = self.children.pop(name)
        p.send_signal(sig)
        p.wait(30)

    def setup(self):
        (self.run / "pg").mkdir()
        if os.getuid() == 0:
            os.chown(self.run / "pg", pwd.getpwnam("postgres").pw_uid, -1)
        self.pg(f"{self.pgbin}/initdb", "-D", f"{self.run}/pg/data", "-U", "invoker", "-A", "trust")
        self.pg_start()
        self.sql("CREATE DATABASE invoker", "postgres")
        env = self.env(0)
        subprocess.run([self.bin / "invoker-api", "migrate"], env=env, check=True, capture_output=True)
        subprocess.run(
            [self.bin / "invoker-api", "create-admin", "--username", USER],
            env=env, input=PASSWORD + "\n", text=True, check=True, capture_output=True,
        )
        # The first server creates the keys, the others use a copy (here the same files).
        self.start_api(0)
        wait_for("the first API server", lambda: ready(WEB + 1))
        for i in range(1, self.args.servers):
            self.start_api(i)
        for i in range(2):
            self.start_worker(i)
        (self.run / "nginx.conf").write_text(nginx_conf(self.run, self.args.servers))
        self.start("nginx", ["nginx", "-c", self.run / "nginx.conf"])
        for i in range(self.args.servers + 1):
            wait_for("API", lambda p=WEB + i: ready(p))

    def cpu(self, name):
        with open(f"/proc/{self.children[name].pid}/stat") as f:
            fields = f.read().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")

    def stop(self):
        for p in self.children.values():
            p.terminate()
        for p in self.children.values():
            try:
                p.wait(20)
            except subprocess.TimeoutExpired:
                p.kill()
        try:
            self.pg_ctl("-m", "immediate", "stop")
        except subprocess.CalledProcessError:
            pass


def ready(port):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health/ready", timeout=3) as r:
            return r.status == 200
    except OSError:
        return False


def wait_for(what, check, secs=60):
    start = time.monotonic()
    while time.monotonic() - start < secs:
        if check():
            return time.monotonic() - start
        time.sleep(0.2)
    raise SystemExit(f"FAILED: {what} did not come within {secs} s")


class Browser:
    """A dashboard that is open: asks through the balancer five times a second."""

    def __init__(self, port=WEB):
        self.base = f"http://127.0.0.1:{port}/api/v1"
        jar = http.cookiejar.CookieJar()
        self.http = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        self.csrf = self.call("/auth/login", {"username": USER, "password": PASSWORD})["csrf_token"]
        self.samples, self.on = [], True

    def call(self, path, body=None):
        headers = {"content-type": "application/json", "x-csrf-token": getattr(self, "csrf", "")}
        data = json.dumps(body).encode() if body is not None else None
        with self.http.open(urllib.request.Request(self.base + path, data, headers), timeout=10) as r:
            return json.load(r)

    def watch(self):
        while self.on:
            start = time.monotonic()
            try:
                self.call("/overview")
                error = None
            except (OSError, urllib.error.HTTPError) as e:
                error = str(e)
            self.samples.append((start, time.monotonic() - start, error))
            time.sleep(0.2)

    def errors_since(self, start):
        return [s for s in self.samples if s[0] >= start and s[2]]


def faults(inst, browser, log):
    def online():
        return int(inst.sql("SELECT count(*) FROM agents WHERE last_seen_at > now() - interval '15 seconds'"))

    all_online = lambda: online() == inst.args.agents
    wait_for("every host", all_online, 90)

    at = time.monotonic()
    inst.kill("api0")
    time.sleep(12)
    wait_for("every host on the other server", all_online)
    log["API server killed"] = {"failed dashboard requests": len(browser.errors_since(at))}
    inst.start_api(0)
    wait_for("the API server", lambda: ready(WEB + 1))

    # Work of a worker that dies is taken over when its claim ends.
    inst.sql("UPDATE agents SET assessment_requested_at = now()")
    wait_for("work under way", lambda: inst.sql(
        "SELECT count(*) FROM agents WHERE assessment_requested_at IS NULL") != "0", 90)
    at = time.monotonic()
    inst.kill("worker0")
    left = lambda: inst.sql("SELECT count(*) FROM agents WHERE assessment_requested_at IS NOT NULL")
    n = left()
    # The claims of the dead worker end after 10 minutes. Here they end now.
    inst.sql("UPDATE agents SET assessment_claimed_until = now() WHERE assessment_requested_at IS NOT NULL")
    wait_for("the other worker", lambda: left() == "0", 120)
    log["worker killed"] = {"hosts left to assess": int(n), "done after s": round(time.monotonic() - at, 1)}
    inst.start_worker(0)
    wait_for("the worker", lambda: ready(WEB + 60))

    before = inst.sql("SELECT count(*) FROM audit_logs")
    inst.pg_ctl("-m", "immediate", "stop")
    at = time.monotonic()
    time.sleep(6)
    try:
        browser.call("/overview")
        raise AssertionError("the dashboard answers without a database")
    except urllib.error.HTTPError as e:
        assert e.code == 503, f"HTTP {e.code} without a database"
    assert not ready(WEB + 1), "a server without a database says that it is ready"
    inst.pg_start()
    back = time.monotonic()
    wait_for("the dashboard", lambda: browser.samples[-1][2] is None and browser.samples[-1][0] > back)
    log["PostgreSQL killed"] = {"dashboard back after s": round(time.monotonic() - back, 1)}
    time.sleep(8)
    wait_for("every host after the database", all_online)
    assert int(inst.sql("SELECT count(*) FROM audit_logs")) >= int(before), "audit records are lost"
    dead = [n for n, p in inst.children.items() if p.poll() is not None and n != "loadgen"]
    assert not dead, f"ended by itself: {dead}"


def restore(inst, log):
    """The way of docs/operations/disaster-recovery.md, on another database."""
    for name in [n for n in inst.children if n != "nginx"]:
        inst.kill(name, signal.SIGTERM)
    scripts, out = ROOT / "deploy/scripts", inst.run / "backup"
    env = lambda db: {**os.environ, "DATABASE_URL": inst.url(db)}
    quiet = {"check": True, "stdout": subprocess.DEVNULL}
    subprocess.run([scripts / "backup.sh", "--state", inst.run / "state", out], env=env("invoker"), **quiet)
    dump, state = next(out.glob("invoker-2*.dump")), next(out.glob("invoker-state-*.tar.gz"))
    inst.sql("CREATE DATABASE restored", "postgres")
    at = time.monotonic()
    subprocess.run([scripts / "restore.sh", dump], env=env("restored"), **quiet)

    # Without its keys the restored server must not start and make new ones.
    lost = inst.env(0, state="lost", db="restored")
    r = subprocess.run([inst.bin / "invoker-api", "serve"], env=lost, capture_output=True, text=True, timeout=30)
    assert r.returncode != 0 and "missing" in r.stderr, f"started without keys: {r.stderr[-500:]}"
    assert not (inst.run / "lost/pki/agent-ca.key").exists()

    subprocess.run([scripts / "restore.sh", "--state", inst.run / "restored", state], **quiet)
    tables = inst.sql("SELECT string_agg(format('SELECT %L, count(*), md5(string_agg(md5(t::text), %L ORDER BY md5(t::text))) FROM %I t', "
                      "relname, '', relname), ' UNION ALL ' ORDER BY relname) FROM pg_class "
                      "WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p') AND NOT relispartition")
    a, b = (sorted(inst.sql(tables, db).splitlines()) for db in ("invoker", "restored"))
    differ = [x for x, y in zip(a, b) if x != y]
    assert len(a) == len(b) > 50 and not differ, f"differ: {differ}"
    inst.start_api(0, state="restored", db="restored")
    wait_for("the restored server", lambda: ready(WEB + 1))
    hosts = Browser(WEB + 1).call("/overview")
    log["restore"] = {"tables compared": len(a), "running after s": round(time.monotonic() - at, 1),
                      "dump MB": round(dump.stat().st_size / 1e6, 1), "overview answers": bool(hosts)}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--servers", type=int, default=2)
    ap.add_argument("--agents", type=int, default=500)
    ap.add_argument("--seconds", type=int, default=90, help="of load, without --faults")
    ap.add_argument("--heartbeat", type=int, default=5)
    ap.add_argument("--faults", action="store_true")
    ap.add_argument("--bin", default=ROOT / "target/release")
    ap.add_argument("--keep", action="store_true", help="keep the directory with the logs")
    args = ap.parse_args()
    if args.faults and args.servers < 2:
        ap.error("--faults needs two servers")
    inst, log, ok = Installation(args), {}, False
    try:
        inst.setup()
        browser = Browser()
        token = browser.call("/enrollment-tokens", {"name": "load", "max_uses": args.agents})["secret"]
        cmd = [inst.bin / "invoker-loadgen", "--server", f"http://127.0.0.1:{WEB}", "--agents", args.agents,
               "--duration-secs", 86400 if args.faults else args.seconds, "--heartbeat-secs", args.heartbeat, "--metrics-secs", args.heartbeat,
               "--out", inst.run / "load.json"]
        inst.start("loadgen", [str(c) for c in cmd], {**os.environ, "INVOKER_LOADGEN_TOKEN": token})
        threading.Thread(target=browser.watch, daemon=True).start()
        if args.faults:
            faults(inst, browser, log)
            inst.kill("loadgen")
        else:
            inst.children["loadgen"].wait(args.seconds + 300)
            load = json.loads((inst.run / "load.json").read_text())
            log["hosts"] = {k: load[k] for k in ("heartbeat", "metrics", "inventory")}
        browser.on = False
        times = sorted(s[1] * 1000 for s in browser.samples if not s[2])
        log["dashboard"] = {"requests": len(browser.samples), "failed": len(browser.errors_since(0)),
                            "p50 ms": round(times[len(times) // 2], 1), "p99 ms": round(times[len(times) * 99 // 100], 1)}
        log["API CPU s"] = {n: round(inst.cpu(n), 1) for n in inst.children if n.startswith("api")}
        if args.faults:
            restore(inst, log)
        ok = True
    finally:
        inst.stop()
        print(json.dumps(log, indent=1))
        if ok and not args.keep:
            shutil.rmtree(inst.run)
        else:
            for f in [] if ok else sorted(inst.run.glob("*.log")):
                print(f"== {f.name}", *f.read_text(errors="replace").splitlines()[-15:], sep="\n", file=sys.stderr)
            print(f"logs: {inst.run}", file=sys.stderr)


if __name__ == "__main__":
    main()
