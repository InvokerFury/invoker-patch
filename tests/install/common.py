"""What the installation tests share: the API client and waiting."""
import json, pathlib, ssl, subprocess, time
import http.cookiejar, urllib.error, urllib.request

NAME = "patch.invoker.test"
BASE = f"https://{NAME}"
WORK = pathlib.Path("/opt/invoker-install-test")


def run(cmd, check=True, **kw):
    r = subprocess.run([str(c) for c in cmd], text=True, capture_output=True, **kw)
    if check and r.returncode:
        raise SystemExit(f"{cmd} exited {r.returncode}\n{r.stdout}\n{r.stderr}")
    return r.stdout.strip()


class Api:
    def __init__(self, user):
        ctx = ssl.create_default_context(cafile=WORK / "ca.pem")
        self.http = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        )
        self.csrf = None
        password = (WORK / f"{user}.pw").read_text()
        me = self("POST", "/auth/login", {"username": user, "password": password})
        self.csrf = me["csrf_token"]

    def __call__(self, method, path, body=None, expect=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(f"{BASE}/api/v1{path}", data, method=method)
        req.add_header("Content-Type", "application/json")
        if self.csrf:
            req.add_header("X-CSRF-Token", self.csrf)
        try:
            with self.http.open(req, timeout=60) as r:
                status, raw = r.status, r.read()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read()
        ok = status == expect if expect else status < 300
        assert ok, f"{method} {path}: HTTP {status} {raw[:500]!r}"
        return json.loads(raw) if raw else None


def wait(what, probe, timeout):
    start, last = time.time(), None
    while time.time() - start < timeout:
        done, last = probe()
        if done:
            print(f"  ok: {what} ({time.time() - start:.0f} s)", flush=True)
            return last
        time.sleep(3)
    raise SystemExit(f"timed out after {timeout} s waiting for: {what}\nlast state: {json.dumps(last, indent=1, default=str)[:4000]}")


def step(text):
    print(f"== {text}", flush=True)
