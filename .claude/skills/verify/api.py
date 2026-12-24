#!/usr/bin/env python3
"""Call the API of the throwaway server as one of its users.

usage: api.py USER METHOD PATH [JSON]     e.g. api.py alice GET /hosts
Prints the body; HTTP errors go to stderr with exit code 1.
"""
import http.cookiejar, json, pathlib, sys, urllib.error, urllib.request

BASE = "http://127.0.0.1:28080/api/v1"
http_ = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
)


def call(method, path, body=None, csrf=None):
    req = urllib.request.Request(BASE + path, body.encode() if body else None, method=method)
    req.add_header("Content-Type", "application/json")
    if csrf:
        req.add_header("X-CSRF-Token", csrf)
    with http_.open(req, timeout=60) as r:
        return r.read().decode()


if len(sys.argv) < 4:
    sys.exit(__doc__)
user, method, path = sys.argv[1:4]
password = pathlib.Path(f"/tmp/invoker-verify/{user}.pw").read_text().strip()
try:
    me = json.loads(call("POST", "/auth/login", json.dumps({"username": user, "password": password})))
    print(call(method, path, sys.argv[4] if len(sys.argv) > 4 else None, me["csrf_token"]))
except urllib.error.HTTPError as e:
    sys.exit(f"HTTP {e.code} {e.read().decode()[:2000]}")
