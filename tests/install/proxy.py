#!/usr/bin/env python3
"""A forward proxy with a password for the installation test.

usage: proxy.py ADDRESS PORT LOG USER:PASSWORD
Writes one line per accepted request: method and destination.
"""
import base64, socket, socketserver, sys, threading
from urllib.parse import urlsplit

LOG = open(sys.argv[3], "a", buffering=1)
LOGIN = b"Basic " + base64.b64encode(sys.argv[4].encode())


def pump(src, dst):
    try:
        while data := src.recv(65536):
            dst.sendall(data)
        dst.shutdown(socket.SHUT_WR)
    except OSError:
        pass


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        method, target, _ = self.rfile.readline(8192).decode("latin-1").split(" ", 2)
        headers = []
        while (line := self.rfile.readline(8192)) not in (b"\r\n", b""):
            headers.append(line)
        login = [h.split(b":", 1)[1].strip() for h in headers if h.lower().startswith(b"proxy-authorization:")]
        if login != [LOGIN]:
            self.wfile.write(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        url = urlsplit(f"//{target}" if method == "CONNECT" else target)
        LOG.write(f"{method} {url.hostname}:{url.port or 80}\n")
        with socket.create_connection((url.hostname, url.port or 80), 30) as up:
            up.settimeout(None)
            if method == "CONNECT":
                self.wfile.write(b"HTTP/1.1 200 OK\r\n\r\n")
            else:
                path = (url.path or "/") + (f"?{url.query}" if url.query else "")
                keep = [h for h in headers if not h.lower().startswith((b"proxy-", b"connection:"))]
                up.sendall(f"{method} {path} HTTP/1.1\r\n".encode() + b"".join(keep) + b"Connection: close\r\n\r\n")
            t = threading.Thread(target=pump, args=(up, self.connection))
            t.start()
            pump(self.connection, up)
            t.join()


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True


Server((sys.argv[1], int(sys.argv[2])), Handler).serve_forever()
