#!/usr/bin/env python3
"""Developers only: lets the preview window use a real, running VaultOS.

real_proxy.py <port of the VaultOS network API> <certificate sha256>     listens on 127.0.0.1:18080
It logs in as admin with the password from ~/.vaultos-dev/keys, checks the certificate's fingerprint and passes
requests on. Nothing is answered by this program itself. Anyone on this Mac can use it while it runs.
"""
import hashlib, http.client, json, socket, ssl, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PORT, FINGERPRINT = int(sys.argv[1]), sys.argv[2].lower()
KEYS = Path.home() / ".vaultos-dev/keys"


def connect():
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # self-signed: the fingerprint is checked instead
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    c = http.client.HTTPSConnection("127.0.0.1", PORT, context=ctx, timeout=300)
    c.connect()
    if hashlib.sha256(c.sock.getpeercert(True)).hexdigest() != FINGERPRINT:
        raise ssl.SSLError("this is not the VaultOS that was started")
    return c


def login():
    c = connect()
    c.request("POST", "/api/login", json.dumps({"user": "admin", "password": (KEYS / "admin-password.txt").read_text().splitlines()[0]}),
              {"X-VaultOS": "1", "Content-Type": "application/json"})
    r = c.getresponse()
    if r.status != 200:
        sys.exit(f"login failed: {r.status} {r.read()[:200]}")
    return r.getheader("Set-Cookie").split(";")[0]


COOKIE = login()


class Pass(BaseHTTPRequestHandler):
    def go(self):
        if self.headers.get("X-Test-Session") is None or not self.path.startswith("/api/"):
            return self.send_error(403)  # a web page on this Mac cannot add that header without asking first
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        c = connect()
        c.request(self.command, self.path, body or None, {"X-VaultOS": "1", "Content-Type": "application/json", "Cookie": COOKIE})
        r = c.getresponse()
        self.send_response(r.status)
        self.send_header("Content-Type", r.getheader("Content-Type") or "application/json")
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            while data := r.read1(65536):
                self.wfile.write(data)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass  # the app pressed Stop
        c.close()

    do_GET = do_POST = do_PUT = do_DELETE = go

    def log_message(self, *a):
        pass


print("ready", flush=True)
ThreadingHTTPServer(("127.0.0.1", 18080), Pass).serve_forever()
