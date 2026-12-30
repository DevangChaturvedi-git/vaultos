#!/usr/bin/env python3
"""Test driver for VaultOS VMs on this Mac (standard library only).

  vtest.py console <vm-dir> <script>     run a console script; lines:
        expect <regex> [timeout]        wait for output matching regex
        send <text>                     type a line
        secret <file>                   type the first line of a secrets file (never printed)
        sleep <seconds>
  vtest.py api <port> <cookiejar> <METHOD> <path> [json|@file]   one HTTPS call (prints status + body)
  vtest.py login <port> <cookiejar> <user> <password-file>
  vtest.py chat <port> <cookiejar> <question>                    stream an answer, print it and the timing
"""
import json, os, re, socket, ssl, sys, time, http.client, http.cookiejar

def console(vmdir, script):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(os.path.join(vmdir, "console.sock"))
    s.settimeout(0.5)
    buf = ""
    def read_until(rx, timeout):
        nonlocal buf
        end = time.time() + timeout
        r = re.compile(rx)
        while time.time() < end:
            m = r.search(buf)
            if m:
                buf = buf[m.end():]
                return True
            try:
                d = s.recv(65536)
                if d:
                    t = d.decode("utf-8", "replace")
                    sys.stdout.write(t); sys.stdout.flush()
                    buf += t
            except socket.timeout:
                pass
        return False
    for line in open(script):
        line = line.rstrip("\n")
        if not line or line.startswith("#"):
            continue
        cmd, _, arg = line.partition(" ")
        if cmd == "expect":
            parts = arg.rsplit(" ", 1)
            rx, to = (parts[0], float(parts[1])) if len(parts) == 2 and re.fullmatch(r"[0-9.]+", parts[1]) else (arg, 60)
            if not read_until(rx, to):
                print("\n[vtest] TIMEOUT (pattern %d)" % len(rx)); sys.exit(1)
        elif cmd == "send":
            s.sendall((arg + "\r").encode())
        elif cmd == "secret":
            s.sendall((open(os.path.expanduser(arg)).readline().strip() + "\r").encode())
        elif cmd == "sleep":
            t = time.time() + float(arg)
            while time.time() < t:
                read_until("(?!x)x", 0.5)
    print("\n[vtest] script done")

# HTTPS goes through curl: macOS's Python links LibreSSL 2.8, which has no TLS 1.3,
# and the gateway accepts TLS 1.3 only. The certificate is self-signed (-k); the test
# checks its fingerprint against the console separately.
import subprocess

def curl(port, jar, method, path, body=None, stream=False):
    cmd = ["curl", "-sk", "--max-time", os.environ.get("VT_TIMEOUT", "600"), "-X", method, "-b", jar, "-c", jar,
           "-H", "Content-Type: application/json", "-H", "X-VaultOS: 1"]
    if body is not None:
        cmd += ["--data-binary", body]
    if stream:
        cmd += ["-N"]
    else:
        cmd += ["-w", "\n%{http_code}"]
    cmd.append("https://127.0.0.1:%s%s" % (port, path))
    if stream:
        return subprocess.Popen(cmd, stdout=subprocess.PIPE)
    out = subprocess.run(cmd, capture_output=True).stdout.decode()
    body, _, code = out.rpartition("\n")
    return code, body

def main():
    a = sys.argv[1:]
    if a[0] == "console":
        console(a[1], a[2])
    elif a[0] == "api":
        code, body = curl(a[1], a[2], a[3], a[4], a[5] if len(a) > 5 else None)
        print(code, body)
    elif a[0] == "login":
        pw = open(os.path.expanduser(a[4])).readline().strip()
        code, body = curl(a[1], a[2], "POST", "/api/login", json.dumps({"user": a[3], "password": pw}))
        print(code, body)
    elif a[0] == "chat":
        t0 = time.time()
        p = curl(a[1], a[2], "POST", "/api/chat", json.dumps({"messages": [{"role": "user", "content": a[3]}]}), stream=True)
        first = None; text = ""; done = False
        for raw in p.stdout:
            line = raw.decode().strip()
            if not line.startswith("data: "):
                if line:
                    print(line)
                continue
            d = json.loads(line[6:])
            if "t" in d:
                if first is None:
                    first = time.time() - t0
                text += d["t"]
            if d.get("done"):
                done = True
                print(text)
                print("[vtest] first token %.2fs, %d tokens, %.1f tokens/s, total %.1fs" % (first or 0, d["tokens"], d.get("tokens_per_second") or 0, time.time() - t0))
        if not done:
            sys.exit(1)

if __name__ == "__main__":
    main()
