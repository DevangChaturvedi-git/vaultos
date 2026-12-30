#!/usr/bin/env python3
"""TEST DOUBLE for PID 1's shell socket, used only by the UI tests. PIN is 246810.
usage: fake_pid1.py <socket> [first state]"""
import json, os, socket, sys, threading, time
path, state = sys.argv[1], (sys.argv[2:] or ["locked"])[0]
S = {"state": state, "reason": "TEST DOUBLE reason" if state in ("lockdown", "wiped", "fault") else "", "fails": 0, "llm": False}
S["notice"] = os.environ.get("TEST_NOTICE", "")
T0 = time.time()
steps = [{"id": "secure_boot", "name": "Secure Boot", "state": "ok", "detail": "TEST DOUBLE", "at": 0.6}, {"id": "integrity", "name": "System check", "state": "ok", "detail": "TEST DOUBLE", "at": 1.1}]
def mark(i, n, s):
    steps[:] = [x for x in steps if x["id"] != i] + [{"id": i, "name": n, "state": s, "detail": "TEST DOUBLE", "at": round(time.time() - T0, 1)}]
def unlock():
    for i, n in (("key", "Key release"), ("disk", "Disk unlock"), ("model", "Model loading"), ("llm", "LLM ready")):
        mark(i, n, "running"); time.sleep(0.4); mark(i, n, "ok")
    S.update(state="running", reason="", llm=True)
def handle(q):
    c = q.get("cmd")
    if c == "boot":
        return {"os": "VaultOS", "version": "test-double", "state": S["state"], "reason": S["reason"], "steps": steps, "llm": S["llm"], "memory_mb": {"total": 6000, "available": 2100}, "notice": S.get("notice", ""), "notice_bad": True}
    if c == "unlock":
        if q["pin"] != "246810":
            S["fails"] += 1
            if S["fails"] >= 3: S.update(state="lockdown", reason="three wrong PINs")
            return {"error": "wrong PIN", "tries_left": max(0, 3 - S["fails"])}
        unlock(); return {"ok": True}
    if c == "notice-read": S["notice"] = ""
    if c == "setup": unlock(); return {"ok": True}
    if c in ("reboot", "poweroff"): print("ASKED:", c, flush=True)
    return {"ok": True}
if os.path.exists(path): os.remove(path)
s = socket.socket(socket.AF_UNIX); s.bind(path); os.chmod(path, 0o666); s.listen(20)
def serve(k):
    f = k.makefile("rw"); q = json.loads(f.readline() or "{}"); f.write(json.dumps(handle(q)) + "\n"); f.flush(); k.close()
while True: threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
