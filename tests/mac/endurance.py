#!/usr/bin/env python3
"""Long tests on a throwaway copy of a provisioned VM (made by base.sh, network API on).
usage: endurance.py <base-vm> <model.vmodel> restarts <n> | cuts <n> | load <minutes>
restarts: `reboot` on the console, unlock, ask, again. cuts: QEMU is killed at a random moment, during a start or while an
answer is being written; then it must start, unlock, answer, and the audit log must be complete.
load: two users ask without a pause; speed, memory and process ids are recorded and must stay stable."""
import json, os, random, re, shutil, subprocess, sys, threading, time
from pathlib import Path

T = Path(__file__).resolve().parent; V = T.parent.parent
sys.path.insert(0, str(T)); import vtest  # noqa: E402
NAME, PORT = "endure", os.environ.get("PORT", "8446")
D, TS, OUT = V / "vm" / NAME, V / "vm/test-secrets", V / "tests/results"
ENV = {**os.environ, "PORT": PORT}
ANSI = re.compile(r"\x1b\[[0-9;=?]*[a-zA-Z]|\r")


def vm(*a): subprocess.run([str(V / "scripts/mac/vm.sh"), NAME, *a], env=ENV, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
def log(): return ANSI.sub("", (D / "console.log").read_text(errors="replace"))
def script(name): return ANSI.sub("", subprocess.run([sys.executable, str(T / "vtest.py"), "console", str(D), str(T / name)], capture_output=True, text=True).stdout)
def api(jar, method, path, body=None): return vtest.curl(PORT, str(jar), method, path, json.dumps(body) if body is not None else None)


def wait(what, seconds, since=0):
    end = time.time() + seconds
    while time.time() < end:
        if (m := re.search(what, log()[since:])): return m
        time.sleep(0.1)


def login(user="admin", pw="admin-password.txt"):
    jar = D / f"jar-{user}"; jar.unlink(missing_ok=True); secret = (TS / pw).read_text().strip()
    for _ in range(60):
        code, _b = api(jar, "POST", "/api/login", {"user": user, "password": secret})
        if code == "200": return jar
        time.sleep(1)
    raise SystemExit(f"FAIL: no login as {user} ({code})")


REFUSED = []  # curl 7: the Mac refused the connection, because QEMU's forwarded port lets only one new connection wait. If the
# gateway were down, QEMU would accept and then close it (another curl error). Tried again up to three times and reported.


def ask(jar, text, tokens=0):
    for _ in range(3):
        out, end, code = ask_once(jar, text)
        if code != 7: break
        REFUSED.append(time.strftime("%H:%M:%S")); time.sleep(1)
    return out, end


def ask_once(jar, text):
    p = vtest.curl(PORT, str(jar), "POST", "/api/chat", json.dumps({"messages": [{"role": "user", "content": text}]}), stream=True)
    out, end, other = "", None, b""
    for raw in p.stdout:
        if raw.startswith(b"data: "):
            d = json.loads(raw[6:]); out += d.get("t", "")
            if d.get("done"): end = d
            elif "t" not in d: other += raw
        else: other += raw
    p.wait()
    return (out, end, 0) if end else (f"after {len(out)} characters, curl {p.returncode}: {other[-300:]!r}", None, p.returncode)


def answers(jar):
    for _ in range(40):   # the LLM needs a moment after the unlock
        out, end = ask(jar, "What is the capital of France? One word.")
        if end: return "paris" in out.lower()
        time.sleep(1)
    return False


def unlock():
    out = script("unlock.vt"); return "state: RUNNING" in out


def audit_ok(jar):
    code, body = api(jar, "GET", "/api/admin/audit?n=5"); a = json.loads(body)
    return code == "200" and '"ok":true' in json.dumps(a["chain"]).replace(" ", ""), a["chain"]


def fresh(base, model):
    try: vm("kill")
    except subprocess.CalledProcessError: pass
    shutil.rmtree(D, ignore_errors=True); D.mkdir(parents=True)
    for f in ("boot.img", "data.qcow2", "vars.fd"): subprocess.run(["cp", "-c", str(V / "vm" / base / f), str(D / f)], check=True)
    shutil.copytree(V / "vm" / base / "tpm", D / "tpm", ignore=shutil.ignore_patterns("*.sock", ".lock"))
    t = time.time(); vm("start", "x", model); assert wait("state: LOCKED", 60), "no start"
    print(f"start to PIN screen: {time.time() - t:.1f} s", flush=True)


def restarts(n):
    ok, boots, unlocks = 0, [], []
    assert unlock()
    for i in range(n):
        jar = login(); good = answers(jar); at = len(log()); t = time.time(); con = D / "reboot.vt"; con.write_text("send\nexpect vaultos> 30\nsend reboot\nsleep 1\n")
        subprocess.run([sys.executable, str(T / "vtest.py"), "console", str(D), str(con)], capture_output=True)
        m = wait(r"state: (\w+)", 90, at); boots.append(time.time() - t); t = time.time(); u = bool(m) and m[1] == "LOCKED" and unlock(); unlocks.append(time.time() - t)
        clean = "recovery complete" not in log()[at:]; ok += good and u and clean
        print(f"restart {i + 1}: answer {good}, state {m and m[1]}, unlocked {u}, disk closed cleanly {clean}, {boots[-1]:.1f} s", flush=True)
        if not u: break
    good, chain = audit_ok(login())
    print(f"{'PASS' if ok == n and good else 'FAIL'}: {ok} of {n} restarts; audit log {chain}; restart to PIN screen {sum(boots) / len(boots):.1f} s on average")


def cuts(n):
    ok = 0; assert unlock()
    for i in range(n):
        where = "during a start" if i % 4 == 3 else "during an answer"
        if where == "during an answer":
            jar = login(); assert answers(jar); th = threading.Thread(target=ask, args=(jar, "Count from 1 to 300.")); th.start()
        else:
            at = len(log()); (D / "reboot.vt").write_text("send\nexpect vaultos> 30\nsend reboot\n")
            subprocess.run([sys.executable, str(T / "vtest.py"), "console", str(D), str(D / "reboot.vt")], capture_output=True)
        pause = random.uniform(0.2, 9); time.sleep(pause); os.kill(int((D / "qemu.pid").read_text()), 9); time.sleep(0.5)
        if where == "during an answer": th.join()
        vm("kill"); vm("start", "x", MODEL); m = wait(r"state: (\w+)", 90); u = bool(m) and m[1] == "LOCKED" and unlock()
        jar = login() if u else None; a = u and answers(jar); good, chain = audit_ok(jar) if u else (False, None); ok += bool(a and good)
        print(f"power cut {i + 1} {where}, after {pause:.1f} s: state {m and m[1]}, unlocked {u}, answers {a}, audit log {chain}", flush=True)
        if not u: print(log()[-1500:]); break
    print(f"{'PASS' if ok == n else 'FAIL'}: {ok} of {n} power cuts survived")


def load(minutes):
    assert unlock(); admin = login(); assert answers(admin), "the LLM did not answer after the start"  # it loads for a moment
    api(admin, "PUT", "/api/admin/limits", {"req_per_minute": 120, "daily_tokens": 1000000, "max_answer_tokens": 256, "context": 4096})
    api(admin, "POST", "/api/admin/users", {"name": "load", "password": (TS / "user-password.txt").read_text().strip(), "role": "user"})
    end, speeds, bad, stop = time.time() + minutes * 60, [], [], threading.Event()
    # Every question is built differently: many questions of one pattern are slowed down on purpose (extraction alert).
    words = ("sea train bread mountain letter glass market bridge clock garden river winter engine paper music island doctor "
             "window forest ship school coffee mirror castle rain summer lamp road horse field").split()

    def user(jar):
        i = 0
        while time.time() < end and not stop.is_set():
            i += 1; w = random.sample(words, random.randint(2, 12)); cut = random.randint(0, len(w))
            q = " ".join(w[:cut] + [random.choice(["and why", "then", "write about", "how", "explain", "compare", "or", "tell me"])] + w[cut:])
            out, d = ask(jar, q + random.choice(["?", ".", " please", "!", ""]))
            if d: speeds.append((time.time(), d.get("tokens_per_second") or 0, d["tokens"]))
            else: bad.append((time.strftime("%H:%M:%S"), out)); print("PROBLEM", *bad[-1], flush=True); time.sleep(5)
    jars = [admin, login("load", "user-password.txt")]; ts = [threading.Thread(target=user, args=(j,), daemon=True) for j in jars]
    [t.start() for t in ts]; first = None; mem = []
    while any(t.is_alive() for t in ts):
        time.sleep(30); code, b = api(admin, "GET", "/api/system")
        if code != "200": bad.append((time.strftime("%H:%M:%S"), f"/api/system {code}")); continue
        s = json.loads(b); procs = {p["name"]: p for p in s["processes"]}; ids = {n: p["pid"] for n, p in procs.items() if n != "vapp"}
        first = first or ids; mem.append((s["memory_mb"]["total"] - s["memory_mb"]["available"], *(procs.get(n, {}).get("rss_mb", 0) for n in ("vgw", "llama-server"))))
        if len(mem) % 10 == 1: print(time.strftime("%H:%M:%S"), f"{len(speeds)} answers, memory used/gateway/LLM {mem[-1]} MB, problems {len(bad)}", flush=True)
        if ids != first: bad.append((time.strftime("%H:%M:%S"), f"a process was restarted: {ids}")); first = ids
    good, chain = audit_ok(admin); q = max(1, len(speeds) // 10); avg = lambda l: sum(x[1] for x in l) / max(1, len(l))
    print(f"{len(speeds)} answers, {sum(x[2] for x in speeds)} tokens; speed first tenth {avg(speeds[:q]):.1f}, last tenth {avg(speeds[-q:]):.1f} tokens/s")
    print(f"memory used / gateway / LLM in MB: first {mem[:1]}, last {mem[-1:]}, highest {[max(c) for c in zip(*mem)]}"); print("problems:", bad[:20], len(bad), "| connections refused by the Mac and tried again:", len(REFUSED))
    grown = mem[-1][2] - mem[len(mem) // 10][2] if mem else 0  # after warming up, the LLM must not keep growing
    if grown > 200: bad.append(("", f"the LLM grew by {grown} MB"))
    print(f"{'PASS' if good and speeds and mem and not bad else 'FAIL'}: {minutes} minutes of load, LLM grew by {grown} MB; audit log {chain}")


if __name__ == "__main__":
    if len(sys.argv) != 5: sys.exit(__doc__)
    MODEL = str(Path(sys.argv[2]).resolve()); fresh(sys.argv[1], MODEL)
    try: {"restarts": restarts, "cuts": cuts, "load": load}[sys.argv[3]](int(sys.argv[4]))
    finally: vm("kill")
