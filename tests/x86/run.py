#!/usr/bin/env python3
"""The complete test of the x86-64 image in an emulated PC. Slow (every instruction is emulated).

usage: run.py <folder with disk.img, code.fd, vars.fd> [model.gguf] [--desktop]       without a model, everything but the LLM is tested
--desktop: also logs in through the screen, opens every app and shuts down from the menu (tests/desktop)
First start and setup, model encrypted to this PC's key and written to its partition, second start, unlock, checks,
the LLM's sandbox test, one question, shutdown, third start. Keys, PIN and passwords: ~/.vaultos-dev/keys.
"""
import json, os, re, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "cli"), str(ROOT / "attacks"), str(Path(__file__).parent)]
import pc, steps, vm  # noqa: E402

SLOW = 1800


def say(text):
    print(time.strftime("%H:%M:%S"), text, flush=True)


def need(ok, what):
    if not ok:
        raise SystemExit(f"FAILED: {what}")
    say(f"ok: {what}")


class PC(steps.Guest):
    patience = SLOW

    def boot(self):
        self.port = int(os.environ.get("PC_PORT", "18444"))
        self.machine = pc.start(self.d)
        self.con = vm.Console(self.d)
        need(self.con.prompt(SLOW), "VaultOS started and shows its console")

    def off(self, what):
        need(self.poweroff(), what)
        self.close()


def write_model(d, gguf, key):
    model = d / "model.vmodel"
    subprocess.run(["go", "run", "./cmd/vault-tool", "encrypt-model", str(gguf), str(model), key, str(steps.KEYS)], cwd=ROOT / "services", check=True)
    at = vm.partitions(d / "disk.img")[4]
    with open(model, "rb") as src, open(d / "disk.img", "r+b") as dst:
        dst.seek(at)
        while chunk := src.read(8 << 20):
            dst.write(chunk)
    model.unlink()
    say("model encrypted and written to partition 4")


def ask_llm(g, password):
    for _ in range(60):
        out = g.cmd("sandbox-test", r"SELF-TEST (PASSED|FAILED)|error: .*", 900) or ""
        if "SELF-TEST" in out:
            break
        time.sleep(10)
    result, evidence, why = steps.judge_sandbox(out)
    need(result == steps.BLOCKED, f"LLM sandbox: {evidence[-1] if evidence else why}")
    g.cmd("network-api on", r"network API enabled.*|error: .*", 120)
    need(g.login("admin", "admin", password), "login")
    start, answer = time.time(), ""
    while time.time() - start < SLOW:
        code, text = g.api("admin", "POST", "/api/chat", {"messages": [{"role": "user", "content": "What is 2 plus 2? Number only."}], "max_tokens": 8})
        events = [json.loads(l[6:]) for l in text.splitlines() if l.startswith("data: ")]
        if code == 200 and events and events[-1].get("done"):
            answer = "".join(e.get("t", "") for e in events)
            break
        time.sleep(15)
    need("4" in answer, f"the LLM answered {answer!r}, {events[-1]['tokens_per_second']:.2f} tokens/s in emulation" if answer else "the LLM answered")


def use_desktop(g, password, llm):
    """The same screen test as on the Mac, with much more patience. Pictures: <folder>/desktop/"""
    sys.path.insert(0, str(ROOT / "tests/desktop"))
    import desktop_test as t
    t.OUT = g.d / "desktop"
    t.OUT.mkdir(exist_ok=True, mode=0o700)
    s = t.Desktop(g.d)
    s.slow = 20
    try:
        s.wait("Log in", 60)
        s.type("admin\t" + password + "\n")
        s.wait("LLM ready" if llm else "LLM not ready", 60)
        s.look("desktop")
        for app, sign in (("Chat", "New chat"), ("Security Centre", "Check now"), ("Attack Lab", "Run attack"), ("Activity", "Search the log"),
                          ("System monitor", "Process"), ("Console", "Type a command"), ("Settings", "Your account")):
            s.open(app, sign)
            say(f"ok: {app} opens")
            s.close()
            s.gone(sign)
        s.click("admin", below=0)
        s.click("Shut down")
    except t.Missing as e:
        raise SystemExit(f"FAILED: desktop: {e}")
    need(vm.wait_for(lambda: g.machine.poll() is not None, SLOW), "the menu switches it off")
    g.close()


def main(d, gguf, desktop=False):
    pin, password = steps.secret("test-pin.txt"), steps.secret("admin-password.txt")
    g = PC(d, "x86", say)
    try:
        g.boot()
        g.con.send("setup")
        for prompt, text in ((r"new PIN .*: ", pin), (r"repeat PIN: ", pin), (r"admin user name: ", "admin"),
                             (r"admin password .*: ", password), (r"repeat password: ", password)):
            need(g.con.expect(prompt, 300), f"asked for {prompt.split(' .')[0].rstrip(': ')}")
            g.con.send(text)
        need(g.con.expect("setup complete", SLOW), "first setup")
        out = g.cmd("keys", r"model recipient +age1[0-9a-z]{58}", 300) or ""
        key = re.search(r"age1[0-9a-z]{58}", out)
        need(key, "device key shown")
        g.off("switched off")

        if gguf:
            write_model(d, gguf, key[0])

        g.boot()
        out = g.cmd("unlock", r"state: RUNNING|error: .*|LEVEL [23].*", SLOW, pin) or ""
        need("state: RUNNING" in out, "unlocked with the PIN")
        status = g.cmd("status", r"fs.suid_dumpable.*\n", 600) or ""
        print(status)
        need("[FAIL]" not in status and "secure boot" in status, "every start check is ok")
        if gguf:
            ask_llm(g, password)
        if desktop:
            use_desktop(g, password, bool(gguf))
        else:
            g.off("switched off")
        g.boot()
        text = vm.console_text(d)
        need("state: LOCKED" in text and "LOCKDOWN" not in text, "the next start asks for the PIN, without a false lockdown")
    finally:
        g.close()


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--desktop"]
    if len(args) not in (1, 2):
        sys.exit(__doc__)
    main(Path(args[0]).resolve(), Path(args[1]).resolve() if len(args) == 2 else None, "--desktop" in sys.argv)
