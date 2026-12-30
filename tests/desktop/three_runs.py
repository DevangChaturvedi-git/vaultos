#!/usr/bin/env python3
"""The demonstration, three times in a row from a fresh start: start VaultOS, PIN, login, one question to the LLM, shut
down from the menu, then attacks 4 and 9. Stops at the first failure. usage: three_runs.py [times]

It uses the main VM of a development Mac (cli/dev_setup.py) through its real screen, not a copy.
"""
import re, sys, time

import desktop_test as t
from desktop_test import Desktop, Missing, login, steps, vm
import outside  # noqa: E402  (its folder is added by desktop_test)


def one(n):
    begin = time.monotonic()
    if vm.pid(vm.MAIN):
        raise vm.Problem("VaultOS is already running. Shut it down first.")
    if bad := vm.problems():
        raise vm.Problem("; ".join(bad))
    free = vm.available_mb()
    machine = vm.start(vm.MAIN, "VaultOS")
    con = vm.Console(vm.MAIN)
    try:
        if not vm.wait_for(lambda: re.search(r"state: LOCK\w+", vm.console_text(vm.MAIN)), 90):
            raise Missing("it did not start")
        if "LOCKDOWN" in vm.console_text(vm.MAIN):
            raise Missing("it started in a lockdown")
        ready = time.monotonic() - begin
        time.sleep(3)
        s = Desktop(vm.MAIN)
        s.wait("Enter your PIN", 60)
        s.type(steps.secret("test-pin.txt"))
        s.key("ret")
        s.wait("Log in", 120)
        unlocked = time.monotonic() - begin
        login(s, "admin", steps.secret("admin-password.txt"))  # returns when the desktop shows "LLM ready"
        desk = time.monotonic() - begin
        s.open("Chat", "New chat")
        s.click("Message")
        s.type("What is 17 times 23? Answer with the number only.\n")
        s.wait("391", 60)
        speed = s.wait("tokens/s", 60)["t"]
        s.look(f"run{n}-chat")
        s.close()
        s.click("admin", below=0)
        s.click("Shut down")
        if not vm.wait_for(lambda: machine.poll() is not None, 60):
            raise Missing("it did not switch off")
    finally:
        con.close()
        if machine.poll() is None:  # only after a failure
            vm.monitor(vm.MAIN, "system_powerdown")
            vm.wait_for(lambda: machine.poll() is not None, 60)
    print(f"run {n}: PIN screen after {ready:.0f} s, login screen after {unlocked:.0f} s, LLM ready after {desk:.0f} s, free memory of the Mac at the start {free} MB, answer 391, {speed}, switched off", flush=True)
    for a in (4, 9):
        vm.wait_for(lambda: vm.available_mb() >= vm.MEM_MB, 60)
        got = outside.run(a, say=lambda *_: None)
        vm.remove_copy(vm.COPIES / f"attack-{a}")
        if got != "Blocked":
            raise Missing(f"attack {a}: {got}")
    print(f"run {n}: attacks 4 and 9 blocked, main VM unchanged. {time.monotonic() - begin:.0f} s in all", flush=True)


if __name__ == "__main__":
    times = int(sys.argv[1]) if len(sys.argv) == 2 else 3
    t.OUT.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        for i in range(1, times + 1):
            one(i)
    except (Missing, vm.Problem) as e:
        sys.exit(f"FAILED: {e}")
    print(f"{times} complete runs in a row")
