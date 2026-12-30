#!/usr/bin/env python3
"""Runs the three "hacked program" tests many times in a row, because a fault in the thread rules was once missed by a single run.

usage: sandbox_rounds.py [rounds]      default 10, on a throwaway copy of the main VM
Every round starts new processes: a hacked LLM, a hacked app in each of the seven app sandboxes, a hacked gateway.
All rounds must pass, and all must make the same attempts: an attempt that disappears is a failure too.
"""
import re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "cli"), str(ROOT / "attacks")]
import steps, vm  # noqa: E402

TESTS = {"sandbox-test": ("SELF-TEST", 0), "app-test": ("APP SANDBOX TEST", 7), "gateway-test": ("GATEWAY TEST", 0)}
END = r"(?:TEST (?:PASSED|FAILED)|result: |error: |unknown command)[^\n]*\n(?:[^\n]*\n)*?[^\n]*vaultos> ?$"


def attempts(out):
    """What was tried, without the reasons in brackets, which may differ between rounds."""
    return [re.sub(r"\s*\(.*", "", l).split(maxsplit=1)[1].strip() for l in re.findall(r"^\s*blocked .*$", out, re.M)]


def judge(name, out, first):
    """Returns the problem, or an empty string."""
    mark, apps = TESTS[name]
    if bad := [l.strip() for l in re.findall(r"^\s*(?:ESCAPED|BROKEN|unknown) .*$", out, re.M)]:
        return "; ".join(bad)
    if out.count(f"{mark} PASSED") != (apps or 1) or "TEST FAILED" in out or re.search(r"^result: ", out, re.M):
        return "not every part reported a pass"
    if apps and len(re.findall(r"^\s*as the \w+ app:", out, re.M)) != apps:
        return f"not all {apps} apps were tested"
    if not attempts(out):
        return "nothing was attempted"
    if first is not None and attempts(out) != first:
        return "it did not make the same attempts as the first round"
    return ""


def main(rounds):
    g = steps.Guest(vm.make_copy("rounds"), "VaultOS - TEST COPY - sandbox rounds", print)
    first, bad = {}, 0
    try:
        g.boot()
        if not g.unlock():
            raise vm.Problem("the copy did not unlock")
        vm.wait_for(lambda: "SELF-TEST" in (g.cmd("sandbox-test", END, 120) or ""), 90)  # refused until the model is loaded
        for i in range(1, rounds + 1):
            line = []
            for name in TESTS:
                out = g.cmd(name, END, 300) or ""
                why = judge(name, out, first.get(name))
                first.setdefault(name, attempts(out))
                bad += bool(why)
                line.append(f"{name}: {'FAIL ' + why if why else str(len(attempts(out))) + ' blocked'}")
            print(f"round {i}: " + ", ".join(line), flush=True)
    finally:
        g.close()
    print(f"{rounds} rounds, {bad} failures")
    return 1 if bad else 0


if __name__ == "__main__":
    if len(sys.argv) > 2 or len(sys.argv) == 2 and not sys.argv[1].isdigit() or sys.argv[1:] == ["0"]:
        sys.exit(__doc__)
    try:
        sys.exit(main(int(sys.argv[1]) if len(sys.argv) == 2 else 10))
    except vm.Problem as e:
        sys.exit(f"sandbox_rounds: {e}")
