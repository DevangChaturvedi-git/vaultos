#!/usr/bin/env python3
"""Runs scripts/mac/first_start.py in a throwaway home without a window. The owner's typing is done through the
virtual keyboard only, so it also proves that the setup works without a mouse. usage: first_start_test.py <signed> <gguf>"""
import os, secrets, shutil, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
HOME = Path("/tmp/vaultos-fs")   # short: macOS limits socket paths
os.environ.update(VAULTOS_HOME=str(HOME), VAULTOS_HEADLESS="1")
sys.path.insert(0, str(ROOT / "cli"))
import vm  # noqa: E402

vm.MEM_MB = 4096


def keys(text):
    for c in text:
        vm.monitor(vm.MAIN, "sendkey " + {"\t": "tab", "\n": "ret"}.get(c, c))
        time.sleep(0.15)


def main(signed, gguf):
    shutil.rmtree(HOME, ignore_errors=True)
    pin, pw = str(secrets.randbelow(10**8)).zfill(8), secrets.token_hex(10)
    script = str(ROOT / "scripts/mac/first_start.py")
    p = subprocess.Popen([sys.executable, "-c", "import runpy, sys; cli, *sys.argv = sys.argv[1:]; sys.path.insert(0, cli); "
                          "import vm; vm.MEM_MB = 4096; runpy.run_path(sys.argv[0], run_name='__main__')",
                          str(ROOT / "cli"), script, signed, gguf])
    assert vm.wait_for(lambda: vm.pid(vm.MAIN) and "state: SETUP" in vm.console_text(vm.MAIN), 90), "no setup screen"
    time.sleep(5)
    keys(f"{pin}\t{pin}\tadmin\t{pw}\t{pw}\n")
    assert p.wait(300) == 0, "first_start failed"
    assert vm.wait_for(lambda: "state: LOCKED" in vm.console_text(vm.MAIN), 90), "second start failed"
    time.sleep(5)
    keys(pin + "\n")
    assert vm.wait_for(lambda: "vgw: listening" in vm.console_text(vm.MAIN), 90), "it did not unlock with the owner's PIN"
    con = vm.Console(vm.MAIN)
    assert con.prompt(30)
    con.send("status")
    assert con.expect(r"llm +map\[exe:/usr/bin/llama-server pid:\d+", 60), "no LLM"
    con.send("poweroff")
    assert vm.wait_for(lambda: not vm.pid(vm.MAIN), 90), "no clean power-off"
    shutil.rmtree(HOME)
    print("PASS: first start, own PIN, LLM encrypted to the new device, unlocked, LLM running")


main(*sys.argv[1:])
