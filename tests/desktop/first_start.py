#!/usr/bin/env python3
"""The owner's first start as in README step 6, then a start with `vaultos --no-network`, used through the real screen.

usage: first_start.py <signed folder> <model.gguf> <folder with the private keys>
It runs scripts/mac/first_start.py and cli/vaultos themselves, in a new empty home folder that is removed afterwards. Your own
VaultOS is not touched. Needs fw/ (scripts/firmware.sh), bin/vault-tool, 6 GB of free memory and 3 GB of disk.
"""
import os, re, secrets, shutil, subprocess, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if len(sys.argv) != 4:
    sys.exit(__doc__)
SIGNED, GGUF, KEYS = (Path(a).expanduser().resolve() for a in sys.argv[1:])
HOME = Path(tempfile.mkdtemp(prefix="vos", dir="/tmp"))  # short: macOS limits the length of socket paths
os.environ.update(VAULTOS_HOME=str(HOME / "h"), VAULTOS_SECRETS=str(KEYS), VAULTOS_HEADLESS="1")
sys.path[:0] = [str(Path(__file__).parent)]
import desktop_test as t  # noqa: E402
from desktop_test import Desktop, Missing, login, vm  # noqa: E402

t.OUT = Path.home() / ".vaultos/first-start"
rows = []


def check(what, ok, detail=""):
    rows.append(bool(ok))
    print(("PASS  " if ok else "FAIL  ") + what + (f"   [{detail}]" if detail else ""), flush=True)


def screen(sign, seconds):
    """Connects to the screen of the machine that the command under test has started."""
    if not vm.wait_for(lambda: (vm.MAIN / "qmp.sock").exists() and vm.pid(vm.MAIN), seconds):
        raise Missing("the machine was not started")
    time.sleep(4)
    s = Desktop(vm.MAIN)
    s.wait(sign, seconds)
    return s


def ask_and_leave(s, user):
    s.open("Chat", "New chat")
    s.click("Message")
    s.type("What is 17 times 23? Answer with the number only.\n")
    s.wait("391", 60)
    check("the LLM answers 391", True, s.wait("tokens/s", 60)["t"])
    s.close()
    n = vm.pid(vm.MAIN)
    s.click(user, below=0)
    s.click("Shut down")
    check("it switches off", vm.wait_for(lambda: vm.pid(vm.MAIN) != n, 60))


def main():
    pin, pw, user = secrets.token_hex(4), secrets.token_hex(9), "owner"
    log = open(HOME / "first.log", "w+")
    p = subprocess.Popen([sys.executable, str(ROOT / "scripts/mac/first_start.py"), str(SIGNED), str(GGUF)], stdout=log, stderr=log)
    s = screen("Set up VaultOS", 120)
    s.type(f"{pin}\t{pin}\t{user}\t{pw}\t{pw}\n")
    check("the first start asks for PIN and account in the window", True)
    first = vm.pid(vm.MAIN)
    if not vm.wait_for(lambda: p.poll() is not None, 400):
        raise Missing("the command did not finish")
    log.seek(0)
    out = log.read()
    check("the command encrypts the LLM and starts VaultOS again by itself", p.returncode == 0 and "Ready." in out and vm.pid(vm.MAIN) not in (0, None, first), out.strip().splitlines()[-1][:120])
    s = screen("Enter your PIN", 120)
    s.type(pin + "\n")
    login(s, user, pw)
    ask_and_leave(s, user)
    r = subprocess.run([sys.executable, str(ROOT / "cli/vaultos"), "--no-network"], capture_output=True, text=True)
    check("vaultos --no-network starts", r.returncode == 0 and "no network card" in r.stdout, (r.stdout + r.stderr).strip()[:120])
    check("the machine really has no network card", not vm.has_network(vm.pid(vm.MAIN)))
    s = screen("Enter your PIN", 120)
    s.type(pin + "\n")
    login(s, user, pw)
    check("VaultOS itself finds no network card", re.search(r"eth0.*no such", vm.console_text(vm.MAIN), re.I))
    ask_and_leave(s, user)
    seen = out + vm.console_text(vm.MAIN)
    check("neither the PIN nor the password was printed", pin not in seen and pw not in seen)


if __name__ == "__main__":
    shutil.rmtree(t.OUT, ignore_errors=True)
    t.OUT.mkdir(parents=True, mode=0o700)
    try:
        main()
    except (Missing, vm.Problem) as e:
        check("did not finish", False, str(e))
    finally:
        if n := vm.pid(vm.MAIN):
            os.kill(n, 15)
            time.sleep(3)
        if str(HOME).startswith("/tmp/vos") and not vm.pid(vm.MAIN):
            shutil.rmtree(HOME)
    print(f"{sum(rows)} of {len(rows)} checks passed. Pictures: {t.OUT}")
    sys.exit(0 if rows and all(rows) else 1)
