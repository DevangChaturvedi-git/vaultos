#!/usr/bin/env python3
"""The trusted screens before the desktop, used like a person: first setup, wrong PIN, lockdown and change of PIN.

usage: start_screens.py [setup] [pin] [restart] [update]
setup: a new, empty machine from the image in ~/.vaultos/image, without a model. pin, restart and update: a throwaway copy of the main VM.
update needs ~/.vaultos/image/update.bundle, a signed release that is newer than the installed one.
Both are removed afterwards; the main VM is not touched. Pictures: ~/.vaultos/start-screens/
"""
import secrets, shutil, subprocess, sys, time

import desktop_test as t
from desktop_test import Desktop, Missing, login, steps, vm

t.OUT = vm.HOME / "start-screens"
rows = []


def check(what, ok, detail=""):
    rows.append(bool(ok))
    print(("PASS  " if ok else "FAIL  ") + what + (f"   [{detail}]" if detail else ""), flush=True)


class Machine:
    def __init__(self, d, model=None, **kw):
        self.d, self.model, self.kw = d, model, kw

    def __enter__(self):
        self.p = vm.start(self.d, "VaultOS - TEST COPY - start screens", self.model, **self.kw)
        self.con = vm.Console(self.d)
        try:
            if not vm.wait_for(lambda: "state: " in vm.console_text(self.d), 90):
                raise vm.Problem(f"it did not start; see {self.d / 'console.log'}")
            time.sleep(3)
            self.s = Desktop(self.d)
        except BaseException:
            self.__exit__()
            raise
        return self.s

    def off(self):
        return vm.wait_for(lambda: self.p.poll() is not None, 60)

    def __exit__(self, *_):
        self.con.close()
        if self.p.poll() is None:
            self.p.terminate()
            self.p.wait(20)


def new_machine(name):
    d = vm.COPIES / name
    vm.remove_copy(d)
    (d / "tpm").mkdir(parents=True, mode=0o700)
    (d / vm.MARK).touch()
    vm.clone_file(vm.IMAGE / "disk.img", d / "boot.img")
    vm.clone_file(vm.IMAGE / "vars.fd", d / "vars.fd")
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", str(d / "data.qcow2"), "4G"], check=True)
    empty = d / "no-model.img"
    empty.write_bytes(bytes(1 << 20))
    return d, empty


def setup():
    pin, pw = secrets.token_hex(4), secrets.token_hex(9)
    d, empty = new_machine("setup-screen")
    m = Machine(d, empty)
    with m as s:
        s.wait("Set up VaultOS", 60)
        s.look("setup")

        field = s.wait("PIN, 6 characters or more")
        x, y = field["x"] + 10, field["y"] + field["h"] / 2  # kept: the hint disappears once something is typed

        def fill(*texts):
            """Goes back to the first field, empties each field and types the new text."""
            s.q.move(x, y)
            s.q.button(True)
            s.q.button(False)
            time.sleep(0.3)
            for i, text in enumerate(texts):
                s.key("ctrl+a")
                s.key("backspace")
                s.type(text + ("\t" if i < len(texts) - 1 else "\n"))

        for what, message, texts in (
                ("a short PIN", "The PIN needs at least 6 characters", ("123", "123", "boss", pw, pw)),
                ("two different PINs", "The two PINs are different", (pin, pin + "1", "boss", pw, pw)),
                ("a bad user name", "The user name needs 2 to 32 small letters", (pin, pin, "Bo ss", pw, pw)),
                ("a short password", "The password needs at least 12 characters", (pin, pin, "boss", "short", "short")),
                ("two different passwords", "The two passwords are different", (pin, pin, "boss", pw, pw + "1"))):
            fill(*texts)
            s.wait(message)
            check(f"{what} is refused", "setup complete" not in vm.console_text(d))
        s.look("setup-refused")
        fill(pin, pin, "boss", pw, pw)
        s.wait("Log in", 300)
        check("the setup works", True)
        s.type("boss\t" + pw + "\n")
        s.wait("LLM not ready", 60)
        s.look("no-model")
        check("without a model the desktop says so", s.absent("LLM ready", proof="LLM not ready"))
        s.click("boss", below=0)
        s.click("Shut down")
        check("it switches off", m.off())
    text = vm.console_text(d)
    check("neither the PIN nor the password is in the system messages", pin not in text and pw not in text)
    vm.remove_copy(d)


def pin():
    right, password, new = steps.secret("test-pin.txt"), steps.secret("admin-password.txt"), secrets.token_hex(4)
    d = vm.make_copy("pin-screen")
    m = Machine(d)
    with m as s:
        s.wait("Enter your PIN", 60)
        for left in ("2 tries left", "1 try left"):
            s.type("00000000\n")
            s.wait(left, 60)
            check(f"wrong PIN: {left}", True)
        s.type("00000000\n")
        s.wait("Locked down", 90)
        s.look("lockdown")
        check("the third wrong PIN locks down, with the reason", bool(s.find("three wrong PINs")) or "three wrong PINs" in s.text().replace("\n", " "))
        s.wait("I have read the reason", 90)  # removing the keys from memory takes a moment
        check("the PIN cannot be typed before the reason is read", s.absent("Enter your PIN", proof="I have read the reason"))
        s.click("I have read the reason")
        s.wait("Enter your PIN")
        s.click("Change PIN")
        s.wait("Repeat the new PIN")
        s.look("change-pin")
        s.type(f"{right}\n{new}\n{new}x\n")
        s.wait("The two new PINs are different")
        check("two different new PINs are refused", True)
        s.key("ctrl+a")  # what was typed stays there and the cursor is in the last field, so only that one is corrected
        s.type(new + "\n")
        login(s, "admin", password)
        check("unlock after a lockdown, with a new PIN", True)
        s.click("admin", below=0)
        s.click("Shut down")
        check("it switches off", m.off())
    with m as s:
        s.wait("Enter your PIN", 60)
        s.type(right + "\n")
        s.wait("2 tries left", 60)
        check("the old PIN no longer works", True)
        s.type(new + "\n")
        s.wait("Log in", 120)
        check("the new PIN works", True)
        s.click("Shut down")
        check("Shut down works on the login screen", m.off())
    vm.remove_copy(d)


def restart():
    """Restart from the PIN screen and from the menu of the desktop."""
    d = vm.make_copy("restart-screen")

    def starts():
        return vm.console_text(d).count("Run /sbin/vinit")

    m = Machine(d)
    with m as s:
        for where, login_first in (("the PIN screen", False), ("the menu", True)):
            s.wait("Enter your PIN", 90)
            before = starts()
            if login_first:
                s.type(steps.secret("test-pin.txt") + "\n")
                login(s, "admin", steps.secret("admin-password.txt"))
                s.click("admin", below=0)
            s.click("Restart")
            check(f"Restart from {where} starts VaultOS again", vm.wait_for(lambda: starts() == before + 1, 90))
            s.wait("Enter your PIN", 90)
            check("it asks for the PIN, without a lockdown", s.absent("Locked down", proof="Enter your PIN") and "LOCKDOWN" not in vm.console_text(d))
        s.click("Shut down")
        check("Shut down works on the PIN screen", m.off())
    vm.remove_copy(d)


def update():
    """Installs a signed update from an attached disk, through Settings."""
    pin_, password = steps.secret("test-pin.txt"), steps.secret("admin-password.txt")
    bundle = vm.IMAGE / "update.bundle"
    if not bundle.is_file():
        raise vm.Problem(f"needs {bundle}")
    d = vm.make_copy("update-screen")
    m = Machine(d, update=bundle)
    with m as s:
        s.wait("Enter your PIN", 60)
        s.type(pin_ + "\n")
        login(s, "admin", password)
        s.open("Settings", "Display")
        s.scroll_to("Look again")
        s.wait("Update disk: release")
        s.look("update-offered")
        s.click("Install and restart")
        s.wait("Enter your PIN", 300)
        s.type(pin_ + "\n")
        login(s, "admin", password)
        s.wait("Update finished", 30)
        s.look("update-finished")
        check("the update was installed and the desktop says so", True, next((w["t"] for w in s.words if "release" in w["t"].lower()), ""))
        w = s.find("Update finished")  # the reader does not see a lone "OK"; the button is at the lower right of the message
        s.q.move(w["x"] + 409, w["y"] + 95)
        s.q.button(True)
        s.q.button(False)
        s.gone("Update finished")
        check("OK closes the message", True)
        s.open("Settings", "Display")
        s.scroll_to("Look again")
        s.wait("not newer than this one")
        check("the same update is not offered again", s.absent("Install and restart", proof="Look again"))
        s.close()
        s.click("admin", below=0)
        s.click("Shut down")
        check("it switches off", m.off())
    vm.remove_copy(d)


if __name__ == "__main__":
    parts = {"setup": setup, "pin": pin, "restart": restart, "update": update}
    if set(sys.argv[1:]) - set(parts):
        sys.exit(__doc__)
    shutil.rmtree(t.OUT, ignore_errors=True)
    t.OUT.mkdir(parents=True, mode=0o700)
    for name in sys.argv[1:] or parts:
        try:
            parts[name]()
        except (Missing, vm.Problem) as e:
            check(f"{name}: did not finish", False, str(e))
    print(f"{sum(rows)} of {len(rows)} checks passed. Pictures: {t.OUT}")
    sys.exit(0 if rows and all(rows) else 1)
