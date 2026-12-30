#!/usr/bin/env python3
"""Developers only: turns a signed development image into a ready VaultOS on this Mac.

usage: dev_setup.py <folder with vaultos-disk.img and update.bundle>

~/.vaultos/image needs code.fd, vars.fd (with your Secure Boot certificates) and model.gguf. The keys, PIN and
passwords come from ~/.vaultos-dev/keys (or $VAULTOS_DEV_KEYS; use it together with $VAULTOS_HOME). It makes a new main VM, does the first setup on its console, encrypts
the model to the key of that VM and unlocks it once. An existing main VM is never touched.
"""
import subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "cli"), str(ROOT / "attacks")]
import steps, vm  # noqa: E402


def answer(con, prompt, text):
    if not con.expect(prompt, 120):
        raise vm.Problem(f"the console did not ask for: {prompt}")
    con.send(text)


def console(d, seconds=180):
    con = vm.Console(d)
    if not con.prompt(seconds):
        raise vm.Problem(f"no console prompt; see {d / 'console.log'}")
    return con


def off(con, machine):
    con.send("poweroff")
    con.close()
    if not vm.wait_for(lambda: machine.poll() is not None, 90):
        raise vm.Problem("VaultOS did not switch itself off")


def setup(built):
    if vm.MAIN.exists():
        raise vm.Problem(f"{vm.MAIN} already exists. Move it away first if you want a new one.")
    if (vm.IMAGE / "model.vmodel").exists():  # it is encrypted to the key of an earlier VM and useless for a new one
        raise vm.Problem(f"{vm.IMAGE / 'model.vmodel'} belongs to an earlier VM. Keep it with that VM, or delete it.")
    need = [vm.IMAGE / f for f in ("code.fd", "vars.fd", "model.gguf")] + [built / "vaultos-disk.img"]
    if missing := [str(p) for p in need if not p.is_file()]:
        raise vm.Problem("missing: " + ", ".join(missing))
    pin, password = steps.secret("test-pin.txt"), steps.secret("admin-password.txt")
    vm.clone_file(built / "vaultos-disk.img", vm.IMAGE / "disk.img")
    if (built / "update.bundle").is_file():
        vm.clone_file(built / "update.bundle", vm.IMAGE / "update.bundle")
    if (built / "update-broken.bundle").is_file():
        vm.clone_file(built / "update-broken.bundle", vm.IMAGE / "update-broken.bundle")
    empty = vm.IMAGE / "no-model.img"
    empty.write_bytes(bytes(1 << 20))
    vm.create_main()

    print("First start, without a model")
    machine = vm.start(vm.MAIN, "VaultOS - first setup", empty)
    con = console(vm.MAIN)
    con.send("setup")
    for prompt, text in ((r"new PIN .*: ", pin), (r"repeat PIN: ", pin), (r"admin user name: ", "admin"),
                         (r"admin password .*: ", password), (r"repeat password: ", password)):
        answer(con, prompt, text)
    if not con.expect(r"setup complete", 300):
        raise vm.Problem(f"the setup did not finish; see {vm.MAIN / 'console.log'}")
    con.expect(steps.READY, 60)
    con.send("keys")
    if not con.expect(r"model recipient +age1[0-9a-z]{58}", 30):
        raise vm.Problem("the device key was not shown")
    recipient = vm.console_text(vm.MAIN)[:con.pos].split()[-1]
    con.expect(steps.READY, 30)
    off(con, machine)
    empty.unlink()

    print("Encrypting the model to this VM's key")
    subprocess.run(["go", "run", "./cmd/vault-tool", "encrypt-model", str(vm.IMAGE / "model.gguf"),
                    str(vm.IMAGE / "model.vmodel"), recipient, str(steps.KEYS)], cwd=ROOT / "services", check=True)

    print("Second start, with the model")
    machine = vm.start(vm.MAIN, "VaultOS")
    con = console(vm.MAIN)
    con.send("unlock")
    answer(con, r"PIN: ", pin)
    if not con.expect(r"state: RUNNING", 600):
        raise vm.Problem(f"it did not unlock; see {vm.MAIN / 'console.log'}")
    con.expect(steps.READY, 30)
    con.send("status")
    con.expect(steps.READY, 60)
    print(vm.console_text(vm.MAIN)[-3500:].replace(pin, "[PIN hidden]").replace(password, "[password hidden]"))
    off(con, machine)
    print("Ready. Run: vaultos")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    try:
        setup(Path(sys.argv[1]).expanduser().resolve())
    except vm.Problem as e:
        sys.exit(f"dev_setup: {e}")
