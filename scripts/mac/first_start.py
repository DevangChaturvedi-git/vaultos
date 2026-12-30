#!/usr/bin/env python3
"""The owner's first start. usage: first_start.py [<signed release folder> <model.gguf>]
Without arguments: dist/owner-release/signed and the only .gguf in models/. `vaultos` runs this by itself the first time.

Opens VaultOS in its window. YOU choose the PIN and the admin password there: this script never sees them.
Then it reads the new device's public key, encrypts the LLM to it, and starts VaultOS again. After that only
the `vaultos` command is needed. An existing VaultOS is never touched.
"""
import os, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "cli"))
import vm  # noqa: E402

SECRETS = Path(os.environ.get("VAULTOS_SECRETS", Path.home() / "Desktop/vault-os-secrets"))
VARS = Path(os.environ.get("VARS", ROOT / "fw/vaultos-vars-aavmf.fd"))


def recipient(machine):
    """Waits, as long as the owner needs, until the setup has made the device key."""
    con = vm.Console(vm.MAIN)
    if not con.prompt(180):
        raise vm.Problem(f"VaultOS did not start; see {vm.MAIN / 'console.log'}")
    while machine.poll() is None:
        con.skip()
        con.send("keys")
        if con.expect(r"model recipient +age1[0-9a-z]{58}", 5):
            key = re.findall(r"age1[0-9a-z]{58}", vm.console_text(vm.MAIN)[:con.pos])[-1]
            return con, key
    raise vm.Problem("the window was closed before the setup was finished. Run this command again.")


def main(signed, gguf):
    files = {signed / "vaultos-disk.img": "disk.img", ROOT / "fw/aavmf-code-secboot.fd": "code.fd", VARS: "vars.fd"}
    if missing := [str(p) for p in [*files, gguf, SECRETS / "model.key", ROOT / "bin/vault-tool"] if not p.is_file()]:
        raise vm.Problem("missing: " + ", ".join(missing))
    model, empty = vm.IMAGE / "model.vmodel", vm.IMAGE / "no-model.img"
    if model.exists():
        raise vm.Problem("VaultOS is already set up on this Mac. Start it with: vaultos")
    if vm.available_mb() < vm.MEM_MB:
        raise vm.Problem(f"VaultOS needs {vm.MEM_MB} MB of free memory; about {vm.available_mb()} MB is available")
    vm.IMAGE.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not vm.MAIN.exists():
        for src, name in files.items():
            (vm.IMAGE / name).unlink(missing_ok=True)
            vm.clone_file(src, vm.IMAGE / name)
    empty.write_bytes(bytes(1 << 20))
    vm.create_main()
    machine = vm.start(vm.MAIN, "VaultOS", empty)
    print("VaultOS is starting in its own window.\n"
          "Choose your PIN and your admin account THERE, and write them down: a forgotten PIN cannot be recovered.\n"
          "This command waits for you and then continues by itself.", flush=True)
    con, key = recipient(machine)
    print("Setup finished. VaultOS switches off for a moment while the LLM is encrypted to this device.", flush=True)
    con.send("poweroff")
    con.close()
    if not vm.wait_for(lambda: machine.poll() is not None, 90):
        raise vm.Problem("VaultOS did not switch itself off")
    empty.unlink()
    part = model.with_suffix(".part")
    part.unlink(missing_ok=True)
    subprocess.run([str(ROOT / "bin/vault-tool"), "encrypt-model", str(gguf), str(part), key, str(SECRETS)],
                   check=True, stdout=subprocess.DEVNULL)
    part.rename(model)
    vm.start(vm.MAIN, "VaultOS")
    print("Ready. Enter your PIN in the window. From now on, start VaultOS with: vaultos")


if __name__ == "__main__":
    args = [Path(a).expanduser().resolve() for a in sys.argv[1:]]
    if not args:
        args = [ROOT / "dist/owner-release/signed", *(ROOT / "models").glob("*.gguf")]
    if len(args) != 2:
        sys.exit(__doc__)
    try:
        main(*args)
    except vm.Problem as e:
        sys.exit(f"first_start: {e}")
