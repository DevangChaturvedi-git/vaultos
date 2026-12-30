#!/usr/bin/env python3
"""Attacks 3, 4, 5 and 7 on copies of the emulated x86-64 PC. usage: attacks.py <folder prepared by run.py>
The verdicts and patterns are those of attacks/outside.py; only the disk layout differs (one disk, NVMe)."""
import shutil, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "cli"), str(ROOT / "attacks"), str(Path(__file__).parent)]
import outside, pc, steps, vm  # noqa: E402


def copy(src, name, tpm=True):
    d = src.parent / f"copy-{name}"
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir()
    for f in ("disk.img", "vars.fd", "code.fd"):
        vm.clone_file(src / f, d / f)
    if tpm:
        shutil.copytree(src / "tpm", d / "tpm")
    return d


def changed_kernel(d):
    esp = f"{d / 'disk.img'}@@{vm.partitions(d / 'disk.img')[1]}"
    for f in ("EFI/vaultos/a.efi", "EFI/vaultos/b.efi", "EFI/BOOT/BOOTX64.EFI"):
        k = d / "kernel.tmp"
        k.unlink(missing_ok=True)
        subprocess.run(["mcopy", "-n", "-i", esp, f"::/{f}", str(k)], check=True)
        vm.flip_byte(k, 3_000_000)
        subprocess.run(["mcopy", "-o", "-i", esp, str(k), f"::/{f}"], check=True)


def changed_system(d):
    p = vm.partitions(d / "disk.img")
    for n in (2, 3):
        vm.flip_byte(d / "disk.img", p[n] + (5 << 20) + 1234)


def watch(d, n, pin=None, seconds=100):
    p = pc.start(d)
    con = vm.Console(d)
    try:
        if pin and con.prompt(seconds):
            con.send("unlock")
            con.expect("PIN: ", 30)
            con.send(pin)
        got = [None, []]

        def decided():
            got[:] = outside.judge(outside.SCENARIOS[n], vm.console_text(d))
            return got[0]
        vm.wait_for(decided, seconds)
        return got
    finally:
        con.close()
        p.terminate()
        p.wait(20)


class PC(steps.Guest):
    def boot(self):
        self.machine = pc.start(self.d)
        self.con = vm.Console(self.d)
        if not self.con.prompt(120):
            raise vm.Problem("no console")


def main(src):
    pin = steps.secret("test-pin.txt")
    before = subprocess.run(["shasum", "-a", "256", str(src / "disk.img"), str(src / "vars.fd")], capture_output=True, text=True).stdout
    rows = []
    for n, name, change, tpm, p in ((4, "changed system", changed_system, True, None), (5, "changed kernel", changed_kernel, True, None),
                                    (3, "another TPM, right PIN", None, False, pin)):
        d = copy(src, str(n), tpm)
        if change:
            change(d)
        rows.append((n, name, *watch(d, n, p)))
        shutil.rmtree(d)
    d = copy(src, "7")
    g = PC(d, "x86", print)
    try:
        r, e, why = steps.guess_pin(g)
    finally:
        g.close()
    rows.append((7, "three wrong PINs", r, e or [why]))
    shutil.rmtree(d)
    for n, name, result, evidence in rows:
        print(f"{n}  {name}: {result or outside.UNCLEAR}\n     " + "\n     ".join(x[:170] for x in evidence))
    same = subprocess.run(["shasum", "-a", "256", str(src / "disk.img"), str(src / "vars.fd")], capture_output=True, text=True).stdout == before
    print("The original disk is unchanged." if same else "WARNING: the original changed")
    return 0 if same and all(r[2] for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]).resolve()) if len(sys.argv) == 2 else __doc__)
