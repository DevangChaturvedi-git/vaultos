#!/usr/bin/env python3
"""An emulated PC for the x86-64 image: q35, UEFI with Secure Boot, TPM 2.0 and ONE disk. Slow: every instruction is
emulated on an ARM Mac, so its speed says nothing about a real PC.

  pc.py start <folder>    starts the PC whose disk.img, code.fd and vars.fd are in <folder>, without a window
  pc.py stop <folder>
  pc.py log <folder>
The disk must have been made by scripts/install-pc.sh. Firmware: Ubuntu's `ovmf` package, OVMF_CODE_4M.secboot.fd,
and OVMF_VARS_4M.fd with our certificates added by virt-fw-vars (docs/images.md).
"""
import os, signal, subprocess, sys, time
from pathlib import Path


def command(d, memory=os.environ.get("PC_MEMORY", "6144"), cpus="4"):
    return ["qemu-system-x86_64", "-name", f"vaultos-x86-{d.name}", "-M", "q35,smm=on", "-accel", "tcg,thread=multi", "-cpu", "max",
            "-smp", cpus, "-m", memory, "-display", "none",
            # the variable store can be changed only by the firmware itself, as on a PC with Secure Boot
            "-global", "driver=cfi.pflash01,property=secure,value=on", "-global", "ICH9-LPC.disable_s3=1",
            "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file=code.fd",
            "-drive", "if=pflash,unit=1,format=raw,file=vars.fd",
            "-drive", "if=none,id=disk,format=raw,file=disk.img", "-device", "nvme,drive=disk,serial=VAULTOSTEST,bootindex=0",
            "-chardev", "socket,id=chrtpm,path=tpm.sock", "-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-crb,tpmdev=tpm0",
            "-object", "rng-random,filename=/dev/urandom,id=rng0", "-device", "virtio-rng-pci,rng=rng0",
            # no way out; only the VaultOS API is reachable, from this Mac
            "-netdev", f"user,id=net0,restrict=on,hostfwd=tcp:127.0.0.1:{os.environ.get('PC_PORT', '18444')}-:443", "-device", "virtio-net-pci,netdev=net0,romfile=",
            "-device", "virtio-gpu-pci,xres=1920,yres=1080", "-device", "qemu-xhci", "-device", "usb-kbd", "-device", "usb-tablet",
            "-chardev", "socket,id=con,path=console.sock,server=on,wait=off,logfile=console.log", "-serial", "chardev:con",
            "-monitor", "unix:monitor.sock,server,nowait", "-qmp", "unix:qmp.sock,server=on,wait=off"]


def start(d):
    (d / "tpm").mkdir(exist_ok=True, mode=0o700)
    for s in ("tpm.sock", "console.sock", "monitor.sock", "qmp.sock"):
        (d / s).unlink(missing_ok=True)
    (d / "console.log").write_bytes(b"")
    with open(d / "host.log", "ab") as log:
        opts = dict(cwd=d, stdout=log, stderr=log, stdin=subprocess.DEVNULL, start_new_session=True)
        subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", "dir=tpm", "--ctrl", "type=unixio,path=tpm.sock", "--terminate"], **opts)
        for _ in range(50):
            if (d / "tpm.sock").exists():
                break
            time.sleep(0.1)
        p = subprocess.Popen(command(d), **opts)
    (d / "qemu.pid").write_text(str(p.pid))
    time.sleep(2)
    if p.poll() is not None:
        sys.exit(f"QEMU did not start:\n{(d / 'host.log').read_text()[-800:]}")
    return p


def stop(d):
    pid = int((d / "qemu.pid").read_text())
    cmd = subprocess.run(["ps", "-ww", "-o", "command=", "-p", str(pid)], capture_output=True, text=True).stdout
    if f"vaultos-x86-{d.name}" in cmd:  # never another program that got the same number
        os.kill(pid, signal.SIGTERM)


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("start", "stop", "log"):
        sys.exit(__doc__)
    folder = Path(sys.argv[2]).resolve()
    if sys.argv[1] == "log":
        sys.stdout.write((folder / "console.log").read_text(errors="replace"))
    else:
        {"start": start, "stop": stop}[sys.argv[1]](folder)
