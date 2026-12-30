"""Starts and stops VaultOS virtual machines on this Mac, and makes throwaway copies.

Folders, all under ~/.vaultos (or $VAULTOS_HOME):
  image/   disk.img, code.fd, vars.fd, model.vmodel   the built image, plus the encrypted model
  main/    the user's own VaultOS: disk, UEFI variables, data disk, TPM state
  copies/  throwaway copies for attacks; `vaultos reset` removes only these
"""
import fcntl, hashlib, os, re, shutil, socket, struct, subprocess, threading, time
from pathlib import Path

HOME = Path(os.environ.get("VAULTOS_HOME", Path.home() / ".vaultos"))
IMAGE, MAIN, COPIES = HOME / "image", HOME / "main", HOME / "copies"
MEM_MB = 6144  # docs/decisions.md 24: with 4 GB the kernel killed the LLM under load
TOOLS = ("qemu-system-aarch64", "qemu-img", "swtpm", "mcopy")
STATE_FILES = ("boot.img", "vars.fd", "data.qcow2")
MARK = ".throwaway-copy"
ANSI = re.compile(r"\x1b\[[0-9;=?]*[a-zA-Z]|\r")


class Problem(Exception):
    """Something the user can act on; shown without a traceback."""


def problems(need_memory=True):
    """Everything that would stop VaultOS from starting, in plain words."""
    out = [f"{t} is not installed (brew install qemu swtpm mtools)" for t in TOOLS if not shutil.which(t)]
    out += [f"missing file: {IMAGE / f}" for f in ("disk.img", "code.fd", "vars.fd", "model.vmodel")
            if not (IMAGE / f).is_file()]
    if need_memory and (free := available_mb()) < MEM_MB:
        out.append(f"not enough free memory: VaultOS needs {MEM_MB} MB, about {free} MB is available")
    return out


def available_mb():
    text = subprocess.run(["vm_stat"], capture_output=True, text=True, check=True).stdout
    page = int(re.search(r"page size of (\d+)", text)[1])
    kinds = ("free", "inactive", "speculative", "purgeable")
    return sum(int(re.search(rf"Pages {k}:\s+(\d+)", text)[1]) for k in kinds) * page >> 20


def pid(d):
    """The QEMU process of this VM, or None. The command line is checked because process ids are reused."""
    try:
        n = int((d / "qemu.pid").read_text())
    except (OSError, ValueError):
        return None
    cmd = subprocess.run(["ps", "-ww", "-o", "command=", "-p", str(n)], capture_output=True, text=True).stdout
    return n if "qemu-system-aarch64" in cmd and str(d / "boot.img") in cmd else None


def has_network(n):
    """Whether the running VM with process id n was given a network card. An unclear answer counts as yes."""
    cmd = subprocess.run(["ps", "-ww", "-o", "command=", "-p", str(n)], capture_output=True, text=True).stdout
    return "-nic none" not in cmd


def opt(p):
    return str(p).replace(",", ",,")  # QEMU separates options with commas


def screen_size():
    """The usable size of the Mac's main screen. In full screen QEMU stretches the picture to it but does not correct the
    mouse for that, so the virtual screen needs the same shape. Tests without a window always use 1920x1080."""
    if not os.environ.get("VAULTOS_HEADLESS"):
        ask = ('ObjC.import("AppKit"); const s = $.NSScreen.mainScreen, f = s.frame.size, i = s.safeAreaInsets;'
               '[f.width - i.left - i.right, f.height - i.top - i.bottom].join(" ")')
        try:
            out = subprocess.run(["osascript", "-l", "JavaScript", "-e", ask], capture_output=True, text=True, timeout=10).stdout
            w, h = (int(float(x)) for x in out.split())
            if 1280 <= w <= 3840 and 720 <= h <= 2400:
                return w // 8 * 8, h // 2 * 2
        except (OSError, ValueError, subprocess.TimeoutExpired):
            pass
    return 1920, 1080


def qemu_command(d, title, model, fullscreen=False, dev_port=None, network=True, update=None):
    net = "user,id=net0,restrict=on"
    if dev_port:
        net += f",hostfwd=tcp:127.0.0.1:{int(dev_port)}-:443"
    width, height = screen_size()
    return ["qemu-system-aarch64", "-name", opt(title), "-M", "virt,acpi=off", "-accel", "hvf", "-cpu", "host",
            "-smp", "4", "-m", str(MEM_MB),
            # VAULTOS_HEADLESS=1 is for unattended tests: no window, but the virtual screen still exists
            "-display", "none" if os.environ.get("VAULTOS_HEADLESS") else "cocoa" + (",full-screen=on" if fullscreen else ""),
            "-device", f"virtio-gpu-pci,xres={width},yres={height}", "-device", "virtio-keyboard-pci", "-device", "virtio-tablet-pci",
            "-drive", f"if=pflash,format=raw,readonly=on,file={opt(IMAGE / 'code.fd')}",
            "-drive", f"if=pflash,format=raw,file={opt(d / 'vars.fd')}",
            "-drive", f"if=none,id=boot,format=raw,file={opt(d / 'boot.img')}",
            "-device", "virtio-blk-pci,drive=boot,bootindex=0",
            "-drive", f"if=none,id=data,format=qcow2,file={opt(d / 'data.qcow2')}", "-device", "virtio-blk-pci,drive=data",
            "-drive", f"if=none,id=model,format=raw,readonly=on,file={opt(model)}", "-device", "virtio-blk-pci,drive=model",
            # must stay the fourth disk: VaultOS looks for an update on /dev/vdd
            *(["-drive", f"if=none,id=upd,format=raw,readonly=on,file={opt(update)}", "-device", "virtio-blk-pci,drive=upd"] if update else []),
            # Relative socket paths: macOS allows only 103 characters, so QEMU runs inside the VM's folder.
            "-chardev", "socket,id=chrtpm,path=tpm.sock", "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
            "-device", "tpm-tis-device,tpmdev=tpm0,ppi=off",
            *(["-netdev", net, "-device", "virtio-net-pci,netdev=net0,romfile="] if network else ["-nic", "none"]),
            "-object", "rng-random,filename=/dev/urandom,id=rng0", "-device", "virtio-rng-pci,rng=rng0",
            "-chardev", "socket,id=con,path=console.sock,server=on,wait=off,logfile=console.log", "-serial", "chardev:con",
            "-monitor", "unix:monitor.sock,server,nowait"] \
        + (["-qmp", "unix:qmp.sock,server=on,wait=off"] if os.environ.get("VAULTOS_HEADLESS") else [])  # keys and pictures for tests


def create_main():
    if MAIN.exists():
        missing = [f for f in STATE_FILES if not (MAIN / f).is_file()]
        if missing:  # never fill the gap: a fresh data disk here would hide lost data
            raise Problem(f"{MAIN} is incomplete (missing {', '.join(missing)}). Nothing was changed.")
        return
    tmp = HOME / "main.new"
    if tmp.exists():
        raise Problem(f"an earlier first start was interrupted. Check {tmp}, move it away and try again.")
    (tmp / "tpm").mkdir(parents=True, mode=0o700)
    clone_file(IMAGE / "disk.img", tmp / "boot.img")
    clone_file(IMAGE / "vars.fd", tmp / "vars.fd")
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", str(tmp / "data.qcow2"), "4G"], check=True)
    tmp.rename(MAIN)


def start(d, title, model=None, **kw):
    """Starts one VM. The lock makes sure that two starts never share a disk."""
    with open(d / "lock", "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Problem("this VaultOS is already being started") from None
        if pid(d):
            raise Problem("this VaultOS is already running")
        for s in ("tpm.sock", "console.sock", "monitor.sock"):
            (d / s).unlink(missing_ok=True)
        (d / "console.log").write_bytes(b"")
        env = {**os.environ, "TMPDIR": "/tmp"}
        with open(d / "host.log", "ab") as log:
            tpm = subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", "dir=tpm", "--ctrl",
                                    "type=unixio,path=tpm.sock", "--terminate"],
                                   cwd=d, env=env, stdout=log, stderr=log, stdin=subprocess.DEVNULL, start_new_session=True)
            wait_for(lambda: (d / "tpm.sock").exists() or tpm.poll() is not None, 10)
            if tpm.poll() is not None or not (d / "tpm.sock").exists():
                tpm.terminate()
                raise Problem(f"the software TPM did not start; see {d / 'host.log'}")
            vm = subprocess.Popen(qemu_command(d, title, model or IMAGE / "model.vmodel", **kw),
                                  cwd=d, env=env, stdout=log, stderr=log, stdin=subprocess.DEVNULL, start_new_session=True)
        (d / "qemu.pid").write_text(str(vm.pid))
        wait_for(lambda: (d / "console.sock").exists() or vm.poll() is not None, 15)
        if vm.poll() is not None or not (d / "console.sock").exists():
            vm.terminate()
            tpm.terminate()
            raise Problem(f"QEMU did not start; see {d / 'host.log'}")
    return vm


def wait_for(check, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.2)
    return bool(check())


def clone_file(src, dst):
    subprocess.run(["cp", "-c", str(src), str(dst)], check=True)  # APFS clone: instant, no extra space


def make_copy(name, with_tpm=True):
    """A throwaway copy of the switched-off main VM."""
    if not MAIN.exists():
        raise Problem("set up VaultOS first: run `vaultos`")
    if pid(MAIN):
        raise Problem("shut down VaultOS first: a running disk cannot be copied correctly")
    d = COPIES / name
    remove_copy(d)
    d.mkdir(parents=True, mode=0o700)
    (d / MARK).touch()
    for f in STATE_FILES:
        clone_file(MAIN / f, d / f)
    if with_tpm:
        shutil.copytree(MAIN / "tpm", d / "tpm")
    else:
        (d / "tpm").mkdir(mode=0o700)  # empty: swtpm creates a different TPM
    return d


def remove_copy(d):
    if not d.exists():
        return
    if d.is_symlink() or d.parent != COPIES or not (d / MARK).is_file():
        raise Problem(f"{d} is not a throwaway copy made by this command; it was left alone")
    if pid(d):
        raise Problem(f"the copy {d.name} is still running; close its window first")
    shutil.rmtree(d)


def fingerprint(d):
    """SHA-256 of everything that makes up a VM, to prove that an attack did not change it."""
    files = [d / f for f in STATE_FILES] + sorted(p for p in (d / "tpm").rglob("*") if p.is_file())
    out = {}
    for p in files:
        with open(p, "rb") as f:
            h = hashlib.sha256()
            while chunk := f.read(1 << 20):
                h.update(chunk)
        out[str(p.relative_to(d))] = h.hexdigest()
    return out


def console_text(d):
    return ANSI.sub("", (d / "console.log").read_text(errors="replace"))


def refuse_lockdown(d):
    """A copy of a locked-down machine asks for a confirmation first, so an attack on it would prove nothing."""
    if (m := re.search(r"state: LOCKDOWN\s+reason: (.*)", console_text(d))):
        raise Problem(f"the main VaultOS is in lockdown ({m[1].strip()}). Start it, read the reason, unlock it and shut it down. Then try again.")


class Console:
    """Types on the VM's serial console. Output is read from console.log, which QEMU always writes."""

    def __init__(self, d, drain=True):
        self.d, self.pos = d, 0
        here = os.getcwd()
        self.s = socket.socket(socket.AF_UNIX)
        os.chdir(d)  # short path, see qemu_command
        try:
            self.s.connect("console.sock")
        finally:
            os.chdir(here)
        # QEMU stops the console, and its log, when nobody reads this socket and its buffer is full.
        if drain:
            threading.Thread(target=self._drain, daemon=True).start()

    def _drain(self):
        try:
            while self.s.recv(65536):
                pass
        except OSError:
            pass  # closed

    def expect(self, pattern, seconds):
        def found():
            m = re.search(pattern, console_text(self.d)[self.pos:])
            if m:
                self.pos += m.end()
            return m
        return wait_for(found, seconds)

    def skip(self):
        """Ignore everything printed so far."""
        self.pos = len(console_text(self.d))

    def prompt(self, seconds):
        """Waits for the command prompt. System messages can be printed after it, so Enter is pressed again."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            text = console_text(self.d)
            if not re.search(r"state: [A-Z]+", text):  # not started yet: Enter would reach the firmware
                time.sleep(0.3)
                continue
            if re.search(r"vaultos> ?$", text):
                self.skip()
                return True
            self.send("")
            time.sleep(1.5)
        return False

    def send(self, text):
        self.s.sendall(text.encode() + b"\r")

    def close(self):
        self.s.close()


def monitor(d, command):
    here = os.getcwd()
    with socket.socket(socket.AF_UNIX) as s:
        os.chdir(d)
        try:
            s.connect("monitor.sock")
        finally:
            os.chdir(here)
        s.settimeout(5)
        s.recv(4096)
        s.sendall(command.encode() + b"\n")
        s.recv(4096)


def partitions(img):
    """Byte offset of each GPT partition, by number."""
    with open(img, "rb") as f:
        f.seek(512)
        h = f.read(92)
        if h[:8] != b"EFI PART":
            raise Problem(f"{img} has no GPT partition table")
        lba, count, size = struct.unpack_from("<QII", h, 72)
        f.seek(lba * 512)
        table = f.read(count * size)
    return {i + 1: struct.unpack_from("<Q", table, i * size + 32)[0] * 512
            for i in range(count) if any(table[i * size:i * size + 16])}


def flip_byte(path, offset):
    with open(path, "r+b") as f:
        f.seek(offset)
        old = f.read(1)
        if not old:
            raise Problem(f"offset {offset} is past the end of {path}")
        f.seek(offset)
        f.write(bytes([old[0] ^ 0xFF]))
    return f"byte {offset}: {old[0]:02x} -> {old[0] ^ 0xFF:02x}"
