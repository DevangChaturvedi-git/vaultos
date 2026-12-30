#!/usr/bin/env python3
"""Measures a running test VM that was started with SCREEN=1 VNC=1 and is logged in with Chat open.
usage: measure.py <vm folder>
1. Second display type: reads the screen through QEMU's VNC display and compares it with the picture QEMU takes itself.
2. Smoothness: drags the Chat window for some seconds, first idle and then while the LLM answers, and counts how many
   different pictures the display really showed. The counting takes time itself, so the true rate is at least this high."""
import hashlib, os, socket, struct, sys, threading, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import uivm  # noqa: E402


class Vnc:
    """Just enough of RFB 3.8 to read the whole screen."""
    def __init__(self, path):
        self.s = socket.socket(socket.AF_UNIX); self.s.connect(str(path)); self.f = self.s.makefile("rb")
        self.f.read(12); self.s.sendall(b"RFB 003.008\n")
        assert 1 in self.f.read(self.f.read(1)[0]), "no login-free VNC on the private socket"
        self.s.sendall(b"\1"); assert self.f.read(4) == bytes(4)
        self.s.sendall(b"\1")
        self.w, self.h = struct.unpack(">HH", self.f.read(4)); self.f.read(16); self.f.read(struct.unpack(">I", self.f.read(4))[0])
        self.s.sendall(struct.pack(">B3xBBBBHHHBBB3x", 0, 32, 24, 0, 1, 255, 255, 255, 16, 8, 0))   # 32 bit, blue first
        self.s.sendall(struct.pack(">BxHi", 2, 1, 0))                                            # raw pixels only
        self.pix = bytearray(self.w * self.h * 4)

    def ask(self, incremental):
        self.s.sendall(struct.pack(">BBHHHH", 3, incremental, 0, 0, self.w, self.h))

    def update(self):
        while True:
            kind = self.f.read(1)[0]
            if kind == 0:
                break
            if kind == 1: self.f.read(1); self.f.read(6 * struct.unpack(">HH", self.f.read(4))[1])
            elif kind == 3: self.f.read(3); self.f.read(struct.unpack(">I", self.f.read(4))[0])
        self.f.read(1); n = struct.unpack(">H", self.f.read(2))[0]; changed = 0
        for _ in range(n):
            x, y, w, h, enc = struct.unpack(">HHHHi", self.f.read(12)); assert enc == 0
            data = self.f.read(w * h * 4); changed += w * h
            for r in range(h):
                o = ((y + r) * self.w + x) * 4; self.pix[o:o + w * 4] = data[r * w * 4:(r + 1) * w * 4]
        return changed


def ppm(path):
    b = Path(path).read_bytes(); parts, i = [], 0
    while len(parts) < 4:
        j = min(k for k in (b.find(b" ", i), b.find(b"\n", i)) if k >= 0); parts.append(b[i:j]); i = j + 1
    return int(parts[1]), int(parts[2]), b[i:]


def same_screen(q, v):
    for _ in range(5):   # the clock or the text cursor may change between the two pictures
        v.ask(0); v.update(); out = "/tmp/vaultos-shot.ppm"
        q.cmd("screendump", filename=out); w, h, rgb = ppm(out); os.unlink(out)
        vnc = bytearray(w * h * 3)
        vnc[0::3], vnc[1::3], vnc[2::3] = v.pix[2::4], v.pix[1::4], v.pix[0::4]
        diff = sum(a != b for a, b in zip(rgb, vnc)) if rgb != bytes(vnc) else 0
        if (w, h) == (v.w, v.h) and diff < w * h * 3 // 2000:
            print(f"PASS: the VNC display shows the same {w}x{h} desktop as QEMU's own picture ({diff} of {w * h * 3} colour values differ)")
            return
        time.sleep(1)
    print(f"FAIL: the two displays differ in {diff} colour values")


def drag(q, seconds, stop):
    """Moves the window from side to side, about 100 positions a second."""
    q.move(800, 104); q.button(True); end = time.time() + seconds; i = 0
    while time.time() < end:
        x = 800 + 300 * abs((i % 120) / 60 - 1); i += 1
        q.cmd("input-send-event", events=[{"type": "abs", "data": {"axis": "x", "value": int(x * 32767 / 1920)}}]); time.sleep(0.008)
    q.button(False); stop.set()


def smooth(q, v, name, seconds=6):
    stop = threading.Event(); t = threading.Thread(target=drag, args=(q, seconds, stop)); t.start()
    time.sleep(0.5); start = time.time(); times = []; v.ask(1); v.s.settimeout(1)
    while not stop.is_set():
        try:
            if v.update() > 20000: times.append(time.time())   # more than a text cursor or the clock
            v.ask(1)
        except (TimeoutError, socket.timeout): break
    t.join(); gaps = sorted(b - a for a, b in zip(times, times[1:]))
    if len(gaps) < 5: print(f"FAIL: {name}: only {len(times)} pictures"); return
    print(f"{name}: {len(times) / (times[-1] - start):.0f} pictures a second, typical gap {gaps[len(gaps) // 2] * 1000:.0f} ms, 95 % under {gaps[int(len(gaps) * .95)] * 1000:.0f} ms, longest {gaps[-1] * 1000:.0f} ms")


def main(d):
    q, v = uivm.QMP(str(d / "qmp.sock")), Vnc(d / "vnc.sock")
    same_screen(q, v)
    smooth(q, v, "moving the window, LLM idle")
    v = Vnc(d / "vnc.sock")
    q.move(700, 783); q.button(True); q.button(False); time.sleep(.3)
    q.text("Write a long story about a lighthouse keeper.\n"); time.sleep(3)
    smooth(q, v, "moving the window while the LLM answers")


if __name__ == "__main__":
    main(Path(sys.argv[1])) if len(sys.argv) == 2 else sys.exit(__doc__)
