#!/usr/bin/env python3
"""Drives the VaultOS screen of a running VM through QEMU's QMP socket: the pictures are what the
virtual display really shows, and keys and clicks go in through the virtual keyboard and tablet.
usage: uivm.py <qmp socket> shot <file.png> | type <text> | secret <file> | key <a+b> | click <x> <y> |
       drag <x1> <y1> <x2> <y2> | move <x1> <y1> <x2> <y2> | wait-change <seconds>       (positions in 1920x1080)
`secret` types the first line of a file, so that no PIN or password appears in a command or log."""
import json, os, socket, sys, time

W, H = 1920, 1080
PLAIN = {" ": "spc", "\n": "ret", "\t": "tab", "-": "minus", "=": "equal", "[": "bracket_left", "]": "bracket_right", ";": "semicolon",
         "'": "apostrophe", "`": "grave_accent", "\\": "backslash", ",": "comma", ".": "dot", "/": "slash"}
SHIFT = dict(zip('!@#$%^&*()_+{}:"~|<>?', ["1", "2", "3", "4", "5", "6", "7", "8", "9", "0", "minus", "equal", "bracket_left", "bracket_right",
                                          "semicolon", "apostrophe", "grave_accent", "backslash", "comma", "dot", "slash"]))

class QMP:
    def __init__(self, path):
        self.s = socket.socket(socket.AF_UNIX); self.s.connect(path); self.f = self.s.makefile("rw")
        json.loads(self.f.readline()); self.cmd("qmp_capabilities")
    def cmd(self, name, **args):
        self.f.write(json.dumps({"execute": name, "arguments": args}) + "\n"); self.f.flush()
        while True:
            r = json.loads(self.f.readline())
            if "return" in r: return r["return"]
            if "error" in r: raise RuntimeError(f"{name}: {r['error']['desc']}")
    def keys(self, *codes):
        ev = [{"type": "key", "data": {"down": d, "key": {"type": "qcode", "data": c}}} for d, cs in ((True, codes), (False, codes[::-1])) for c in cs]
        for e in ev: self.cmd("input-send-event", events=[e])
        time.sleep(0.03)
    def text(self, t):
        for c in t:
            if c in SHIFT: self.keys("shift", SHIFT[c])
            elif c in PLAIN: self.keys(PLAIN[c])
            elif c.isupper(): self.keys("shift", c.lower())
            else: self.keys(c)
    def move(self, x, y):
        self.cmd("input-send-event", events=[{"type": "abs", "data": {"axis": "x", "value": int(x * 32767 / W)}}, {"type": "abs", "data": {"axis": "y", "value": int(y * 32767 / H)}}])
        time.sleep(0.05)
    def button(self, down): self.cmd("input-send-event", events=[{"type": "btn", "data": {"down": down, "button": "left"}}]); time.sleep(0.05)
    def shot(self, path): self.cmd("screendump", filename=os.path.abspath(path), format="png")

def main(a):
    q = QMP(a[0]); c = a[1]
    if c == "shot": q.shot(a[2])
    elif c == "type": q.text(a[2].encode().decode("unicode_escape"))
    elif c == "secret": q.text(open(os.path.expanduser(a[2])).readline().strip())
    elif c == "key": q.keys(*a[2].split("+"))
    elif c == "move":   # like a hand: many small steps
        x1, y1, x2, y2 = map(float, a[2:6])
        for i in range(21): q.move(x1 + (x2 - x1) * i / 20, y1 + (y2 - y1) * i / 20)
    elif c == "click": q.move(float(a[2]), float(a[3])); q.button(True); q.button(False)
    elif c == "drag":
        x1, y1, x2, y2 = map(float, a[2:6]); q.move(x1, y1); q.button(True)
        for i in range(1, 21): q.move(x1 + (x2 - x1) * i / 20, y1 + (y2 - y1) * i / 20)
        q.button(False)
    else: sys.exit(__doc__)

if __name__ == "__main__": main(sys.argv[1:]) if len(sys.argv) > 2 else sys.exit(__doc__)
