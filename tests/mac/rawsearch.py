#!/usr/bin/env python3
"""Search raw disk images for plaintext secrets and model bytes. Prints PASS/FAIL lines.
usage: rawsearch.py <secrets-dir> <model.gguf> <codeword> <file>..."""
import mmap, os, sys
sec, gguf, word, files = sys.argv[1], sys.argv[2], sys.argv[3].encode(), sys.argv[4:]
line = lambda p: open(os.path.join(sec, p), "rb").readline().strip()
needles = {"the PIN": line("test-pin.txt"), "the admin password": line("admin-password.txt"),
           "the user password": line("user-password.txt"), "an age secret key": b"AGE-SECRET-KEY-1",
           "the chat codeword": word, "model tensor name token_embd.weight": b"token_embd.weight"}
with open(gguf, "rb") as g:
    for off in (50 << 20, 500 << 20, 1 << 30):
        g.seek(off); needles["64 model bytes at offset %d" % off] = g.read(64)
ok = True
for f in files:
    size = os.path.getsize(f)
    with open(f, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as m:
        for name, n in needles.items():
            hit = m.find(n) >= 0
            ok &= not hit
            print("%s: %s in %s (%d bytes)" % ("FAIL: found" if hit else "PASS: no", name, os.path.basename(f), size))
sys.exit(0 if ok else 1)
