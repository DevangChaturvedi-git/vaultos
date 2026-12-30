#!/usr/bin/env python3
"""Sorts the kernel findings by whether we compile the affected code at all.

usage: kernel_files.py <results.txt> <list of compiled .c files> <folder with one CVE record per file (cveawg.mitre.org)>
The kernel's CVE records name the changed source files. A finding whose files are not compiled cannot affect the image. They also say in which version each fault was fixed, which the NVD often misses.
"""
import json, re, sys
from pathlib import Path

results, built, records = Path(sys.argv[1]).read_text(), set(Path(sys.argv[2]).read_text().split()), Path(sys.argv[3])
part = re.search(r"^linux .*?\n(.*?)^\S", results, re.S | re.M)[1]
KERNEL = json.loads((Path(__file__).resolve().parent / "components.json").read_text())
KERNEL = next(c["version"] for c in KERNEL["components"] if c["name"] == "linux")
series, ours = KERNEL.rsplit(".", 1)


def fixed(cna):
    """The kernel's own record lists "from this version of the series on: unaffected"."""
    for a in cna.get("affected", []):
        for v in a.get("versions", []):
            if v.get("status") == "unaffected" and v.get("lessThanOrEqual") == series + ".*" and int(v["version"].rsplit(".", 1)[1]) <= int(ours):
                return True
    return False


groups = {"already fixed in our kernel version": [], "compiled": [], "header only": [], "not compiled": [], "no files named": []}
for line in part.splitlines():
    cve, score, vector = line.split()[:3]
    cna = json.loads((records / f"{cve}.json").read_text())["containers"]["cna"]
    files = sorted({f for a in cna.get("affected", []) for f in a.get("programFiles", [])})
    code = [f for f in files if f.endswith((".c", ".S"))]
    used = [f for f in code if f in built or f.replace(".S", ".c") in built]
    kind = "already fixed in our kernel version" if fixed(cna) else "no files named" if not files else "compiled" if used else "not compiled" if code else "header only"
    groups[kind].append((cve, score, vector, cna.get("title") or line.split("  ", 5)[-1][:90], used or files))
for kind, items in groups.items():
    print(f"\n## {kind}: {len(items)}\n")
    if kind not in ("not compiled", "already fixed in our kernel version"):
        for cve, score, vector, title, files in items:
            print(f"- {cve} ({score}, {vector}) {title[:110]}. Files: {', '.join(files[:4]) or 'none'}")
    else:
        print(", ".join(i[0] for i in items))
