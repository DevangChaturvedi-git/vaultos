#!/usr/bin/env python3
"""Writes tests/results/REPORT.md from the output files of one complete test run. Nothing is typed in by hand: a test whose
file is missing or has no PASS or FAIL line is shown as "no result".
usage: report.py <folder with the .txt files> <release.json> <commit> [output file]"""
import json, re, sys
from pathlib import Path

TESTS = [  # file, number of checks in a complete run, what it shows, what it does not show
    ("base", 2, "Setup, unlock and an answer over TLS", ""),
    ("desktop", 11, "Desktop: setup, PIN, login, all apps, hacked apps, no network card, second display type, clean shutdown", "pictures are looked at by a person"),
    ("rounds", 1, "Ten rounds of attacks from hacked apps, LLM and gateway", "a fault in the kernel itself"),
    ("attacks", 60, "Copied disk, changed kernel/system/model, search of the raw disks, wrong PINs, API, older release", "in a VM the TPM is a file: who copies it too defeats the copy protection"),
    ("attacks2", 22, "Power cut, fake disks, updates, copying the model by questions, wipe and recovery", "a patient attacker with many accounts is slowed, not stopped"),
    ("restarts", 1, "50 restarts", ""),
    ("cuts", 1, "20 power cuts, during answers and starts", ""),
    ("load", 1, "Two hours of questions from two users at once", ""),
]


def clean(t):  # the report is public: no folders of the person who ran the tests
    return re.sub(r"/(Users|home)/[^/\s]+", "~", t).replace("|", "\\|")


def main(folder, release, commit, out):
    rel = json.loads(Path(release).read_text()); rows, details, bad = [], [], []
    for name, want, what, limits in TESTS:
        f = Path(folder) / f"{name}.txt"; lines = f.read_text(errors="replace").splitlines() if f.exists() else []
        res = [l for l in lines if re.match(r"(PASS|FAIL):", l)]; p = sum(l.startswith("PASS") for l in res); n = len(res)
        state = "**no result**" if not n else f"**FAILED, {p} of {n}**" if p < n else f"**stopped early, {n} of {want} checks**" if n < want else f"passed, {p} of {n}"
        if p < n or n < want: bad.append(name)
        rows.append(f"| {what} | {state} | {limits or '-'} |")
        info = [l for l in lines if re.search(r"pictures a second|tokens/s\b.*(first|last) tenth|memory used|^problems:|on average", l) and l not in res]
        details.append(f"### {what}\n\n" + ("\n".join("- " + clean(l) for l in res + info) or "No result."))
    text = f"""# VaultOS {rel['version']}: test report

Made by `tests/mac/report.py` from the output of the tests. Image: version {rel['version']} (code {rel['version_code']}, {rel['arch']}), commit
`{commit}`, root hash `{rel['root_hash']}`. The tests ran on throwaway copies of a VM in QEMU on an Apple M4 with
Secure Boot firmware and a **software TPM**. No test ran on a physical machine. **{'Every test passed.' if not bad else 'Not passed or no result: ' + ', '.join(bad) + '.'}**

| Test | Result | What it does not show |
|---|---|---|
""" + "\n".join(rows) + "\n\nThe 16 attack scenarios: `attacks/RESULTS.md`. Known vulnerabilities: `attacks/scan/README.md`.\n\n## Every check\n\n" + "\n\n".join(details) + "\n"
    Path(out).write_text(text); print(f"{out}: {'all passed' if not bad else 'NOT complete: ' + ', '.join(bad)}"); return 1 if bad else 0


if __name__ == "__main__":
    if len(sys.argv) not in (4, 5): sys.exit(__doc__)
    sys.exit(main(*sys.argv[1:4], sys.argv[4] if len(sys.argv) == 5 else "tests/results/REPORT.md"))
