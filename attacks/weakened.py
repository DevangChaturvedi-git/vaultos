#!/usr/bin/env python3
"""Proves that the attacks can fail VaultOS. On the weakened test image, whose protections are switched off, the
attacks below must report "Attack succeeded". If one does not, its good result on the real image means nothing.

usage: VAULTOS_HOME=~/.vaultos-weak VAULTOS_DEV_KEYS=~/.vaultos-dev/weak-keys attacks/weakened.py [numbers]
"""
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent / "cli")]
import outside, vm  # noqa: E402

# what the weakened image switches off, and so what must be shown as a success of the attacker
RED = {3: "any TPM opens the disk", 4: "no check of the system files", 5: "Secure Boot is off", 7: "any PIN is accepted",
       9: "no sandbox around the LLM", 10: "no admin check", 11: "no limits and no alert", 12: "no signature or version check of updates",
       14: "no check of the audit log"}
# 1, 2, 6, 8, 13 and 15 keep their protection in that image, because their checks were not switched off.
# Their "Attack succeeded" is covered by cli/tests only.


def main(numbers):
    log = vm.MAIN / "console.log"
    if not log.is_file() or "UNSAFE" not in vm.console_text(vm.MAIN):
        sys.exit("weakened: this is not the weakened image. Set VAULTOS_HOME to its own folder.")
    wrong = []
    for n in numbers:
        got = outside.run(n)
        ok = got == outside.SUCCEEDED
        print(f"\n=== {n}: {got} ({'as it must be' if ok else 'WRONG, it must succeed here'}; {RED[n]})\n", flush=True)
        if not ok:
            wrong.append(n)
        vm.wait_for(lambda: vm.available_mb() >= vm.MEM_MB, 30)  # macOS needs a moment to take the memory back
        vm.remove_copy(vm.COPIES / f"attack-{n}")
    print(f"{len(numbers) - len(wrong)} of {len(numbers)} attacks succeeded on the weakened image" + (f"; WRONG: {wrong}" if wrong else ""))
    return 1 if wrong else 0


if __name__ == "__main__":
    chosen = [int(a) for a in sys.argv[1:]] or sorted(RED)
    if not set(chosen) <= set(RED):
        sys.exit(__doc__)
    sys.exit(main(chosen))
