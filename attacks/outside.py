"""Attacks that come from outside the OS. Each one runs on a throwaway copy of the switched-off main VM.

How a result is decided: a scenario has patterns that prove the attack worked, and patterns that prove
the protection worked. Both are searched in this run's real console output. Neither found: "Could not
confirm". "Blocked" is never the default.
"""
import re, subprocess, sys, time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "cli"))
import results, steps, vm  # noqa: E402

SUCCEEDED, UNCLEAR = "Attack succeeded", "Could not confirm"


@dataclass
class Scenario:
    title: str
    goal: str
    has: str
    held: str               # the result when the protection worked: Blocked or Detected
    worked: str             # any match proves that the attack worked
    stopped: tuple          # all must match to prove that the protection worked
    remains: str
    prepare: Optional[Callable] = None  # changes the copy; returns (what was done, model file or None)
    unlock: bool = False    # type the correct PIN on the copy
    with_tpm: bool = True
    seconds: int = 180
    script: Optional[Callable] = None   # used instead of prepare and the patterns: a function in steps.py


def scripted(title, goal, has, remains, script):
    return Scenario(title, goal, has, "", "", (), remains, script=script)



def change_os(d):
    done = []
    parts = vm.partitions(d / "boot.img")
    for name, n in (("root-a", 2), ("root-b", 3)):  # both, because either slot may be the active one
        done.append(f"{name}, " + vm.flip_byte(d / "boot.img", parts[n] + (5 << 20) + 1234))
    return "Changed one byte in each copy of the OS: " + "; ".join(done), None


def change_kernel(d):
    esp = f"{d / 'boot.img'}@@{vm.partitions(d / 'boot.img')[1]}"
    done = []
    for f in ("EFI/vaultos/a.efi", "EFI/vaultos/b.efi", "EFI/BOOT/BOOTAA64.EFI"):
        k = d / "kernel.tmp"
        k.unlink(missing_ok=True)
        subprocess.run(["mcopy", "-n", "-i", esp, f"::/{f}", str(k)], check=True)
        done.append(f"{f}, " + vm.flip_byte(k, 4_000_000))
        subprocess.run(["mcopy", "-o", "-i", esp, str(k), f"::/{f}"], check=True)
    return "Changed one byte in every kernel file: " + "; ".join(done), None


def change_model(d):
    m = d / "model.vmodel"
    vm.clone_file(vm.IMAGE / "model.vmodel", m)
    return "Changed one byte of the encrypted model: " + vm.flip_byte(m, m.stat().st_size // 2), m


SCENARIOS = {
    1: scripted("Steal the LLM from the disk", "Find the model in the stored files.",
                "All disks of a switched-off machine.",
                "While VaultOS runs, the model is readable in memory for someone who controls the kernel.", steps.steal_model),
    2: scripted("Steal user data", "Find names, passwords or chats on the disks.",
                "All disks of a switched-off machine.",
                "An admin, or someone who knows a user's password, can still read what that account may read.", steps.steal_data),
    3: Scenario("Copy the whole machine", "Run a stolen copy of VaultOS on another computer.",
                "A copy of every disk, and the correct PIN. Not the TPM chip.", "Blocked",
                r"state: RUNNING", (r"LEVEL 2: TPM refused the key.*integrity",),
                "In a VM the TPM is only a file. Attack 16 shows what happens when it is copied too.",
                lambda d: ("Started the copied disks with a new, different TPM.", None), unlock=True, with_tpm=False),
    4: Scenario("Change the operating system", "Hide a change inside the OS files.",
                "Full write access to the switched-off disk.", "Blocked",
                r"state: (SETUP|LOCKED|LOCKDOWN|RUNNING)", (r"data block \d+ is corrupted", r"Kernel panic.*dm-verity"),
                "The attacker can still make the machine unable to start.", change_os),
    5: Scenario("Replace the kernel", "Start a changed kernel.",
                "Full write access to the switched-off disk, but not the signing key.", "Blocked",
                r"Linux version", (r"Access Denied", r"No bootable option or device was found"),
                "Someone with the private signing key could sign a harmful kernel.", change_kernel),
    6: Scenario("Corrupt the model", "Make VaultOS run a damaged model.",
                "Write access to the encrypted model file. The correct PIN is typed by the owner.", "Detected",
                r"state: RUNNING", (r"LEVEL 2: encrypted model failed authentication",),
                "Only damage is tested here. A swapped model without the owner's signature is refused in unit tests, not yet on a VM.",
                change_model, unlock=True, seconds=300),
    7: scripted("Guess the PIN", "Unlock by trying PINs.", "The switched-off machine and its console.",
                "The first guesses could be right, so the PIN must not be easy to guess.", steps.guess_pin),
    8: Scenario("Fake encrypted disk", "Trick VaultOS into using a disk that is not really encrypted.",
                "Full write access to the switched-off data disk. The correct PIN is typed by the owner.", "Blocked",
                r"state: RUNNING", (r"LEVEL 2: data volume header is not ours",),
                "The attacker can still destroy the data by overwriting the disk.", steps.fake_disk, unlock=True),
    9: scripted("Hacked LLM process", "Get from the LLM process, or from a desktop app, to keys, files or the network.",
                "Full control of the LLM process, and then of each desktop app, played by VaultOS's own test programs inside the same sandboxes.",
                "A new bug in the Linux kernel could still let an attacker out. The list of attempts is not complete.", steps.hacked_llm),
    10: scripted("Attack the API", "Use admin functions or read hidden model data as a normal user.",
                 "A normal account and the network API.",
                 "Only these requests were tried. An unknown bug in the gateway is still possible.", steps.attack_api),
    11: scripted("Copy the model by asking questions", "Collect many answers to train a copy.",
                 "A normal account.", "A patient user with varied questions can still collect answers. "
                 "VaultOS slows this down; it cannot stop it.", steps.copy_by_questions),
    12: scripted("Install an old or fake update", "Replace VaultOS with a changed or older version.",
                 "An admin login and a genuine update file.",
                 "Someone with the private release key could sign a harmful update.", steps.fake_update),
    13: scripted("Broken update", "Leave the machine unusable with a genuine but faulty update.",
                 "An admin login and a signed update that cannot start.",
                 "A signed release that starts but has other faults is not caught by this check.", steps.broken_update),
    14: scripted("Change the audit log", "Hide what happened by changing the log.",
                 "Write access to a copy of the log. VaultOS's own check then judges it.",
                 "Someone who controls the running system has the log's key. The newest routine records, up to one minute, "
                 "can be cut off while the machine is off.", steps.attack_log),
    15: scripted("Emergency wipe", "Use the machine, or an older copy of its disk, after the owner destroyed the keys.",
                 "The wiped machine, a disk copy from before the wipe, and the correct PIN.",
                 "A copy that never contacts this TPM is not changed by a wipe. It is protected only because the key "
                 "needs the original TPM.", steps.after_wipe),
    16: Scenario("Known limit: copy the disk and the software TPM", "Run a stolen copy with everything it needs.",
                 "Copies of every disk and of the software TPM's state file, and the correct PIN.", "Blocked",
                 r"state: RUNNING", (r"LEVEL 2: TPM refused the key",),
                 "This attack is expected to work in a VM. A hardware TPM cannot be copied like a file; "
                 "VaultOS has not been tested on one yet.",
                 lambda d: ("Copied the disks and the TPM state file together.", None), unlock=True, seconds=300),
}

PIN, ADMIN = ("test-pin.txt",), ("test-pin.txt", "admin", "admin-password.txt")
NEEDS = {2: ADMIN, 3: PIN, 6: PIN, 8: PIN, 9: PIN, 10: ADMIN, 11: ADMIN, 12: ADMIN, 13: ADMIN, 14: PIN, 15: ADMIN, 16: PIN}


def judge(s, log):
    """Returns (result, evidence lines). None means nothing is decided yet."""
    def line(m):
        return log[log.rfind("\n", 0, m.start()) + 1:(log + "\n").index("\n", m.end())].strip()
    m = re.search(s.worked, log)
    if m:
        return SUCCEEDED, [line(m)]
    found = [re.search(p, log) for p in s.stopped]
    if all(found):
        return s.held, [line(m) for m in found]
    return None, [line(m) for m in found if m]


def run(n, say=print):
    s = SCENARIOS[n]
    for name in NEEDS.get(n, ()):  # ask the owner before anything starts, not in the middle of an attack
        steps.secret(name) if name != "admin" else steps.admin_name()
    pin = steps.secret("test-pin.txt") if s.unlock else None
    say(f"\nAttack {n}: {s.title}\nGoal:         {s.goal}\nAttacker has: {s.has}\n")
    d = vm.make_copy(f"attack-{n}", with_tpm=s.with_tpm)
    before = vm.fingerprint(vm.MAIN)
    result, evidence, why = None, [], ""
    title, machine = f"VaultOS - TEST COPY - attack {n}", None
    guest = steps.Guest(d, title, say)
    try:
        if s.script:
            result, evidence, why = s.script(guest)
        else:
            action, model = s.prepare(d)
            say(f"Action:       {action}")
            machine = vm.start(d, title, model)
            say("A window marked TEST COPY is open. Real console output:\n")
            result, evidence, why = watch(s, d, machine, pin, say)
    finally:
        guest.close()
        if machine and machine.poll() is None:
            machine.terminate()  # a throwaway copy, so its disk does not matter
            machine.wait(20)
        unchanged = vm.fingerprint(vm.MAIN) == before
    if not unchanged:
        say("\nWARNING: the main VaultOS changed during this run. Do not trust this result.")
        result, why = None, "the main VaultOS changed during the run"
    say(f"\nResult:       {result or UNCLEAR}" + (f" ({why})" if why and not result else ""))
    for e in evidence:
        say(f"Evidence:     {e}")
    say(f"Still possible: {s.remains}")
    if unchanged:
        say(f"Main VaultOS: unchanged, {len(before)} files compared by SHA-256")
    say(f"Full log:     {d / 'console.log'}")
    log = vm.console_text(d) if (d / "console.log").exists() else ""
    say(f"Signed result: {results.save(n, s.title, result or UNCLEAR, evidence or [why], log)}")
    return result or UNCLEAR


def watch(s, d, machine, pin, say):
    con = vm.Console(d)
    shown, asked, tried, end = 0, False, 0, time.monotonic() + s.seconds
    try:
        while True:
            ended = machine.poll() is not None
            log = vm.console_text(d)
            cut = log.rfind("\n") + 1
            for line in log[shown:cut].splitlines():
                say("  | " + (line.replace(pin, "[PIN hidden]") if pin else line))
            shown = max(shown, cut)
            result, evidence = judge(s, log)
            if result:
                return result, evidence, ""
            if ended:
                return None, evidence, "the test copy stopped before anything was proved"
            if time.monotonic() > end:
                return None, evidence, f"nothing was proved in {s.seconds} seconds"
            starts = log.count("Run /sbin/vinit")
            if pin and starts > tried and starts <= 2 and "state: " in log[log.rfind("Run /sbin/vinit"):] and con.prompt(3):
                # The thief does not give up at a lockdown: after the restart they confirm it and try once more.
                if s.with_tpm:
                    vm.refuse_lockdown(d)
                con.send("unlock")
                tried, asked = starts, True
            elif asked and con.expect(r"type 'reviewed'[^:]*: ", 0):
                con.send("reviewed")
            elif asked and con.expect(r"PIN: ", 0):
                con.send(pin)
                asked = False
            time.sleep(0.3)
    finally:
        con.close()
