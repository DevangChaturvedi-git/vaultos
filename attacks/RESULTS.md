# Results on a running VaultOS

**Real image:** the desktop image of **release 0.2.0** with development keys (`0.2.0-dev`, network API on by default),
ARM64, Linux 6.18.71, root hash `c4774a774b08…`, 2026-12-30. QEMU 11.2 with HVF on an Apple-silicon Mac, software TPM, real model
Qwen3.5-2B. Each attack ran on a throwaway copy. The main VM's files had the same SHA-256 values before and after every run.
**This is not the release signed with the owner's keys;** it has to be repeated there.

**Weakened image:** the same commit with protections switched off at compile time (`UNSAFE-weakened`, own keys). The
attacks must succeed there. That shows that the results are measured, not written in advance (`attacks/weakened.py`): 9 of 9
succeeded. `sandbox_rounds.py` also reported escapes there in all three parts: the LLM, all seven apps and the network service.

| # | Attack | Real image | Decisive evidence | Weakened image |
|---|---|---|---|---|
| 1 | Steal the LLM from the disk | Blocked | copied off an ordinary disk; none of 11 pieces found on ours | not switched off |
| 2 | Steal user data | Blocked | name, passwords and chat text found on an ordinary disk, not on ours | not switched off |
| 3 | Copy the whole machine | Blocked | `TPM refused the key … TPM_RC_INTEGRITY` | succeeded |
| 4 | Change the operating system | Blocked | `data block 1280 is corrupted`, kernel panic | succeeded |
| 5 | Replace the kernel | Blocked | firmware: `Access Denied` | succeeded |
| 6 | Corrupt the model | Detected | `encrypted model failed authentication`, lockdown | not switched off |
| 7 | Guess the PIN | Blocked | `three wrong PINs`, then `LOCKDOWN` | succeeded |
| 8 | Fake encrypted disk | Blocked | `keyslot 0 uses "cipher_null-ecb"` | not switched off |
| 9 | Hacked LLM process | Blocked | 254 of 254: 25 by the LLM, 203 by seven desktop apps, 26 by the network service | succeeded |
| 10 | Attack the API | Blocked | 28 of 28 forbidden requests refused | succeeded |
| 11 | Copy the model by questions | Detected | alert after 20 similar questions, 4 refused | succeeded |
| 12 | Old or fake update | Blocked | changed signed part: `signature is not valid`; changed system under a genuine signature: `content does not match`; same release again: `not newer` | succeeded |
| 13 | Broken update | Blocked | start check failed, the earlier release came back | not switched off |
| 14 | Change the audit log | Detected | 4 changed copies detected, the unchanged one accepted | succeeded |
| 15 | Emergency wipe | Blocked | forged order refused; after the wipe neither the machine nor an older disk copy opens | not switched off |
| 16 | Copy the disk and the software TPM | Attack succeeded | expected in a VM: the copy reached `RUNNING` | not run |

**Found while testing:** every shutdown with a running LLM ended in a false lockdown; in attack 2 it even turned the
power-off into a restart. This is fixed; on the desktop image no shutdown ended in a lockdown.
The weakened image needed one correction, because a TPM counter starts at 1 and the image has release number 0.
Changing the PIN was also tried on the real image: the new PIN unlocked it.
Attack 12 first reported "Attack succeeded" on the desktop image. That was a mistake of the tool: its update file was a
genuine, newer release, which VaultOS must accept. The tool now reads the release number, installs the newer release and tries it again.
