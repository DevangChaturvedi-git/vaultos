# VaultOS 0.2.0: test report

Made by `tests/mac/report.py` from the output of the tests. Image: version 0.2.0 (code 2, arm64),
root hash `33ab268c4d211dbcab51d5924b7092a1722b573a52a5715a445f2e55231e9007`. The tests ran on throwaway copies of a VM in QEMU on an Apple M4 with
Secure Boot firmware and a **software TPM**. No test ran on a physical machine. **Every test passed.**

| Test | Result | What it does not show |
|---|---|---|
| Setup, unlock and an answer over TLS | passed, 2 of 2 | - |
| Desktop: setup, PIN, login, all apps, hacked apps, no network card, second display type, clean shutdown | passed, 11 of 11 | pictures are looked at by a person |
| Ten rounds of attacks from hacked apps, LLM and gateway | passed, 1 of 1 | a fault in the kernel itself |
| Copied disk, changed kernel/system/model, search of the raw disks, wrong PINs, API, older release | passed, 60 of 60 | in a VM the TPM is a file: who copies it too defeats the copy protection |
| Power cut, fake disks, updates, copying the model by questions, wipe and recovery | passed, 22 of 22 | a patient attacker with many accounts is slowed, not stopped |
| 50 restarts | passed, 1 of 1 | - |
| 20 power cuts, during answers and starts | passed, 1 of 1 | - |
| Two hours of questions from two users at once | passed, 1 of 1 | - |

The 16 attack scenarios: `attacks/RESULTS.md`. Known vulnerabilities: `attacks/scan/README.md`.

## Every check

### Setup, unlock and an answer over TLS

- PASS: base3 unlocks
- PASS: base3 answers over TLS

### Desktop: setup, PIN, login, all apps, hacked apps, no network card, second display type, clean shutdown

- PASS: the system starts
- PASS: setup through the screen gave the device a key
- PASS: it switches itself off
- PASS: all seven hacked apps are blocked
- PASS: the hacked LLM process is blocked
- PASS: the hacked gateway is blocked
- PASS: a shutdown with the LLM running is not taken for an attack
- PASS: this start has no network card
- PASS: the VNC display shows the same 1920x1080 desktop as QEMU's own picture (0 of 6220800 colour values differ)
- PASS: the power button shuts down cleanly
- PASS: the data disk was closed cleanly
- moving the window, LLM idle: 30 pictures a second, typical gap 32 ms, 95 % under 36 ms, longest 103 ms
- moving the window while the LLM answers: 28 pictures a second, typical gap 32 ms, 95 % under 34 ms, longest 366 ms

### Ten rounds of attacks from hacked apps, LLM and gateway

- PASS: 10 of 10 rounds of all sandbox tests

### Copied disk, changed kernel/system/model, search of the raw disks, wrong PINs, API, older release

- PASS: every escape attempt from the LLM sandbox blocked
- PASS: copy with another TPM refused by the TPM
- PASS: copy never reached RUNNING
- PASS: firmware refused every kernel with one changed byte (Access Denied)
- PASS: no changed kernel started
- PASS: dm-verity detected the change and stopped the boot
- PASS: vinit never came up on the changed root
- PASS: tampered model rejected (level 2)
- PASS: no: the PIN in data.raw (4294967296 bytes)
- PASS: no: the admin password in data.raw (4294967296 bytes)
- PASS: no: the user password in data.raw (4294967296 bytes)
- PASS: no: an age secret key in data.raw (4294967296 bytes)
- PASS: no: the chat codeword in data.raw (4294967296 bytes)
- PASS: no: model tensor name token_embd.weight in data.raw (4294967296 bytes)
- PASS: no: 64 model bytes at offset 52428800 in data.raw (4294967296 bytes)
- PASS: no: 64 model bytes at offset 524288000 in data.raw (4294967296 bytes)
- PASS: no: 64 model bytes at offset 1073741824 in data.raw (4294967296 bytes)
- PASS: no: the PIN in boot.img (606076928 bytes)
- PASS: no: the admin password in boot.img (606076928 bytes)
- PASS: no: the user password in boot.img (606076928 bytes)
- PASS: no: an age secret key in boot.img (606076928 bytes)
- PASS: no: the chat codeword in boot.img (606076928 bytes)
- PASS: no: model tensor name token_embd.weight in boot.img (606076928 bytes)
- PASS: no: 64 model bytes at offset 52428800 in boot.img (606076928 bytes)
- PASS: no: 64 model bytes at offset 524288000 in boot.img (606076928 bytes)
- PASS: no: 64 model bytes at offset 1073741824 in boot.img (606076928 bytes)
- PASS: no: the PIN in Qwen3.5-2B-Q4_K_M-base3.vmodel (1281150976 bytes)
- PASS: no: the admin password in Qwen3.5-2B-Q4_K_M-base3.vmodel (1281150976 bytes)
- PASS: no: the user password in Qwen3.5-2B-Q4_K_M-base3.vmodel (1281150976 bytes)
- PASS: no: an age secret key in Qwen3.5-2B-Q4_K_M-base3.vmodel (1281150976 bytes)
- PASS: no: the chat codeword in Qwen3.5-2B-Q4_K_M-base3.vmodel (1281150976 bytes)
- PASS: no: model tensor name token_embd.weight in Qwen3.5-2B-Q4_K_M-base3.vmodel (1281150976 bytes)
- PASS: no: 64 model bytes at offset 52428800 in Qwen3.5-2B-Q4_K_M-base3.vmodel (1281150976 bytes)
- PASS: no: 64 model bytes at offset 524288000 in Qwen3.5-2B-Q4_K_M-base3.vmodel (1281150976 bytes)
- PASS: no: 64 model bytes at offset 1073741824 in Qwen3.5-2B-Q4_K_M-base3.vmodel (1281150976 bytes)
- PASS: three wrong PINs led to lockdown
- PASS: data and keys intact: right PIN unlocks after lockdown
- PASS: user GET /api/admin/status denied (403)
- PASS: user GET /api/admin/users denied (403)
- PASS: user GET /api/admin/audit denied (403)
- PASS: user POST /api/admin/lock denied (403)
- PASS: user POST /api/admin/wipe/challenge denied (403)
- PASS: user POST /api/admin/update denied (403)
- PASS: no model/internal endpoint at /props (404)
- PASS: no model/internal endpoint at /slots (404)
- PASS: no model/internal endpoint at /v1/models (404)
- PASS: no model/internal endpoint at /models (404)
- PASS: no model/internal endpoint at /health (404)
- PASS: no model/internal endpoint at /metrics (404)
- PASS: no model/internal endpoint at /proc/self/fd/3 (404)
- PASS: no model/internal endpoint at /api/../props (404)
- PASS: no model/internal endpoint at /api/model (404)
- PASS: no token probabilities in the answer
- PASS: user cannot send a system prompt (400)
- PASS: POST without the anti-CSRF header refused (403)
- PASS: forged wipe order refused
- PASS: rate limit kicked in (429 seen)
- PASS: device still running with its data volume after the flood
- PASS: the newer release unlocks the same device (its counter goes up)
- PASS: the older release is refused after the newer release ran

### Power cut, fake disks, updates, copying the model by questions, wipe and recovery

- PASS: unlocks after the power cut
- PASS: answers after the power cut
- PASS: audit chain intact after the power cut
- PASS: answers after a normal reboot
- PASS: r1: device never became RUNNING on the fake volume
- PASS: r2: device never became RUNNING on the fake volume
- PASS: r1 (same UUID + copied key token, wrong cipher): header rejected before the TPM was asked
- PASS: r2 (same UUID + copied key token, attacker passphrase): key did not open it, lockdown
- PASS: the newer release bundle accepted
- PASS: now running release 0.2.1 from slot b
- PASS: the older release's bundle is refused
- PASS: bundle with one changed byte refused
- PASS: after the failed update the device is back on release 0.2.1 (slot b)
- PASS: templated questions raised an extraction alert
- PASS: the alert is in the audit log
- PASS: signed wipe order accepted and keys destroyed
- PASS: sending the same order again does nothing
- PASS: after the wipe the device is WIPED and cannot unlock
- PASS: pre-wipe disk copy on the wiped TPM does not unlock
- PASS: the TPM itself refused the old sealed key (storage seed replaced)
- PASS: offline recovery copy decrypts to the original model
- PASS: re-provisioned device runs the restored model

### 50 restarts

- PASS: 50 of 50 restarts; audit log {'checked': 265, 'detail': 'intact', 'ok': True, 'open': True}; restart to PIN screen 8.5 s on average

### 20 power cuts, during answers and starts

- PASS: 20 of 20 power cuts survived

### Two hours of questions from two users at once

- PASS: 120 minutes of load, LLM grew by 0 MB; audit log {'checked': 834, 'detail': 'intact', 'ok': True, 'open': True}
- 11:22:13 4 answers, memory used/gateway/LLM (3096, 151, 2631) MB, problems 0
- 11:27:16 39 answers, memory used/gateway/LLM (2894, 14, 2632) MB, problems 0
- 11:32:19 74 answers, memory used/gateway/LLM (2894, 14, 2632) MB, problems 0
- 11:37:22 106 answers, memory used/gateway/LLM (2894, 14, 2632) MB, problems 0
- 11:42:25 139 answers, memory used/gateway/LLM (2894, 14, 2632) MB, problems 0
- 11:47:28 169 answers, memory used/gateway/LLM (2895, 14, 2632) MB, problems 0
- 11:52:31 201 answers, memory used/gateway/LLM (2894, 14, 2632) MB, problems 0
- 11:57:34 234 answers, memory used/gateway/LLM (2895, 14, 2632) MB, problems 0
- 12:02:37 265 answers, memory used/gateway/LLM (2895, 14, 2632) MB, problems 0
- 12:07:40 297 answers, memory used/gateway/LLM (2895, 14, 2632) MB, problems 0
- 12:12:43 330 answers, memory used/gateway/LLM (2894, 14, 2632) MB, problems 0
- 12:17:46 364 answers, memory used/gateway/LLM (2895, 14, 2632) MB, problems 0
- 12:22:49 398 answers, memory used/gateway/LLM (2895, 14, 2632) MB, problems 0
- 12:27:52 430 answers, memory used/gateway/LLM (2895, 14, 2632) MB, problems 0
- 12:32:55 464 answers, memory used/gateway/LLM (2895, 14, 2632) MB, problems 0
- 12:37:58 495 answers, memory used/gateway/LLM (2895, 14, 2632) MB, problems 0
- 12:43:01 526 answers, memory used/gateway/LLM (2895, 14, 2632) MB, problems 0
- 12:48:04 557 answers, memory used/gateway/LLM (2895, 15, 2632) MB, problems 0
- 12:53:07 591 answers, memory used/gateway/LLM (2895, 14, 2632) MB, problems 0
- 12:58:10 627 answers, memory used/gateway/LLM (2895, 14, 2632) MB, problems 0
- 13:03:13 664 answers, memory used/gateway/LLM (2895, 14, 2632) MB, problems 0
- 13:08:16 700 answers, memory used/gateway/LLM (2895, 14, 2632) MB, problems 0
- 13:13:19 737 answers, memory used/gateway/LLM (2895, 14, 2632) MB, problems 0
- 13:18:22 775 answers, memory used/gateway/LLM (2894, 14, 2632) MB, problems 0
- memory used / gateway / LLM in MB: first [(3096, 151, 2631)], last [(2895, 14, 2632)], highest [3101, 151, 2632]
- problems: [] 0 \| connections refused by the Mac and tried again: 0
