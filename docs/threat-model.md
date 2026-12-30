# VaultOS threat model (0.2.0)

## 1. What we protect

| Asset | Why | Where it lives |
|---|---|---|
| Model weights (GGUF) | The IP; once copied it is gone for good | Encrypted file on the data volume; plaintext only in locked RAM of the LLM process |
| Model key (per model, 256-bit) | Key + ciphertext = the model | Wrapped by the device key; plaintext only briefly in the key service's RAM |
| Device key / TPM-sealed secret | Unlocks this device's data and model keys | Sealed in the TPM to PCRs + PIN; LUKS2 keyslot |
| Signing keys (Secure Boot db, update, rootfs) | Whoever has them can boot or ship anything | **Offline**, never on the build machine or device |
| User data: accounts, chats, audit log | Privacy and evidence | Encrypted data volume; audit log hash-chained |
| Integrity of the running system | A modified OS leaks everything | dm-verity root, signed kernel with a fixed command line, release measured into the TPM |

## 2. Who attacks (and whether we stop them)

| # | Attacker | Capability | Goal | Our position |
|---|---|---|---|---|
| A1 | Normal API user | Valid account, many queries | Distil a copy, extract the system prompt, jailbreak | **Slowed and detected** (quotas, output caps, no logits, pattern alerts). Cannot be fully stopped |
| A2 | Remote attacker | Network access only | Break in, get a shell, steal weights | **Blocked**: one TLS port, no shell/SSH, memory-safe gateway, LLM sandboxed with no network |
| A3 | Prompt injection | Crafted input | Make the model leak keys or files | **Blocked by design**: the LLM process has no keys, files, admin rights or network to give away |
| A4 | Thief with the disk or a full disk image | Offline copy | Read the model | **Blocked if only the disk is stolen** (attacks 1, 2 and 3 in the VM): LUKS2 + model encryption, keys sealed to *this* TPM + PIN. **Not tested on a physical machine.** In a VM the vTPM state is a file and can be copied too (see §4) |
| A5 | Evil maid / tamperer | Physical access while off | Boot a modified OS, replace partitions, roll back | **Blocked or detected**: Secure Boot with our keys, signed kernel, dm-verity, unseal bound to PCRs 7, 8 and 15, TPM counter |
| A6 | Rogue-partition attack | Replaces the data partition with a fake LUKS volume | Trick auto-unlock into revealing the key | **Blocked**: TPM+PIN policy, PCR 15 closes the TPM secret before the volume is read, the volume must prove its identity with a MAC, no fallback to an attacker-chosen passphrase |
| A7 | Local root / malicious insider on the running box | Administrative control | Read RAM or the key | **Made very expensive**: no shell or SSH in release, lockdown, no modules/kexec/ptrace/`/dev/mem`, separate users and namespaces. A kernel 0-day still wins |
| A8 | Hypervisor / cloud host | Controls the VM | Dump guest RAM, copy the vTPM | **Not stopped in a normal VM.** Needs SEV-SNP/TDX or bare metal (stage 10) |
| A9 | Physical lab attacker | Bus interposer, cold boot, DMA | Read RAM or TPM bus traffic | **Partly**: IOMMU, ports off, TPM parameter encryption, memory encryption where available. A determined lab still wins (TEE.fail: <$1,000 DDR5 interposer) |
| A10 | Supply chain | Poisoned dependency or build machine | Backdoor the image | **Reduced**: pinned + hash-checked sources, SBOM, CVE scan, offline signing. Two machines built identical images (`tests/results/reproducible-build/`) |
| A11 | Attacker who wants a wipe | Can send requests or bad PINs | Destroy the owner's model (DoS) | **Blocked**: level 3 only from an authenticated local tamper signal or owner-approved command, never one remote request |
| A12 | Hacked network gateway | A bug in the only program that faces the network gives the attacker its process | Reach keys, model, disks or PID 1 | **Contained**: own user, Landlock on every thread, seccomp without new network sockets, no other programs; PID 1 refuses its owner-only requests. It can still read the accounts, all saved chats and new questions, because that is its job |

## 3. Trust boundaries

```
offline signing keys ──► signed kernel + verity root hash ──► UEFI Secure Boot (our PK/KEK/db)
                                                             │ TPM PCRs 7 (Secure Boot), 8 (release), 15 (opened once)
TPM 2.0 (+PIN) ── unseal ──► key service (part of `vinit`, Go, PID 1) ──► decrypts model into LLM's locked memory
                                                             │
API gateway (Go, TLS, auth, quotas)  ── unix socket ──►  LLM service (llama.cpp, own user, no net, seccomp)
            ▲
   clients (one TLS port)            Everything else on the device: untrusted
```

## 4. What we cannot stop (recorded limits)

1. **Weights are plaintext in RAM while the model runs.** An attacker with kernel-level control of the
   running machine (0-day) or lab equipment (cold-boot, DMA, bus interposer) may still get them.
2. **Confidential computing reduces, not removes, this risk.** SEV-SNP, TDX and NVIDIA CC treat physical
   attacks as out of scope; TEE.fail extracted keys through the DDR5 bus with a sub-$1,000 interposer, and
   AMD and Intel said physical attacks remain out of scope.
3. **A VM with a software TPM proves the logic only.** The vTPM state is a host file; copy it with the
   disk and the copy unlocks. Copy protection is claimed only after stage 10 on a physical machine with a
   hardware TPM (or secure element).
4. **Query-based stealing.** A legitimate user can ask many questions and train a copy. Encryption does
   nothing here; quotas, output limits and monitoring only slow and detect it. Watermarking/fingerprinting
   may help prove theft later; both are weak against paraphrasing and fine-tuning.
5. **Obfuscation is not a control.** We do not count it.
6. **Tamper response can't reach copies.** A copied disk on another machine never runs our wipe code;
   protection there rests only on the TPM binding (point 3).
7. **LUKS header backups defeat key wipes.** A header backup + a once-valid passphrase still decrypts
   after a wipe, so recovery copies must be kept offline and under the owner's control only.
8. **The owner and signing keys are trusted.** Stolen signing keys = a signed malicious OS.

**Added after the security review**
- Audit log: edits, reordering, removal from the middle, cutting off the end, and putting back an older log or
  an older copy of the whole data disk are detected, because the newest record must match the
  position saved in the TPM behind a password derived from the device secret. Records newer than the last checkpoint (at most 1 minute for routine records, 10 seconds
  for suspicious ones) can still be cut off unnoticed while the system is off, by someone who can write to the
  opened data volume. Somebody who controls the running system has that password and can cut the log. In a VM, copying the disk together with the software TPM state defeats this too.
- Model: a model is used only if the owner's offline model key signed it. An older model that the owner once
  signed for this device would still be accepted.

## 5. Sources read for this model

- RAND, *Securing AI Model Weights* (attacker classes, 38 attack vectors, defence-in-depth, confidential computing)
- NVIDIA, *Deploying proprietary models with confidential computing* (attestation-gated key release)
- systemd-cryptenroll man page (PCR meanings, TPM2+PIN with Argon2id, signed PCR policies, recommended PCRs 7/11/14)
- kernel_lockdown(7) (what lockdown blocks; `lsm=` must include `lockdown`)
- cryptsetup-luksHeaderBackup(8) (header backup + old passphrase defeats a wipe)
- openSUSE, *FDE against rogue devices* (fake-partition attack; TPM+PIN; PCR15 measurement; validator before switch-root)
- The Hacker News, *TEE.fail* (DDR5 interposer, SEV-SNP/TDX/SGX/NVIDIA CC, vendor responses)
- QEMU work item 4663 (arm64 `tpm-tis-device` aborts under HVF; TCG or `ppi=off` work)

## 6. Protection outside the machine (recommendations, not code)
- **Signing keys**: keep `vault-os-secrets` offline (encrypted USB in a safe); sign releases on a machine
  that is not the build machine (this project signs on the Mac, builds in a separate Linux workspace).
- **Access to the original weights**: keep one encrypted master copy (the recovery `.vmodel`); log every
  decryption (`vault-tool verify-model`/`rewrap` print what they did — keep those logs); limit who has the
  recovery key to one or two named people.
- **Legal**: NDAs for anyone with access, licence terms that forbid extraction/distillation and reverse
  engineering, trade-secret marking and handling procedures. **A lawyer is needed** to draft the NDA and
  licence, to check export-control rules for shipping encrypted AI models, and to decide what evidence
  (audit logs, fingerprints) would hold up in your jurisdiction.
- **Physical**: tamper-evident seals or screws on the physical machine's case and ports, a locked rack,
  and BIOS/firmware setup passwords so Secure Boot cannot be switched off without leaving a trace.

## 7. The desktop

| Risk | Rule | Test |
|---|---|---|
| A hacked app reads keys, chats, other apps or devices | Own user per app, Landlock on **every** thread (checked at each start), seccomp, no network, memory and process limits | `app-test` on the running system, `TestEveryThreadIsConfined` |
| An app draws a false PIN or login screen | The shell alone draws them, above all windows; it names a window by the app's user id, and every window has a frame that the app cannot change | `app-test` (the PIN socket is refused), desktop test |
| An app reads or sends the keys of another app | Only the window with the focus gets input; input devices belong to the shell; no protocol for reading the screen or sending keys is offered | `app-test` |
| An app changes the keyboard for the others | Qt shares one keymap file; ours is sealed against writing (our patch) | `app-test`: "change the keyboard of every app" |
| An app logs in or guesses passwords | The app socket accepts logins only from the shell's user id | `app-test`: "log in as somebody" |
| The shell crashes | All apps end, and it comes back at the login screen; after five crashes in a minute only the text console stays | unit test, first image runs |
| A hacked gateway reads keys, disks or devices | See A12 | `gateway-test` on the running system |
| A false "outside result" in Attack Lab | Results are signed; a file without a valid signature is not shown | gateway tests |
| Somebody uses an open desktop | Lock after 10 minutes, session end after 15, both without input | gateway and shell tests |
| The virtual display or input drivers have a bug | Only virtio display and input and one power key are compiled in; no GPU acceleration, no USB in the VM image. The PC image needs USB keyboards and mice, but has no USB storage | `kernel.config` |

What stays possible: a kernel bug that breaks out of a sandbox, and a person or camera that looks at the screen. The host computer
sees everything that a virtual machine shows.

**PIN change (after the security review).** Changing the PIN makes a new device secret, a new keyslot and a new binding
on the data volume. An old PIN together with an old copy of the disk header still makes the TPM release the old
secret, but the volume then fails its identity check and VaultOS locks down. The volume key itself does not
change, so this does not help against somebody who already had the opened volume.
**Unattended desktop.** The desktop locks after 10 minutes without keyboard or mouse input. A session ends after
15 minutes without input; requests that apps send by themselves do not count.
**A complete old copy.** Somebody with the old PIN, a complete old copy of the disks and this machine can
still open that old copy: everything in it belongs together. VaultOS notices that its log is older than the
position saved in the TPM and locks down, but a person at the console can acknowledge that. They then have the
data of that day and the model.
