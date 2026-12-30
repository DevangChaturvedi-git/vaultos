# VaultOS

**A Linux-based operating system that does one job: run a private LLM and make it hard to steal.**

![Linux 6.18](https://img.shields.io/badge/kernel-Linux%206.18%20LTS-1f6feb) ![Go](https://img.shields.io/badge/services-Go-1f6feb) ![Qt 6](https://img.shields.io/badge/desktop-Qt%206-1f6feb) ![arm64](https://img.shields.io/badge/arch-arm64-1f6feb) ![release](https://img.shields.io/badge/version-0.2.0-1f6feb)

A company's model is one file. Whoever copies that file owns the model. Disk encryption alone does not solve this, because the
machine has to decrypt the model to use it, and a changed system can simply keep the key. VaultOS ties the key to the *whole* machine
state: a TPM releases it only to a signed, unmodified system, at an allowed version, after the right PIN. The model is then decrypted
into sealed memory, never to disk, and runs in a sandbox without network, keys or files.

VaultOS boots by itself into its own desktop. It is not an app or a container, and there is no browser, shell or SSH in it.

![The LLM answering inside VaultOS](docs/screenshots/chat.png)

| Security Centre: every line is measured, with evidence | Attack Lab: attack the running system from inside |
|---|---|
| ![Security Centre](docs/screenshots/security-centre.png) | ![Attack Lab](docs/screenshots/attack-lab.png) |

## How it protects the model

```mermaid
flowchart LR
  FW["UEFI Secure Boot<br/>own keys"] --> K["Signed kernel<br/>fixed command line"]
  K --> V["dm-verity<br/>read-only system"]
  V --> T{"TPM 2.0<br/>release + version + PIN"}
  T -- "one secret, once per boot" --> D["LUKS2 data disk"]
  D --> M["Model decrypted<br/>into sealed memory"]
  M --> S["llama.cpp sandbox<br/>no network, keys or files"]
  S --> G["Gateway<br/>login, roles, limits"]
  G --> A["7 sandboxed<br/>desktop apps"]
```

| Layer | What it does | What it stops |
|---|---|---|
| Verified boot | Secure Boot with our own keys, signed kernel, dm-verity over the whole system | a changed kernel or system file |
| Key release | TPM policy: approved release, Secure Boot state, anti-rollback counter and PIN; closed again after one use | a stolen disk, PIN guessing, old versions |
| Model at rest | encrypted to this device and signed by the owner (age, Ed25519) | copying or swapping the model file |
| LLM process | own user, namespaces, seccomp and Landlock on every thread | a hacked llama.cpp |
| Gateway | the only way in: roles, quotas, extraction alerts, no token probabilities | users reaching admin functions; cheap copying by questions |
| Desktop | our own Wayland compositor; PIN and login screens belong to the system; one user and one sandbox per app | a hacked app reading the PIN, screen or other apps |
| Tamper response | slow down, then lock down, then destroy the keys (signed order only) | continued attacks; remote abuse of the wipe |
| Updates | signed A/B images, automatic return if the new one does not start | fake, old or broken updates |

**Research write-up:** [the problem, the sources and options studied, the results and the lessons (PDF, 3 pages)](docs/research-writeup.pdf)

Details: [architecture](docs/architecture.md) · [threat model](docs/threat-model.md) · [keys](docs/key-management.md) · [design decisions](docs/decisions.md)

## What was tested

All tests ran on version 0.2.0 in QEMU on Apple silicon, on throwaway copies of a virtual machine.

| Test | Result |
|---|---|
| 16 attack scenarios ([table with evidence](attacks/RESULTS.md)) | 12 blocked, 3 detected, 1 succeeds as expected in a VM |
| The same attacks on a build with its protections switched off | 9 of 9 succeed, so the tests can really fail |
| Break-out attempts by a hacked LLM, seven hacked apps and a hacked gateway | 254 of 254 blocked, in ten rounds |
| Tampering, disk search, update, rollback, wipe and recovery checks | 82 of 82 |
| Restarts and sudden power cuts | 50 of 50 and 20 of 20 |
| Two hours of questions from two users at once | 799 answers, no failure, no memory growth |
| The LLM answers with no network card in the machine | yes, about 40 tokens/s (Qwen3.5-2B, 4-bit) |
| Desktop while the LLM is answering | 28 frames per second |
| Two clean builds on two different computers | identical, byte for byte |

Every single check is listed in the [test report](tests/results/REPORT.md).

**What the load test taught us:** llama.cpp keeps earlier prompts in up to 8 GB of memory by default. With two busy users the kernel
killed the LLM after about eight minutes, and one user's text stayed in memory. The cache is now off, memory no longer grows, and the
LLM is always the first process the kernel would stop.

## Limits

- **No system is unbreakable, and this one is not claimed to be.** While the LLM runs, the model is readable in memory by whoever controls the kernel.
- **Not tested on a physical machine yet.** In a VM the TPM is a file, so copying the disk *and* that file copies the machine (attack 16). Real copy protection needs a hardware TPM.
- **Questions can still copy behaviour.** VaultOS limits, detects and reports this. It cannot stop a patient user.
- **No independent security review yet.** The x86-64 image boots to a console in an emulated PC; its LLM and desktop are not tested.
- We did not write the kernel, the desktop toolkit or the model: Linux, Qt, llama.cpp and Qwen are the work of others.

## Repository

| Folder | Contents |
|---|---|
| [`services/`](services) | Go: PID 1, key release, updates, audit log, sandbox, gateway |
| [`ui/`](ui), [`apps/`](apps) | C++/QML: compositor, trusted screens, app runner; the seven apps |
| [`br-external/`](br-external), [`scripts/`](scripts) | Buildroot image, kernel configuration, build and signing |
| [`cli/`](cli) | the `vaultos` command for macOS |
| [`attacks/`](attacks) | 16 attack scenarios, weakened-build proof, fuzzing, vulnerability scan |
| [`tests/`](tests) | desktop, endurance, power-cut and update tests |
| [`docs/`](docs) | architecture, threat model, admin, recovery and hardware guides |

## Build and run it

For an Apple silicon Mac with 16 GB of memory and 35 GB of free disk. The first build takes about an hour plus the downloads; later
builds take about a minute. You make your own keys: nobody can sign for your machine but you.

**1. Tools and source**
```sh
brew install qemu swtpm mtools gptfdisk osslsigncode go xz
git clone https://github.com/DevangChaturvedi-git/vaultos && cd vaultos
scripts/fetch-third-party.sh                                   # Go packages at pinned commits
mkdir -p bin && (cd services && GOFLAGS=-mod=mod go build -o ../bin/vault-tool ./cmd/vault-tool)
```
**2. Your keys** (outside this folder; move them offline later, see `docs/key-management.md`)
```sh
export VAULTOS_SECRETS="$HOME/vault-os-secrets"
bin/vault-tool keygen "$VAULTOS_SECRETS"
mkdir -p keys/mine && cp "$VAULTOS_SECRETS"/{PK.crt,KEK.crt,db.crt,release.pub,model.pub,tamper-order.pub} keys/mine/   # public parts only
```
**3. The build machine**, a Linux VM that never sees a private key
```sh
scripts/buildvm/bvm.sh fetch && scripts/buildvm/bvm.sh create
BVM_CPUS=8 BVM_MEM=9216 scripts/buildvm/bvm.sh start           # the first start installs packages; wait about 5 minutes
scripts/buildvm/bvm.sh push
scripts/buildvm/bvm.sh ssh 'vault-os/scripts/firmware.sh vault-os/keys/mine fw'
mkdir -p fw && scripts/buildvm/bvm.sh pull fw/ fw/
```
**4. Build, fetch, sign**
```sh
scripts/buildvm/bvm.sh ssh 'vault-os/scripts/buildvm/vm-build.sh mine VAULTOS_PUBKEYS=$HOME/vault-os/keys/mine VAULTOS_WIPE=true VAULTOS_VERSION=0.2.0 VAULTOS_VERSION_CODE=2'
scripts/buildvm/bvm.sh ssh 'tail -f build.log'                 # until "=== build exit 0"
# in a second terminal, every 10 minutes: removes what is no longer needed. The VM's disk stayed below 26 GB this way
scripts/buildvm/bvm.sh ssh 'bash vault-os/scripts/buildvm/vm-clean.sh'
mkdir -p dist/mine && scripts/buildvm/bvm.sh pull vault-os/dist/mine/ dist/mine/
scripts/mac/release.sh dist/mine && ln -sfn mine dist/owner-release
scripts/buildvm/bvm.sh stop                                    # VaultOS needs the memory
```
**5. The LLM** (1.3 GB, Apache 2.0: Qwen3.5-2B by the Qwen team, converted to GGUF by Unsloth)
```sh
mkdir -p models && curl -L -o models/Qwen3.5-2B-Q4_K_M.gguf \
  https://huggingface.co/unsloth/Qwen3.5-2B-GGUF/resolve/f6d5376be1edb4d416d56da11e5397a961aca8ae/Qwen3.5-2B-Q4_K_M.gguf
echo "aaf42c8b7c3cab2bf3d69c355048d4a0ee9973d48f16c731c0520ee914699223  models/Qwen3.5-2B-Q4_K_M.gguf" | shasum -a 256 -c
```
**6. Start**
```sh
cli/mac/install.sh      # the `vaultos` command and the app icon, for your user only
export VAULTOS_SECRETS="$HOME/vault-os-secrets"   # again, if this is a new terminal; only the first start needs it
vaultos                 # the first time, choose your PIN and password in the window
```

`vaultos stop`, `vaultos status`, `vaultos attack` and more: `cli/README.md`. Tests: `tests/README.md`. PC with x86-64: `docs/x86-64.md`.

## Same source, same image

The unsigned 0.2.0 system was built twice, on two different Macs, from an empty folder: all 753 files and all three images are equal
([checksums](tests/results/reproducible-build)). To check it, build **without** `VAULTOS_PUBKEYS` and compare `SHA256SUMS`. Both builds
used the same Ubuntu version, folder names and downloads. Signatures are added afterwards and are not compared.

## Security

Signing keys, recovery keys, PINs, passwords, TPM state, VM disks, models and images are never stored here. `keys/` holds only public
certificates and public keys. Please report a weakness privately to the repository owner instead of opening an issue.

## Licence

The source is published for reading and evaluation; all rights are reserved by its authors. Linux, Qt, llama.cpp, Buildroot, the fonts
and the Go packages keep their own licences.
