# VaultOS architecture

VaultOS is **our own Linux-based OS**: the upstream Linux 6.18 LTS kernel with our own minimal,
hardened configuration, a Buildroot-built root filesystem, our own startup program and services in Go, and
our own desktop shell in Qt 6. We did not write a kernel or a desktop toolkit: the shell is our code on the
Qt Wayland Compositor library, and the apps use Qt Quick.

```mermaid
flowchart TB
  subgraph Firmware["UEFI firmware (edk2) — Secure Boot with OUR keys (PK/KEK/db)"]
    SB[verifies signature of a.efi / b.efi\nmeasures it into the TPM]
  end
  subgraph ESP["ESP (FAT)"]
    K["a.efi / b.efi: kernel + forced command line\n(root partition, dm-verity root hash, slot)"]
    AP["approval-a/b.json: TPM policy approval\nsigned by the offline release key"]
  end
  subgraph Root["root-a / root-b: EROFS + dm-verity hash tree (read-only)"]
    VI["vinit (PID 1): vault core, key handling,\ntamper response, monitor, updater"]
    CON["vconsole: local admin console (no shell)"]
    SH["vshell: compositor and all trusted screens\n(setup, PIN, login, lock), uid 1003, no network"]
    APPS["7 apps (vapp), uid 2001-2007\none user and one sandbox each"]
    GW["vgw: gateway, uid 1002\nLandlock + seccomp"]
    SBX["vsandbox → llama-server, uid 1001\nno network, own namespaces,\nLandlock + seccomp"]
  end
  TPM[("TPM 2.0\nsealed device secret S\nanti-rollback counter\nPCR 7 / 8 / 15")]
  DATA[("data disk: LUKS2 (AES-XTS-512)\nusers, audit log, TLS key,\ndevice age key")]
  MODEL[("model disk: age container\n(X25519 + ChaCha20-Poly1305)")]

  SB --> K --> VI
  VI -- "PIN + policy session (salted, AES-CFB)" --> TPM
  TPM -- "S (once per boot, then PCR 15 closes it)" --> VI
  VI -- "HKDF(S) key via stdin" --> DATA
  DATA -- device age key --> VI
  MODEL -- decrypt into sealed memfd --> VI
  VI -- "memfd fd 3" --> SBX
  GW -- "Unix socket /run/llm/llm.sock" --> SBX
  GW -- "control socket (limited commands)" --> VI
  CON -- "root-only socket (PIN, setup, wipe)" --> VI
  SH -- "shell socket: PIN, setup, start app (its user only)" --> VI
  VI -- starts --> SH
  VI -- "starts, session token on fd 3" --> APPS
  APPS -- "Wayland, shared memory" --> SH
  APPS -- "local socket /run/gw/app.sock" --> GW
  Client(["API client (off by default)"]) -. "TLS 1.3, :443" .-> GW
```

## Boot sequence
1. Firmware checks the kernel's Authenticode signature against our `db` key and measures it.
2. The kernel ignores any command line from the firmware (`CMDLINE_FORCE`); its built-in command line
   creates the dm-verity device for this slot's root partition with the expected root hash.
3. `vinit` reads the entire root once (verity checks every block), mounts kernel filesystems,
   applies hardening sysctls, extends **PCR 8** with `vaultos/<release>/<root hash>`, installs the
   firewall, opens the TLS port, and confirms the boot slot.
4. The owner types the PIN at the local console. The TPM releases the device secret only if the
   release approval, PCR 7 (Secure Boot state/keys), PCR 8, PCR 15 = 0, the anti-rollback counter and
   the PIN are all right.
5. `vinit` opens LUKS2, checks the volume's identity MAC, extends **PCR 15** (no second release this
   boot), wipes S, decrypts the model into a sealed memfd, and starts the sandboxed LLM and the gateway.

## Desktop
- `vinit` gives the display and input devices to the shell's user and starts `vshell`. The shell draws with the
  kernel's simple 2D display interface (KMS dumb buffers); there is no 3D driver.
- Setup, PIN, login and lock screens are drawn by the shell itself. App windows are drawn only while the system
  runs, somebody is logged in and the screen is not locked.
- An app asks for nothing to be started: the shell asks `vinit`, and `vinit` starts the app as its own user with
  its own Landlock rules, no network and at most 512 MB. The shell recognises a window by that user id and takes the
  title and icon from its own list.
- Apps talk only to the gateway, with the same login, roles, limits and audit log as the network API. They keep no
  files; chats and settings are stored by the gateway on the encrypted disk.
- If the shell crashes, all apps end and it starts again at the login screen.

## Processes and privileges
| Process | User | Can do | Cannot do |
|---|---|---|---|
| vinit | root | TPM, cryptsetup, mount, reboot | — (smallest code, no network parser) |
| vconsole | root | talk to vinit's console socket | run programs (fixed command set) |
| vshell | 1003 | display, keyboard and mouse, the shell socket, login through the gateway | network, disks, TPM, app data, starting programs |
| each app | 2001-2007 | its own program files, one window, the gateway's local socket | network, files of its own, other apps, keyboard or screen directly, logging in |
| vgw | 1002 | TLS port and local socket (from vinit), its data dir | open TCP connections, read keys, ptrace |
| llama-server | 1001 | read sealed memfd, serve on one Unix socket | any network, files outside system libs, exec others, signals |

**Text in memory:** the LLM keeps the current conversation in its working memory until the next question replaces it, also when
another user asks next. It keeps no cache of earlier prompts (`--cache-ram 0`). No user can read this memory through the
gateway; the gateway never returns another user's text. If memory runs out, the kernel stops the LLM first and `vinit` starts it again;
three crashes in five minutes lead to lockdown.
