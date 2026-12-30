# Decisions (one line each: what and why)

1. **Target arm64, run on this Mac under QEMU + HVF** — same CPU type as the computer, near-native speed for the LLM.
2. **Build on the Linux workspace, not on the Mac** — the Mac has ~11 GB free and Buildroot needs ~12 GB; Docker/Lima on the Mac would have filled the disk.
3. **Buildroot 2026.11 (latest stable), pinned by commit** — has current llama.cpp, cryptsetup and kernel 6.18 support; 2025.02 LTS lacks the newer llama.cpp.
4. **Linux 6.18.71 (first 6.18.66) LTS from the stable git tree, tag signature verified with Greg Kroah-Hartman's key** — longterm support to 2028 and a verifiable source.
5. **Minimal kernel built from `allnoconfig` + our fragment, no loadable modules** — smallest attack surface; nothing can be loaded at run time.
6. **Bootlin prebuilt glibc toolchain** — building GCC on 2 vCPUs would take hours; Bootlin toolchains are built by Buildroot itself and pinned by SHA-256.
7. **Go instead of Rust for our services** — Rust's toolchain host (static.rust-lang.org) and crates are unreachable from the build host; Go is also memory-safe, builds static binaries, has a mature TLS/crypto standard library and Google's go-tpm.
8. **One static multi-call binary (`vault`) for all our roles** — less to sign, measure and audit.
9. **Our own small PID 1 (`vinit`), no systemd, no BusyBox** — no shell exists anywhere in the image; fewer components than systemd.
10. **Go dependencies cloned from GitHub at pinned commits (third_party/LOCK.txt)** — proxy.golang.org is blocked; test-only modules are empty stubs so nothing unreviewed is compiled in.
11. **Kernel image used directly as the EFI program, with the command line built in and forced** — the signature over the kernel then also covers the command line (and later the dm-verity root hash), so no separate boot loader or initramfs is needed.
12. **EROFS read-only root filesystem** — compact, read-only by design, works with dm-verity.
13. **QEMU `restrict=on` user networking** — the guest can be reached on the forwarded TLS port but cannot open any connection out (offline test).
14. **QEMU virt with acpi=off (device tree)** — our kernel is built without ACPI (no AML interpreter in the TCB); edk2 then hands the kernel a device tree.
15. **PIN auth value = 32 hex characters of SHA-256** — works around a go-tpm v0.9.8 bug that cuts an HMAC key at any zero byte (found when ~1 in 8 PINs were refused); regression test added.
16. **Firmware: Ubuntu's AAVMF `AAVMF_CODE.secboot.fd` (edk2 2024.02) instead of QEMU's bundled edk2** — QEMU's aarch64 build has no Secure Boot (no `SecureBoot` variable); AAVMF secboot enforces it and has TPM 2 measured boot.
17. **Kernel signed with osslsigncode on the Mac** — the signing keys never touch the build machine.
18. **Our own key-release policy with PolicyAuthorize** (release key approves PCR 8 + anti-rollback counter) instead of systemd-cryptenroll — no systemd in the image; the same guarantees (PCR binding, PIN, signed policy) with one small Go package.
19. **Release approval stored on the ESP, not in the signed kernel** — the TPM checks its signature itself, and the kernel need not be rebuilt after signing.
20. **TLS 1.3 only** — the Mac's built-in Python cannot speak it, so the test driver uses curl.
21. **Rogue-partition test uses a wrong-cipher header and a correct-cipher header** — a `cipher_null` header could not be created in the build container (no device-mapper); `CheckSafe` rejects any cipher but AES-XTS, which covers it.
22. **After a level-3 wipe, re-provision with the next release** — TPM2_Clear recreates the anti-rollback counter above its old value (TPM 2.0 rule), so the release that was running can no longer satisfy `counter ≤ version`.
23. **Model: Qwen3.5-2B Q4_K_M (Apache 2.0)** — ~39 tokens/s, 1.3 GB; SmolLM3-3B (Apache 2.0) also tested for comparison (see tests/results).
24. **VM memory 6 GB** — llama.cpp repacks Q4_K weights for the CPU (an extra ~1.3 GB next to the 1.3 GB sealed model); with 4 GB the kernel killed llama-server under load (seen in the extraction test), which correctly ended in level 2.
25. **Toolchain built from source by Buildroot** — Bootlin's prebuilt toolchain runs only on x86-64 hosts; builds now run in an ARM64 VM on the Mac.
26. **Desktop: Qt 6 Quick, software renderer, our own compositor on Qt Wayland Compositor** — one maintained toolkit for shell and apps, no GPU stack, and the lock and PIN screens are drawn by code we control.
27. **Models are signed with a separate offline Ed25519 key** — encryption alone does not show who made a file; a separate key allows development models to be signed without the release key.
28. **Audit position in the TPM behind a password derived from the device secret** — it cannot be written back or replaced without the unlocked secret. A TPM counter was tried first and dropped: it would have blocked setup after a wipe.
29. **A damaged audit log can be acknowledged from lockdown** — the damaged file is kept as evidence and a new chain starts; before, it locked the owner out for good.
30. **The shell identifies app windows by user id** — each app runs as its own user, so an app cannot pretend to be another one or the system.
31. **Landlock rules are set on every thread and checked at each start** — the kernel applies them to one thread only, and Go moves work between threads; the gateway and the app starter were affected until 0.2.0.
32. **Qt's keymap file is a sealed memory file (our patch)** — Qt shares one writable file with every app, so a hacked app could have changed the keyboard of the others.
33. **PID 1 names the pointer devices for Qt** — Qt finds only relative mice, and a VM's tablet is absolute.
34. **The power button shuts down cleanly, nothing else** — needs three small kernel drivers (GPIO keys); pulling the plug stays safe too, but loses the running answer.
35. **llama-server keeps no prompt cache in memory** — its default keeps earlier prompts in up to 8 GB; under load the kernel killed the LLM after about 8 minutes, and one user's text stayed in memory. Changing between chats now costs reading the prompt again. The LLM is also the first process the kernel stops if memory runs out, never the gateway.
36. **Images are built without ccache** — ccache shortened one source path inside Qt's library, so a build with it was not equal to one without. A clean build takes longer.
