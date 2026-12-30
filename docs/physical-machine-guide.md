# Stage 10 — running VaultOS on a physical machine

**Status: not done.** No spare machine with a hardware TPM was available. Until this stage passes,
VaultOS must **not** be called copy-protected: in the VM the TPM is software (swtpm) and its state is a
file on the Mac that can be copied together with the disks.

## Hardware to use (do not buy without deciding first)
- 64-bit x86 (or arm64 with UEFI) mini-PC or server board with:
  - UEFI with **custom Secure Boot keys** (must allow deleting the Microsoft keys and enrolling your own PK)
  - **TPM 2.0**: a firmware TPM inside the CPU (AMD fTPM / Intel PTT) avoids the external TPM bus;
    a discrete TPM is fine because VaultOS encrypts TPM traffic (salted sessions + `TCG_TPM2_HMAC`)
  - **IOMMU** (Intel VT-d / AMD-Vi) and, ideally, memory encryption (**AMD SME/TSME**)
  - a BIOS setup password and a way to disable unused USB/Thunderbolt ports
- A spare disk you are willing to erase.

## What changes for a physical build
| Item | VM (done) | Physical (to do) |
|---|---|---|
| Buildroot defconfig | `vaultos_qemu_aarch64_defconfig` | `vaultos_x86_64_defconfig`, see `docs/x86-64.md` |
| Kernel fragment | virtio, PL011, device tree | add: ACPI, `TCG_CRB`/`TCG_TIS` (ACPI), `INTEL_IOMMU`/`AMD_IOMMU` with `iommu=force`, `AMD_MEM_ENCRYPT` (`mem_encrypt=on`), NVMe/AHCI, the board's network driver, `EFI_ZBOOT` off; keep everything else |
| Boot file | `\EFI\BOOT\BOOTAA64.EFI` | `\EFI\BOOT\BOOTX64.EFI` |
| `device.json` | `/dev/vda`, `/dev/vdb`, `/dev/vdc` | `boot_disk` is `auto`: partitions are found by name on the disk that VaultOS started from. Set the real IP address |
| Ports | — | disable USB boot and unused ports in firmware; set the firmware password |

## Steps (once a machine is chosen)
1. In firmware setup: enable TPM 2.0, IOMMU, memory encryption; set a setup password; put Secure Boot
   in **Setup Mode** (delete all keys).
2. Build the x86-64 variant on the build machine and sign it on the Mac with `scripts/mac/release.sh`.
3. Write the disk image to the target disk. **Check the device name twice — this erases the disk.**
4. Enroll `PK.crt`, `KEK.crt`, `db.crt` from `vault-os-secrets` in firmware setup (or with `efi-updatevar`
   from a setup-mode live system), then enable Secure Boot. Remove the Microsoft keys.
5. Boot, run `setup` at the console, encrypt the model to the shown recipient, attach the model
   partition, `unlock`.
6. Repeat every test in `tests/README.md`. The copy test now uses a **second physical machine** (or
   the same disk in another PC): it must fail. Only then is the system copy-protected.
