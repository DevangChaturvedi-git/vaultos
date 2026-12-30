# Known vulnerabilities in the desktop image, 2026-12-30

`scan.py` compares the 33 components of the image (`components.json`) with the NVD, and the Go modules with OSV.
`kernel_files.py` then uses the kernel's own records: they name the fixed versions and the changed files.
Full output: `results.txt`, `kernel-findings.md`.

**Result with the kernel of the release, 6.18.71:** 147 matches by version number, **none of them in code that we compile and
that is still open.** The first scan, with 6.18.66, had found two real kernel faults (CVE-2026-53091, CVE-2026-100073). Both are
fixed by the newer kernel. None is known in llama.cpp b13806, Qt 6.11.3, cryptsetup or the Go modules.

| Component | Findings | Judgement |
|---|---|---|
| Linux 6.18.71 | 142 | 114 are already fixed in this version. 15 are in files that we do not compile. 13 have no file names, see below |
| glibc 2.44 | 3 | Two concern old DNS printing functions that nothing in the image calls. One is a 2011 report about `glob` in FTP servers |
| gcc 15.3 | 1 | Disputed: weaker stack protection for one kind of array on ARM64. No fix is offered |
| util-linux 2.41.5 | 1 | CVE-2026-13595 in `libblkid`, when it reads nested partition tables. We probe only our own disks |

**PC image (x86-64):** its kernel has other drivers, so the judgement above does not simply apply. One of the 15 is in a driver that
only the PC image has: **CVE-2026-98153** (NVMe). Two paths to the same shared disk can race while the kernel reads a list for
flexible data placement. No fix is published for the 6.18 series. Our PC kernel has NVMe multipath off and VaultOS uses one disk, so
we do not see how it could be reached; this was judged by reading, not tested. A complete list of compiled files for the PC image is still to be made.

**The 13 kernel findings without file names:** ten are from 1999 to 2022 and older than the 6.18 series; they concern
drivers or features that are not in our kernel (NFC, VMware graphics, KVM host, Bluetooth, IPv6, BPF, HID debugging), or
tools other than the kernel. CVE-2021-3669 needs System V shared memory, which is off. CVE-2022-4543 weakens address
randomisation on Intel processors, so it concerns the x86-64 image. CVE-2026-62840 gives no technical details and names
only Microsoft's own build of this kernel version; **we could not judge it**.

**Not scanned**, because the NVD has no product entry: double-conversion, libargon2, libb2, libdrm, libpthread-stubs,
Qt Shader Tools, Qt Wayland, wayland-protocols. The list of compiled files is from the ARM64 kernel (made with 6.18.66). Since then only the drivers for the power button (`gpio_keys`, `gpio-pl061`) were added; none of the 15 findings is in its files. A scan finds
only published faults.
