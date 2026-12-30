#!/bin/bash
# Makes the two firmware files of the virtual machine. Run it on Ubuntu 24.04 (the build machine); it needs no private key.
# usage: scripts/firmware.sh <folder with PK.crt KEK.crt db.crt> <output folder>
# aavmf-code-secboot.fd: Ubuntu's UEFI firmware with Secure Boot, unchanged. vaultos-vars-aavmf.fd: its empty variable store with YOUR certificates.
set -euo pipefail
C=$(cd "$1" && pwd); mkdir -p "$2"; O=$(cd "$2" && pwd); R=$(cd "$(dirname "$0")/.." && pwd)
GUID=8b1f5a0e-6f5c-4a57-9d0e-3c1b7a9e2d41   # names the owner of the certificates; any value works
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; cd "$T"
apt-get download -q qemu-efi-aarch64=2024.02-2ubuntu0.10 >/dev/null 2>&1 || apt-get download -q qemu-efi-aarch64
dpkg-deb -x qemu-efi-aarch64_*.deb x
cp x/usr/share/AAVMF/AAVMF_CODE.secboot.fd "$O/aavmf-code-secboot.fd"
(cd "$O" && sha256sum -c "$R/fw/aavmf-code-secboot.fd.sha256") || echo "NOTE: a newer firmware package than the one we tested"
command -v virt-fw-vars >/dev/null || { echo "virt-fw-vars is missing. Install it first: sudo apt-get install -y python3-virt-firmware"; exit 1; }
virt-fw-vars --input x/usr/share/AAVMF/AAVMF_VARS.fd --output "$O/vaultos-vars-aavmf.fd" --secure-boot \
  --set-pk $GUID "$C/PK.crt" --add-kek $GUID "$C/KEK.crt" --add-db $GUID "$C/db.crt" >/dev/null 2>&1
virt-fw-vars --input "$O/vaultos-vars-aavmf.fd" --print | grep -E "^ *(PK|KEK|db|SecureBootEnable)\b"
echo "firmware ready in $O"
