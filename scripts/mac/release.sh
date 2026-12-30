#!/bin/bash
# Sign a build with the offline keys and make the bootable disk image and the update bundle.
# Runs on the owner's Mac, never on the build machine.
# Usage: release.sh <dist-dir>        (dist-dir holds Image-a, Image-b, root.img, release.json from the build)
set -euo pipefail
V="$(cd "$(dirname "$0")/../.." && pwd)"; S="${VAULTOS_SECRETS:-$HOME/Desktop/vault-os-secrets}"; D="$1"
J() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$D/release.json" "$1"; }
BOOT=BOOTAA64.EFI; [ "$(J arch 2>/dev/null)" = x86_64 ] && BOOT=BOOTX64.EFI   # the file name that firmware looks for
ID="$(J identity)"; VC="$(J version_code)"; OS="$(J os)"
O="$D/signed"; rm -rf "$O"; mkdir -p "$O"
cat "$S/PK.crt" "$S/KEK.crt" > "$O/.chain.pem"
for s in a b; do
  osslsigncode sign -certs "$S/db.crt" -key "$S/db.key" -h sha256 -in "$D/Image-$s" -out "$O/$s.efi" >/dev/null
  osslsigncode verify -CAfile "$O/.chain.pem" -in "$O/$s.efi" | grep -q "Signature verification: ok" || { echo "signature check failed"; exit 1; }
done
rm -f "$O/.chain.pem"
"$V/bin/vault-tool" approve "$S" "$VC" "$ID" > "$O/approval.json"
cp "$D/root.img" "$D/release.json" "$O/"
"$V/bin/vault-tool" bundle "$S" "$O" "$O/update.bundle"

# Disk: 1 MiB GPT | ESP 64 MiB | root-a and root-b, ROOT_MIB each | 1 MiB backup GPT
. "$V/config/vaultos.conf"
IMG="$O/$OS-disk.img"; ESP="$O/esp.img"
dd if=/dev/zero of="$ESP" bs=1m count=0 seek=64 2>/dev/null
mformat -i "$ESP" -F -v ESP ::
mmd -i "$ESP" ::/EFI ::/EFI/BOOT ::/EFI/vaultos
mcopy -i "$ESP" "$O/a.efi" ::/EFI/BOOT/$BOOT
for s in a b; do mcopy -i "$ESP" "$O/$s.efi" ::/EFI/vaultos/$s.efi; mcopy -i "$ESP" "$O/approval.json" ::/EFI/vaultos/approval-$s.json; done
dd if=/dev/zero of="$IMG" bs=1m count=0 seek=$((66 + 2 * ROOT_MIB)) 2>/dev/null
sgdisk -o -n 1:1M:+64M -t 1:ef00 -c 1:ESP -u 1:"$ESP_PARTUUID" \
  -n 2:0:+${ROOT_MIB}M -t 2:b921b045-1df0-41c3-af44-4c6f280d3fae -c 2:root-a -u 2:"$ROOTA_PARTUUID" \
  -n 3:0:+${ROOT_MIB}M -t 3:b921b045-1df0-41c3-af44-4c6f280d3fae -c 3:root-b -u 3:"$ROOTB_PARTUUID" "$IMG" >/dev/null
dd if="$ESP" of="$IMG" bs=1m seek=1 conv=notrunc 2>/dev/null
[ "$(stat -f %z "$O/root.img" 2>/dev/null || stat -c %s "$O/root.img")" -le $((ROOT_MIB << 20)) ] || { echo "the system image does not fit its partition"; exit 1; }
dd if="$O/root.img" of="$IMG" bs=1m seek=65 conv=notrunc 2>/dev/null
rm -f "$ESP"
(cd "$O" && shasum -a 256 a.efi b.efi root.img approval.json update.bundle "$(basename "$IMG")" > SHA256SUMS)
echo "release $VC ($ID)"; cat "$O/SHA256SUMS"
