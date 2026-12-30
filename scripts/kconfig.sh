#!/bin/bash
# Regenerates br-external/board/vaultos/kernel.config from allnoconfig + kernel.fragment and
# fails if any option the fragment asks for did not end up in the result (so nothing is silently dropped).
# usage: scripts/kconfig.sh <linux source dir> [arch=arm64] [cross=aarch64-linux-]
set -euo pipefail
R=$(cd "$(dirname "$0")/.." && pwd); K=$1; ARCH=${2:-arm64}; CROSS=${3:-aarch64-linux-}
F=$R/br-external/board/vaultos/kernel.fragment; OUT=$R/br-external/board/vaultos/kernel.config
[ "$ARCH" = x86_64 ] && { F2=$R/br-external/board/vaultos-x86/kernel.fragment; OUT=$R/br-external/board/vaultos-x86/kernel.config; } || F2=
T=$(mktemp -d); trap 'rm -rf $T' EXIT
if [ -n "$F2" ]; then # leave out what only ARM has, and what the second file sets differently
  ARM='^(# )?CONFIG_(ARM(64)?_|RTC_DRV_EFI|SERIAL_AMBA|RTC_DRV_PL031|PCI_HOST_GENERIC|UNMAP_KERNEL_AT_EL0|MITIGATE_SPECTRE_BRANCH_HISTORY|CRYPTO_AES_ARM64|CMDLINE|GPIOLIB|GPIO_PL061|GPIO_SYSFS|GPIO_CDEV|KEYBOARD_GPIO)'
  OWN=$(sed -nE 's/^(CONFIG_[A-Z0-9_]+)=.*/\1/p' "$F2" | paste -sd'|' -)
  grep -vE "$ARM" "$F" | grep -vE "^(# )?($OWN)( is not set|=)" > "$T/common"; F=$T/common
fi
make -s -C "$K" O=$T ARCH=$ARCH CROSS_COMPILE=$CROSS allnoconfig
KCONFIG_CONFIG=$T/.config "$K/scripts/kconfig/merge_config.sh" -m -O $T $T/.config $F ${F2:+$F2} >/dev/null
make -s -C "$K" O=$T ARCH=$ARCH CROSS_COMPILE=$CROSS olddefconfig
bad=0
for f in $F $F2; do grep -hE '^CONFIG_[A-Z0-9_]+=|^# CONFIG_[A-Z0-9_]+ is not set' $f | while read -r l; do
  case "$l" in
    "# "*) o=${l#\# }; o=${o% is not set}; grep -q "^$o=" $T/.config && { echo "WANTED OFF but on: $o"; echo x >> $T/bad; } ;;
    *=n) o=${l%=n}; grep -q "^$o=" $T/.config && { echo "WANTED OFF but on: $o"; echo x >> $T/bad; } ;;
    *) grep -qx "$l" $T/.config || { echo "WANTED $l, got: $(grep "^${l%%=*}=" $T/.config || echo unset)"; echo x >> $T/bad; } ;;
  esac; done; done
[ -f $T/bad ] && { echo "kernel config: $(wc -l < $T/bad) requested options did not apply"; exit 1; }
cp $T/.config "$OUT"; echo "wrote $OUT"
