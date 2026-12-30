#!/bin/bash
# After Buildroot: protect the root filesystem with dm-verity and build one kernel per
# A/B slot whose forced command line pins that slot's partition and root hash.
# Output (unsigned) goes to dist/; signing happens on the owner's machine (scripts/mac/release.sh).
set -euo pipefail
R="$(cd "$(dirname "$0")/.." && pwd)"; . "$R/config/vaultos.conf"
O="$1"; DIST="$R/dist"; mkdir -p "$DIST"
VC="${VAULTOS_VERSION_CODE:-$OS_VERSION_CODE}"; VS="${VAULTOS_VERSION:-$OS_VERSION}"
ROOT="$DIST/root.img"
cp "$O/images/rootfs.erofs" "$ROOT"
DATA=$(stat -c %s "$ROOT"); [ $((DATA % 4096)) -eq 0 ] || { echo "rootfs not 4K aligned"; exit 1; }
NB=$((DATA / 4096))
# Salt = SHA-256 of the filesystem image, so the same input gives the same root hash (reproducible).
SALT=$(sha256sum "$ROOT" | cut -d' ' -f1)
OUT=$(veritysetup format --no-superblock --salt="$SALT" --data-block-size=4096 --hash-block-size=4096 --hash-offset="$DATA" "$ROOT" "$ROOT")
RH=$(echo "$OUT" | awk '/Root hash:/{print $3}')
veritysetup verify --no-superblock --salt="$SALT" --data-block-size=4096 --hash-block-size=4096 --data-blocks=$((DATA / 4096)) --hash-offset="$DATA" "$ROOT" "$ROOT" "$RH"
echo "dm-verity root hash $RH"
K="$O/build/linux-custom"
if grep -q '^BR2_x86_64=y' "$O/.config"; then
  ARCH=x86_64; CC="$O/host/bin/x86_64-linux-"; CON=ttyS0; IMG=bzImage; IMGDIR=arch/x86/boot; FORCE="--enable CMDLINE_BOOL --enable CMDLINE_OVERRIDE"
else
  ARCH=arm64; CC="$O/host/bin/aarch64-linux-"; CON=ttyAMA0; IMG=Image; IMGDIR=arch/arm64/boot; FORCE="--enable CMDLINE_FORCE"
fi
# Without these, every kernel would carry its build time, builder and a counter.
export SOURCE_DATE_EPOCH=$BUILD_EPOCH KBUILD_BUILD_TIMESTAMP="$(LC_ALL=C TZ=UTC date -d @"$BUILD_EPOCH")" \
  KBUILD_BUILD_USER=vaultos KBUILD_BUILD_HOST=build KBUILD_BUILD_VERSION=1
for S in a b; do
  if [ $S = a ]; then P=$ROOTA_PARTUUID; else P=$ROOTB_PARTUUID; fi
  T="vroot,,,ro,0 $((NB * 8)) verity 1 PARTUUID=$P PARTUUID=$P 4096 4096 $NB $NB sha256 $RH $SALT 2 panic_on_corruption ignore_zero_blocks"
  CL="console=$CON panic=-1 lsm=lockdown,yama,landlock root=/dev/dm-0 rootfstype=erofs ro init=/sbin/vinit dm-mod.waitfor=PARTUUID=$P dm-mod.create=\"$T\" vaultos.slot=$S vaultos.roothash=$RH"
  if [ "${VAULTOS_WEAK:-}" = 1 ]; then   # weakened test image: no dm-verity, so a changed system starts
    CL="console=$CON panic=-1 root=PARTUUID=$P rootwait rootfstype=erofs ro init=/sbin/vinit vaultos.slot=$S vaultos.roothash=UNSAFE"; RH=UNSAFE
  fi
  "$K/scripts/config" --file "$K/.config" --set-str CMDLINE "$CL" $FORCE
  make -s -C "$K" ARCH=$ARCH CROSS_COMPILE="$CC" olddefconfig
  make -s -C "$K" ARCH=$ARCH CROSS_COMPILE="$CC" -j"$(nproc)" $IMG
  cp "$K/$IMGDIR/$IMG" "$DIST/Image-$S"
done
cat > "$DIST/release.json" <<EOJ
{"os":"$OS_ID","arch":"$ARCH","version":"$VS","version_code":$VC,"root_hash":"$RH","identity":"$OS_ID/$VC/$RH","rootfs_size":$(stat -c %s "$ROOT")}
EOJ
(cd "$DIST" && sha256sum Image-a Image-b root.img > SHA256SUMS)
cat "$DIST/release.json"
