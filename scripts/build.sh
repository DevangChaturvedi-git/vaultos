#!/bin/bash
# Build the VaultOS disk image from source.   Usage: scripts/build.sh
# Needs: Linux x86_64 host with git, gpg, Go >= 1.26, Buildroot host packages, gdisk, mtools, erofs-utils.
set -euo pipefail
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/config/vaultos.conf"
W="${VAULTOS_WORK:-$R/../vaultos-work}"; mkdir -p "$W"
BR_TAG=2026.11
BR_COMMIT=fdd5941e9753447802dc5fdcd67da3fc31f86659      # Buildroot 2026.11
KERNEL_TAG=v6.18.71                                      # kernel.org longterm 6.18
KEY_FPR=647F28654894E3BD457199BE38DBBDC86092693E         # Greg Kroah-Hartman, stable signing key
LLAMA_TAG=b13806                                         # llama.cpp (fixes CVE-2026-107183/119052/137057/131837)
LLAMA_COMMIT=333ab2e26dcde7a169f85dade54aa1de3845265d
export PATH="/usr/lib/go-1.26/bin:$PATH" BR2_DL_DIR="${BR2_DL_DIR:-$W/dl}"

[ -d "$W/buildroot" ] || git clone -q --filter=blob:none https://github.com/buildroot/buildroot "$W/buildroot"
git -C "$W/buildroot" checkout -q "$BR_COMMIT"
# Buildroot writes its tag into the compiler's name, and so into files. Without the tag two builds differ.
br_tag() { git -C "$W/buildroot" describe --tags --exact-match 2>/dev/null; }
[ "$(br_tag)" = "$BR_TAG" ] || git -C "$W/buildroot" fetch -q --depth 1 origin "refs/tags/$BR_TAG:refs/tags/$BR_TAG"
[ "$(br_tag)" = "$BR_TAG" ] || { echo "Buildroot is not at tag $BR_TAG"; exit 1; }

if [ ! -d "$W/linux" ]; then
  git clone -q --depth 1 -b "$KERNEL_TAG" https://github.com/gregkh/linux.git "$W/linux"
fi
export GNUPGHOME="$W/gnupg"; mkdir -p -m 700 "$GNUPGHOME"
gpg -q --import "$R/keys/gregkh-stable-signing.asc"
git -C "$W/linux" fetch -q --depth 1 origin tag "$KERNEL_TAG"
git -C "$W/linux" verify-tag --raw "$KERNEL_TAG" 2>&1 | grep -q "VALIDSIG $KEY_FPR" \
  || { echo "kernel tag signature check FAILED"; exit 1; }
# Build exactly what was verified, also when the folder held another version or changed files.
git -C "$W/linux" checkout -q -f --detach "$KERNEL_TAG" && git -C "$W/linux" clean -qfdx
[ "$(git -C "$W/linux" rev-parse HEAD)" = "$(git -C "$W/linux" rev-parse "$KERNEL_TAG^{commit}")" ] || { echo "kernel source is not at $KERNEL_TAG"; exit 1; }
echo "kernel $KERNEL_TAG: signature by $KEY_FPR verified"

if [ ! -d "$W/llama" ]; then
  git clone -q --depth 1 -b "$LLAMA_TAG" https://github.com/ggml-org/llama.cpp "$W/llama"
fi
[ "$(git -C "$W/llama" rev-parse HEAD)" = "$LLAMA_COMMIT" ] || { echo "llama.cpp commit mismatch"; exit 1; }
echo "llama.cpp $LLAMA_TAG at pinned commit $LLAMA_COMMIT"

export SOURCE_DATE_EPOCH=$BUILD_EPOCH   # Buildroot uses it for every date in the image
case "${VAULTOS_ARCH:-arm64}" in   # each processor has its own output folder
  arm64) O="$W/out"; DEFCONFIG=vaultos_qemu_aarch64_defconfig ;;
  x86_64) O="$W/out-x86"; DEFCONFIG=vaultos_x86_64_defconfig ;;
  *) echo "VAULTOS_ARCH must be arm64 or x86_64"; exit 1 ;;
esac
make -C "$W/buildroot" O="$O" BR2_EXTERNAL="$R/br-external" "$DEFCONFIG" >/dev/null
make -C "$W/buildroot" O="$O" VAULTOS_KERNEL_SRC="$W/linux" VAULTOS_LLAMA_SRC="$W/llama" BR2_PACKAGE_OVERRIDE_FILE="$R/br-external/local.mk"
"$R/scripts/finish-build.sh" "$O"
