#!/bin/sh
# Buildroot post-build: install our Go services, release metadata and device config into the target.
set -eu
T="$1"
R="$(cd "$BR2_EXTERNAL_VAULTOS_PATH/.." && pwd)"
. "$R/config/vaultos.conf"
VC="${VAULTOS_VERSION_CODE:-$OS_VERSION_CODE}"; VS="${VAULTOS_VERSION:-$OS_VERSION}"
LD="-s -w -buildid= -X vaultos/internal/config.OSName=$OS_NAME -X vaultos/internal/config.OSID=$OS_ID -X vaultos/internal/config.Version=$VS"
GOARCH=arm64; BOARD=vaultos; if grep -q "^BR2_x86_64=y" "$BR2_CONFIG"; then GOARCH=amd64; BOARD=vaultos-x86; fi
( cd "$R/services" && CGO_ENABLED=0 GOOS=linux GOARCH=$GOARCH GOFLAGS=-mod=mod GOPROXY=off GOTOOLCHAIN=local \
    go build -trimpath ${VAULTOS_GOTAGS:+-tags "$VAULTOS_GOTAGS"} -ldflags "$LD" -o "$T/usr/bin/vault" ./cmd/vault )
case "${VAULTOS_GOTAGS:-}" in *unsafeweak*) [ "${VAULTOS_WEAK:-}" = 1 ] && [ "$VC" = 0 ] || { echo "the weakened image needs VAULTOS_WEAK=1 and version code 0"; exit 1; } ;; esac
rm -f "$T/etc/vaultos/results.pub"   # never left over from an earlier development build
# Development and test images carry their own public keys (and never the release key's).
if [ -n "${VAULTOS_PUBKEYS:-}" ]; then
  for k in release.pub tamper-order.pub model.pub; do
    cmp -s "$VAULTOS_PUBKEYS/$k" "$R/br-external/board/vaultos/overlay/etc/vaultos/$k" && { echo "$k is the release key: refusing"; exit 1; }
    install -m 0644 "$VAULTOS_PUBKEYS/$k" "$T/etc/vaultos/$k"
  done
  [ ! -f "$VAULTOS_PUBKEYS/results.pub" ] || install -m 0644 "$VAULTOS_PUBKEYS/results.pub" "$T/etc/vaultos/results.pub"
elif [ -n "${VAULTOS_GOTAGS:-}" ]; then echo "a build with extra tags needs its own keys"; exit 1; fi
for r in vinit vconsole vgw vsandbox vdesk; do ln -sf vault "$T/usr/bin/$r"; done
mkdir -p "$T/sbin" && ln -sf ../usr/bin/vinit "$T/sbin/vinit"
printf 'NAME="%s"\nID=%s\nVERSION_ID=%s\nPRETTY_NAME="%s %s"\n' "$OS_NAME" "$OS_ID" "$VS" "$OS_NAME" "$VS" > "$T/usr/lib/os-release"
ln -sf ../usr/lib/os-release "$T/etc/os-release"
sed -e "s/@VERSION_CODE@/$VC/" -e "s/@WIPE@/${VAULTOS_WIPE:-false}/" -e "s/@FAILBOOT@/${VAULTOS_FAILBOOT:-false}/" \
    "$BR2_EXTERNAL_VAULTOS_PATH/board/$BOARD/device.json.in" > "$T/etc/vaultos/device.json"
mkdir -p "$T/data" "$T/run" "$T/tmp" "$T/proc" "$T/sys" "$T/dev"
# A release image carries no shell, no package manager, no compiler and no debugging tools.
cd "$T"
rm -f bin/sh bin/bash bin/busybox usr/bin/ldd usr/bin/argon2 usr/bin/gdb usr/bin/strace
for f in usr/bin/llama-*; do [ "$f" = usr/bin/llama-server ] || rm -f "$f"; done
rm -f usr/bin/llama
for f in usr/sbin/*; do
  case "$(basename "$f")" in cryptsetup|mke2fs|mkfs.ext4|e2fsck|fsck.ext4) ;; *) rm -f "$f" ;; esac
done
for f in sbin/*; do
  case "$(basename "$f")" in vinit|mke2fs|mkfs.ext4|e2fsck|fsck.ext4) ;; *) rm -f "$f" ;; esac
done
rm -rf usr/share/man usr/share/doc usr/share/info usr/include usr/lib/pkgconfig usr/lib/cmake usr/share/aclocal etc/lvm usr/libexec
find . -name '*.a' -delete

# Qt: keep only what the shell and the apps load. No debug plugins, no network login plugins, no
# other platforms, styles or QML modules, and no build files.
Q=usr/lib/qt6
if [ -d "$Q" ]; then
  rm -rf "$Q"/bin "$Q"/libexec "$Q"/mkspecs "$Q"/metatypes "$Q"/modules "$Q"/sbom "$Q"/translations usr/mkspecs usr/lib/qt6/phrasebooks
  for d in "$Q"/plugins/*; do case "$(basename "$d")" in platforms|wayland-shell-integration|imageformats) ;; *) rm -rf "$d" ;; esac; done
  for f in "$Q"/plugins/platforms/*; do case "$(basename "$f")" in libqlinuxfb.so|libqwayland*.so) ;; *) rm -f "$f" ;; esac; done
  for f in "$Q"/plugins/wayland-shell-integration/*; do case "$(basename "$f")" in libxdg-shell.so) ;; *) rm -f "$f" ;; esac; done
  for f in "$Q"/plugins/imageformats/*; do case "$(basename "$f")" in libqpng.so) ;; *) rm -f "$f" ;; esac; done
  for d in "$Q"/qml/*; do case "$(basename "$d")" in QtQuick|QtQml|QtWayland|QML|builtins.qmltypes|jsroot.qmltypes) ;; *) rm -rf "$d" ;; esac; done
  for d in "$Q"/qml/QtQuick/*/; do case "$(basename "$d")" in Controls|Layouts|Templates|Window|Shapes) ;; *) rm -rf "$d" ;; esac; done
  for d in "$Q"/qml/QtQuick/Controls/*/; do case "$(basename "$d")" in Basic|impl) ;; *) rm -rf "$d" ;; esac; done
  find "$Q/qml" -name '*.qmltypes' -delete
  # style and tool libraries that nothing loads any more
for n in QuickControls2Fusion QuickControls2Imagine QuickControls2Material QuickControls2Universal QuickControls2FluentWinUI3 \
           QuickDialogs2 LabsAnimation LabsPlatform LabsSettings LabsFolderListModel LabsSharedImage LabsWavefrontMesh Test QuickTest \
           QmlCompiler QmlLS QmlDom QuickParticles QuickEffects QuickVectorImage; do rm -f usr/lib/libQt6$n*.so*; done
  for f in usr/bin/*; do case "$(basename "$f")" in vault|vinit|vconsole|vgw|vsandbox|vdesk|vshell|vapp|llama-server) ;; *) rm -f "$f" ;; esac; done
fi

# Left over from the build of Qt and GCC: object files and debugger scripts. Nothing loads them.
rm -rf usr/lib/objects-* && find usr/lib lib -name '*-gdb.py' -delete

# Every program and library that is left must still find everything it is linked to.
RE=$(ls "$HOST_DIR"/bin/*-linux-readelf 2>/dev/null | head -1); miss=0
for f in $(find usr/bin usr/sbin usr/lib lib sbin -type f 2>/dev/null); do
  for n in $("$RE" -d "$f" 2>/dev/null | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
    [ -e "usr/lib/$n" ] || [ -e "lib/$n" ] || [ -e "lib64/$n" ] || { echo "MISSING LIBRARY: $f needs $n"; miss=1; }
  done
done
[ $miss = 0 ] || exit 1
echo "post-build: $(find . -type f | wc -l) files, $(du -sh . | cut -f1), all libraries present"
