#!/bin/bash
# Build VM for VaultOS: Ubuntu 24.04 arm64 under QEMU/HVF on the Mac.
# Holds no signing keys. Usage: bvm.sh fetch|create|start|stop|status|ssh <cmd>|push|pull <remote> <local>
set -u
B="$HOME/Desktop/vault-os-build"; mkdir -p "$B"
CPUS=${BVM_CPUS:-6}; MEM=${BVM_MEM:-6144}; PORT=2222
IMG_URL=https://cloud-images.ubuntu.com/releases/noble/release
KEY="$B/ssh/id_ed25519"
SSH=(ssh -i "$KEY" -p $PORT -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$B/ssh/known_hosts" -o ConnectTimeout=5 -o ServerAliveInterval=30 vb@127.0.0.1)
case "${1:-}" in
fetch)
  cd "$B" && curl -fsSLO $IMG_URL/SHA256SUMS && curl -fsSLO $IMG_URL/SHA256SUMS.gpg &&
  curl -fsSL -C - -o noble-server-cloudimg-arm64.img $IMG_URL/noble-server-cloudimg-arm64.img &&
  grep " \*noble-server-cloudimg-arm64.img$" SHA256SUMS | shasum -a 256 -c - ;;
create)
  cd "$B" && mkdir -p ssh && chmod 700 ssh
  [ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N "" -C vaultos-buildvm -f "$KEY"
  [ -f disk.qcow2 ] || { qemu-img create -q -f qcow2 -F qcow2 -b noble-server-cloudimg-arm64.img disk.qcow2 80G; }
  cat > user-data <<UD
#cloud-config
users:
  - name: vb
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys: [ "$(cat "$KEY.pub")" ]
ssh_pwauth: false
disable_root: true
swap: {filename: /swapfile, size: 4294967296, maxsize: 4294967296}
package_update: true
packages: [build-essential, rsync, bc, cpio, unzip, file, wget, git, python3, libssl-dev, ccache, gnupg, golang-1.26-go, cmake, ninja-build, pkg-config, xz-utils, zstd, erofs-utils, cryptsetup-bin, perl, libncurses-dev, flex, bison, patch, gawk, python3-pip, python3-virt-firmware]
UD
  printf 'instance-id: vaultos-buildvm-1\nlocal-hostname: vaultos-build\n' > meta-data
  rm -f seed.img; mformat -i seed.img -C -T 2880 -v CIDATA :: && mcopy -i seed.img user-data meta-data :: && echo created ;;
start)
  pgrep -f "vaultos-buildvm" >/dev/null && { echo already running; exit 0; }
  cd "$B" && cp -n /opt/homebrew/share/qemu/edk2-arm-vars.fd vars.fd 2>/dev/null
  nohup qemu-system-aarch64 -name vaultos-buildvm -M virt -accel hvf -cpu host -smp $CPUS -m $MEM \
    -drive if=pflash,format=raw,readonly=on,file=/opt/homebrew/share/qemu/edk2-aarch64-code.fd \
    -drive if=pflash,format=raw,file=vars.fd \
    -drive if=virtio,format=qcow2,file=disk.qcow2,discard=unmap,detect-zeroes=unmap \
    -drive if=virtio,format=raw,file=seed.img,readonly=on \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:$PORT-:22 -device virtio-net-pci,netdev=n0 \
    -display none -serial file:"$B/console.log" > "$B/qemu.log" 2>&1 &
  echo started ;;
stop) "${SSH[@]}" sudo poweroff 2>/dev/null; sleep 10; pkill -f vaultos-buildvm; echo stopped ;;
status) pgrep -f vaultos-buildvm >/dev/null && echo running || echo stopped; "${SSH[@]}" 'uptime; nproc; free -g|head -2; df -h /|tail -1' 2>&1 ;;
ssh) shift; "${SSH[@]}" "$@" ;;
push) # project sources only (no keys, VMs, models or dist)
  rsync -a --delete -e "ssh -i $KEY -p $PORT -o UserKnownHostsFile=$B/ssh/known_hosts" \
    --exclude .git --exclude vm --exclude models --exclude dist --exclude images --exclude bin --exclude '*.key' --exclude '*.agekey' --exclude '*secret*' \
    --exclude tests/results --exclude '*.raw' "$(cd "$(dirname "$0")/../.." && pwd)/" vb@127.0.0.1:vault-os/ ;;
pull) rsync -a -e "ssh -i $KEY -p $PORT -o UserKnownHostsFile=$B/ssh/known_hosts" "vb@127.0.0.1:$2" "$3" ;;
*) echo "usage: $0 fetch|create|start|stop|status|ssh|push|pull"; exit 2 ;;
esac
