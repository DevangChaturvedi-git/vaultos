#!/bin/bash
# Run a VaultOS virtual machine on this Mac (QEMU + HVF, UEFI, software TPM 2.0).
#   vm.sh <name> start <boot-image> [model-container]    start in the background
#   vm.sh <name> stop | kill | status | console
# Environment: VARS (UEFI variable store template), MEM (MB, default 6144), SMP (default 4), PORT (default 8443)
#   SCREEN=1 adds the virtual display, keyboard and tablet and a QMP socket (tests/mac/uivm.py); UPDATE=<bundle> attaches an update disk
#   NET=none removes the network card; VNC=1 shows the same screen through QEMU's VNC display (tests/mac/measure.py)
# Each VM keeps its own copy of the boot disk, UEFI variables, TPM state and data disk in vm/<name>/,
# so tests that tamper with a VM never touch any other VM or this Mac.
set -euo pipefail
R="$(cd "$(dirname "$0")/../.." && pwd)"
N="$1"; A="$2"; D="$R/vm/$N"; mkdir -p "$D/tpm"
QEMU_FW="${QEMU_FW:-$R/fw/aavmf-code-secboot.fd}"   # Ubuntu AAVMF built with Secure Boot + TPM 2
case "$A" in
start)
  IMG="$3"; MODEL="${4:-}"
  [ -f "$D/boot.img" ] || cp "$IMG" "$D/boot.img"
  [ -f "$D/vars.fd" ] || cp "${VARS:-$R/fw/vaultos-vars.fd}" "$D/vars.fd"
  [ -f "$D/data.qcow2" ] || qemu-img create -q -f qcow2 "$D/data.qcow2" 4G
  pgrep -f "tpmstate dir=$D/tpm" >/dev/null 2>&1 || swtpm socket --tpm2 --tpmstate dir="$D/tpm" \
      --ctrl type=unixio,path="$D/swtpm.sock" --daemon --log file="$D/swtpm.log"
  MD=(); [ -n "$MODEL" ] && MD=(-drive if=none,id=model,format=raw,readonly=on,file="$MODEL" -device virtio-blk-pci,drive=model)
  [ -n "${UPDATE:-}" ] && MD+=(-drive if=none,id=upd,format=raw,readonly=on,file="$UPDATE" -device virtio-blk-pci,drive=upd)
  [ -n "${SCREEN:-}" ] && MD+=(-device virtio-gpu-pci,xres=1920,yres=1080 -device virtio-keyboard-pci -device virtio-tablet-pci -qmp unix:"$D/qmp.sock",server=on,wait=off)
  NETDEV=(-netdev user,id=n0,restrict=on,hostfwd=tcp:127.0.0.1:"${PORT:-8443}"-:443 -device virtio-net-pci,netdev=n0,romfile=)
  [ "${NET:-}" = none ] && NETDEV=(-nic none)   # no network card at all
  : > "$D/console.log"
  qemu-system-aarch64 -name "$N" -M virt,acpi=off -accel hvf -cpu host -smp "${SMP:-4}" -m "${MEM:-6144}" -display "$([ -n "${VNC:-}" ] && echo "vnc=unix:$D/vnc.sock" || echo none)" \
    -drive if=pflash,format=raw,readonly=on,file="$QEMU_FW" -drive if=pflash,format=raw,file="$D/vars.fd" \
    -drive if=none,id=boot,format=raw,file="$D/boot.img" -device virtio-blk-pci,drive=boot,bootindex=0 \
    -drive if=none,id=data,format=qcow2,file="$D/data.qcow2" -device virtio-blk-pci,drive=data \
    ${MD[@]+"${MD[@]}"} \
    -chardev socket,id=chrtpm,path="$D/swtpm.sock" -tpmdev emulator,id=tpm0,chardev=chrtpm \
    -device tpm-tis-device,tpmdev=tpm0,ppi=off \
    ${NETDEV[@]+"${NETDEV[@]}"} \
    -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
    -chardev socket,id=con,path="$D/console.sock",server=on,wait=off,logfile="$D/console.log" -serial chardev:con \
    -monitor unix:"$D/monitor.sock",server,nowait -daemonize -pidfile "$D/qemu.pid"
  echo "started $N (console log: $D/console.log)";;
stop) echo system_powerdown | nc -U "$D/monitor.sock" >/dev/null 2>&1 || true;;
kill) [ -f "$D/qemu.pid" ] && kill "$(cat "$D/qemu.pid")" 2>/dev/null || true
      pkill -f "tpmstate dir=$D/tpm" 2>/dev/null || true; sleep 1;;
status) pgrep -F "$D/qemu.pid" >/dev/null 2>&1 && echo running || echo stopped;;
console) exec nc -U "$D/console.sock";;
esac
