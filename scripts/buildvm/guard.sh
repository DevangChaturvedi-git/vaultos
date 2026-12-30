#!/bin/bash
# Runs on the Mac while a build is going: cleans the VM every 5 minutes and pauses the whole VM
# if the Mac has less than 6 GB free, so a build can never fill the owner's disk.
H="$(cd "$(dirname "$0")" && pwd)"; P=""
while pgrep -f vaultos-buildvm >/dev/null; do
  F=$(df -g / | awk 'NR==2{print $4}')
  if [ "$F" -lt 6 ] && [ -z "$P" ]; then pkill -STOP -f "qemu-system-aarch64 -name vaultos-buildvm"; P=1; echo "$(date) PAUSED: $F GB free"
  elif [ "$F" -ge 9 ] && [ -n "$P" ]; then pkill -CONT -f "qemu-system-aarch64 -name vaultos-buildvm"; P=""; echo "$(date) resumed: $F GB free"; fi
  [ -z "$P" ] && echo "$(date) free $F GB; VM $(bash "$H/bvm.sh" ssh 'bash ~/vault-os/scripts/buildvm/vm-clean.sh' 2>&1 | tail -1)"
  sleep 300
done
