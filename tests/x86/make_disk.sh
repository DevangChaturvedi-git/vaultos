#!/bin/bash
# Makes the emulated PC's disk with the real installer. Needs Linux, root and a loop device; run it in the build VM.
# usage: make_disk.sh <vaultos-disk.img> <new disk file>
set -euo pipefail
here="$(cd "$(dirname "$0")/../.." && pwd)"; rm -f "$2"
truncate -s 4G "$2"; L=$(losetup -fP --show "$2"); trap 'losetup -d "$L"' EXIT
echo "ERASE $L" | ALLOW_LOOP=1 MODEL_MIB=1536 bash "$here/scripts/install-pc.sh" "$L" "$1"
