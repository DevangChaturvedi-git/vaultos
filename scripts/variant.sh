#!/bin/bash
# Build one image variant into dist/<name>.  Usage: scripts/variant.sh <name> [VAR=value ...]
#   VAULTOS_VERSION_CODE, VAULTOS_VERSION, VAULTOS_WIPE (true|false), VAULTOS_FAILBOOT (true|false)
set -euo pipefail
R="$(cd "$(dirname "$0")/.." && pwd)"; N="$1"; shift
for kv in "$@"; do export "$kv"; done
VAULTOS_WORK=${VAULTOS_WORK:-$R/../vaultos-work} "$R/scripts/build.sh"
rm -rf "$R/dist/$N"; mkdir -p "$R/dist/$N"
mv "$R/dist/Image-a" "$R/dist/Image-b" "$R/dist/root.img" "$R/dist/release.json" "$R/dist/SHA256SUMS" "$R/dist/$N/"
echo "variant $N ready in dist/$N"
