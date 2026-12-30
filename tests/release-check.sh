#!/bin/bash
# Fails if a release's system program contains development-only or deliberately weakened code.
# Usage: release-check.sh <vault binary>
[ -s "$1" ] || { echo "FAIL: no such file $1"; exit 1; }
for m in "newest record cut off" "UNSAFE"; do
  if grep -a -q "$m" "$1"; then echo "FAIL: '$m' found in $1"; exit 1; fi
done
grep -a -q "vaultos/internal/vinit" "$1" || grep -a -q "LEVEL 2: " "$1" || { echo "FAIL: $1 is not the VaultOS system program"; exit 1; }
echo "PASS: no development or weakened code in $1"
