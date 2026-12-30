#!/bin/bash
# Makes the two fake data disks of the "rogue" test from the header of the REAL data disk of the VM under test. An attacker
# who had the disk for a moment can do the same: same UUID, same label, the real key token of this device, but his own key.
# usage (Linux, needs cryptsetup, no root): make.sh <first 17 MiB of the raw data disk> <output folder>
#   r1: his keyslot uses another cipher      r2: everything looks right, only the key is his
set -euo pipefail
H=$1; O=$2; mkdir -p "$O"; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
cryptsetup luksUUID "$H" > "$T/uuid"; cryptsetup token export --token-id 0 "$H" > "$T/token"
head -c 32 /dev/urandom > "$T/attacker"
for r in r1 r2; do
  rm -f "$O/$r.raw"; truncate -s 64M "$O/$r.raw"
  X=(); [ $r = r1 ] && X=(--keyslot-cipher aes-cbc-essiv:sha256 --keyslot-key-size 256)
  cryptsetup luksFormat --batch-mode --type luks2 --cipher aes-xts-plain64 --key-size 512 --hash sha256 --pbkdf argon2id \
    --pbkdf-memory 65536 --iter-time 200 --label vaultos-data --uuid "$(cat "$T/uuid")" ${X[@]+"${X[@]}"} --key-file "$T/attacker" "$O/$r.raw"
  cryptsetup token import --token-id 0 --json-file "$T/token" "$O/$r.raw"
  cryptsetup open --test-passphrase --key-file "$T/attacker" "$O/$r.raw"      # it really is the attacker's disk
  xz -T0 -f "$O/$r.raw"; echo "$O/$r.raw.xz"
done
