#!/bin/bash
# Installs the x86-64 VaultOS on a whole disk of a PC. EVERYTHING ON THAT DISK IS ERASED.
# Run it as root from a Linux live system (for example an Ubuntu USB stick), never on a system you want to keep.
#   install-pc.sh                                   list the disks
#   install-pc.sh <disk> <vaultos-disk.img> [model.vmodel]
# The model is encrypted to one device, so on a new PC install without it first, run the setup, read the device
# key with `keys`, encrypt the model, and then run:   install-pc.sh --model <disk> <model.vmodel>
# Tested only on virtual disks.
set -euo pipefail
. "$(cd "$(dirname "$0")/.." && pwd)/config/vaultos.conf"
MODEL_MIB=${MODEL_MIB:-4096}
die() { echo "$*" >&2; exit 1; }
show() { lsblk -d -o NAME,SIZE,MODEL,SERIAL,TRAN -e 1,7,11 2>/dev/null; }
part() { case "$1" in *[0-9]) echo "$1p$2" ;; *) echo "$1$2" ;; esac; }
if [ $# = 0 ]; then echo "Disks in this computer:"; show; echo "usage: $0 <disk> <vaultos-disk.img> [model.vmodel]"; exit 0; fi
[ "$(id -u)" = 0 ] || die "run this as root"
for t in sfdisk lsblk blockdev partprobe; do command -v $t >/dev/null || die "$t is missing"; done

write_model() { # <disk> <file>
  local p; p=$(part "$1" 4)
  [ "$(lsblk -dno PARTLABEL "$p")" = vaultos-model ] || die "$p is not a VaultOS model partition"
  [ "$(head -c 8 "$2")" = VAULTMDL ] || die "$2 is not an encrypted VaultOS model"
  [ "$(stat -c %s "$2")" -le "$(blockdev --getsize64 "$p")" ] || die "the model does not fit in $p"
  dd if="$2" of="$p" bs=4M conv=fsync status=none
  cmp -n "$(stat -c %s "$2")" "$2" "$p" || die "reading the model back gave other data"
  echo "Model written to $p and compared."
}
if [ "$1" = --model ]; then write_model "$2" "$3"; exit 0; fi

D=$(readlink -f "$1"); IMG=$2; MODEL=${3:-}
[ -b "$D" ] || die "$D is not a disk"
[ "$(lsblk -dno TYPE "$D")" = disk ] || [ "${ALLOW_LOOP:-}" = 1 ] || die "$D is not a whole disk"
[ -z "$(lsblk -nro MOUNTPOINT "$D" | tr -d '\n ')" ] || die "$D is in use (something on it is mounted). Nothing was changed."
[ -f "$IMG" ] || die "$IMG not found"
SECT=$(sfdisk -d "$IMG" | awk -F'[=, ]+' '/start=/{for(i=1;i<=NF;i++) if($i=="start") printf "%s ", $(i+1)}')
[ "$(echo $SECT | wc -w)" -eq 3 ] || die "$IMG is not a VaultOS disk image"
NEED=$(( 66 + 2 * ROOT_MIB + MODEL_MIB + 1024 ))
[ "$(( $(blockdev --getsize64 "$D") >> 20 ))" -ge "$NEED" ] || die "$D is too small: $NEED MiB are needed"

echo; echo "This disk will be ERASED completely:"; lsblk -o NAME,SIZE,MODEL,SERIAL,FSTYPE,LABEL "$D"; echo
WANT="ERASE $D"
read -r -p "Type exactly '$WANT' to continue: " A
[ "$A" = "$WANT" ] || die "Not confirmed. Nothing was changed."

wipefs -aq "$D"
sfdisk -q "$D" <<LAYOUT
label: gpt
start=1MiB, size=64MiB, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, uuid=$ESP_PARTUUID, name=ESP
size=${ROOT_MIB}MiB, type=B921B045-1DF0-41C3-AF44-4C6F280D3FAE, uuid=$ROOTA_PARTUUID, name=root-a
size=${ROOT_MIB}MiB, type=B921B045-1DF0-41C3-AF44-4C6F280D3FAE, uuid=$ROOTB_PARTUUID, name=root-b
size=${MODEL_MIB}MiB, name=vaultos-model
name=vaultos-data
LAYOUT
partprobe "$D"; udevadm settle 2>/dev/null || sleep 2

n=0
for start in $SECT; do   # copy the three system partitions and read each one back
  n=$((n + 1)); P=$(part "$D" $n); SIZE=$(( n == 1 ? 64 << 20 : ROOT_MIB << 20 ))
  dd if="$IMG" of="$P" bs=1M iflag=skip_bytes,count_bytes skip=$((start * 512)) count=$SIZE conv=fsync status=none
  cmp -n $SIZE -i $((start * 512)):0 "$IMG" "$P" || die "reading $P back gave other data"
done
wipefs -aq "$(part "$D" 5)"
[ -z "$MODEL" ] || write_model "$D" "$MODEL"
echo
echo "VaultOS is on $D. Before the first start, in the PC's firmware setup:"
echo "  1. turn on the TPM 2.0 and the IOMMU;"
echo "  2. put Secure Boot in setup mode and enrol PK.crt, KEK.crt and db.crt;"
echo "  3. set a firmware password and start only from this disk."
