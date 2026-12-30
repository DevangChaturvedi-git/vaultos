#!/bin/bash
# Makes a provisioned test VM on the text console, with the network API on, as the starting point of the attack tests.
# usage: base.sh <vm-name> <variant> <model.gguf>     result: vm/<name>/ and models/<gguf>-<name>.vmodel
set -uo pipefail
. "$(dirname "$0")/lib.sh"
N="$1"; D="$(vmdir "$N")"; DISK="$V/dist/$2/signed/vaultos-disk.img"; M="$V/models/$(basename "$3" .gguf)-$N.vmodel"
off() { vt "$N" poweroff.vt >/dev/null; for i in $(seq 1 30); do pgrep -F "$D/qemu.pid" >/dev/null 2>&1 || break; sleep 1; done; stopvm "$N"; }
stopvm "$N"; rm -rf "$D"; mkdir -p "$D"; cp "${VARS:-$V/fw/vaultos-vars-aavmf.fd}" "$D/vars.fd"
start "$N" start "$DISK"; vt "$N" setup.vt | grep -E "setup complete|error"
REC=$(conlog "$N" | grep -ao "age1[0-9a-z]\{58\}" | tail -1); [ -n "$REC" ] || { fail "setup"; exit 1; }
rm -f "$M"; "$V/bin/vault-tool" encrypt-model "$3" "$M" "$REC" "$S"; off
start "$N" start x "$M"; out=$(vt "$N" unlock.vt); check "$N unlocks" 'echo "$out" | grep -q "state: RUNNING"'
vt "$N" netapi.vt | grep -i "network"; J="$D/jar"
login "$J" admin "$TS/admin-password.txt"; ready "$J"
out=$(chat "$J" "What is 17 times 23? Answer with the number only."); echo "$out"
check "$N answers over TLS" 'echo "$out" | grep -q "tokens/s"'; rm -f "$J"; off
