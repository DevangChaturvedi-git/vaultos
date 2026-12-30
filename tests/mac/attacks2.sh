#!/bin/bash
# More stage 9 tests (power cut, fake partition, level-3 wipe + recovery, A/B update + rollback).
# rogue needs tests/rogue/r1.raw.xz and r2.raw.xz, made by tests/rogue/make.sh from the header of <base-vm>'s own data disk.
# Usage: attacks2.sh <base-vm> <variant> <model.vmodel> <gguf> test...
set -uo pipefail
. "$(dirname "$0")/lib.sh"
B="$1"; N="$2"; M="$3"; GG="$4"; R="$V/tests/results"; mkdir -p "$R"
DISK="$V/dist/$N/signed/vaultos-disk.img"
unlockvm() { vt "$1" unlock.vt | grep -E "state:|error:"; }
run() { local name="$1"; shift; echo "=== $name $(date +%T)"; "$@" > "$R/attack-$name.txt" 2>&1; grep -E "^(PASS|FAIL)" "$R/attack-$name.txt"; }
adm() { login "$1" admin "$TS/admin-password.txt" >/dev/null; ready "$1"; }

t_powercut() {   # survives reboots and a sudden power cut in the middle of an answer
  clone "$B" p1; start p1 start "$DISK" "$M"; unlockvm p1; J="$(vmdir p1)/jar"; adm "$J"
  chat "$J" "Count from 1 to 200, separated by commas." > /dev/null & sleep 2
  kill -9 "$(cat "$(vmdir p1)/qemu.pid")"; wait; echo "power cut during an answer"
  start p1 start x "$M"; out=$(unlockvm p1); echo "$out"
  check "unlocks after the power cut" 'echo "$out" | grep -q "state: RUNNING"'
  J="$(vmdir p1)/jar2"; adm "$J"; out=$(chat "$J" "What is the capital of France? One word."); echo "$out"
  check "answers after the power cut" 'echo "$out" | grep -qi paris'
  a=$(api "$J" GET /api/admin/audit); echo "$a" | grep -o '"chain":{[^}]*}'
  check "audit chain intact after the power cut" 'echo "$a" | grep -q "\"chain\":{[^}]*\"ok\":true"'
  vt p1 reboot-unlock.vt | grep -E "state:|error"; J="$(vmdir p1)/jar3"; adm "$J"
  out=$(chat "$J" "Say hello."); echo "$out"
  check "answers after a normal reboot" 'echo "$out" | grep -q "tokens/s"'
  stopvm p1; }

t_rogue() {      # a fake encrypted partition cannot make the device release or use the key
  for r in r1 r2; do
    clone "$B" "$r" ; xz -d -c "$V/tests/rogue/$r.raw.xz" > /tmp/$r.raw
    qemu-img convert -f raw -O qcow2 /tmp/$r.raw "$(vmdir "$r")/data.qcow2"; rm -f /tmp/$r.raw
    start "$r" start "$DISK" "$M"; out=$(vt "$r" unlock.vt); sleep 10; echo "--- $r"; echo "$out" | grep -E "state:|error"
    conlog "$r" | grep -aE "LEVEL 2" | head -2
    check "$r: device never became RUNNING on the fake volume" '! echo "$out" | grep -q "state: RUNNING"'
    stopvm "$r"
  done
  check "r1 (same UUID + copied key token, wrong cipher): header rejected before the TPM was asked" 'conlog r1 | grep -aq "data volume header is not ours"'
  check "r2 (same UUID + copied key token, attacker passphrase): key did not open it, lockdown" 'conlog r2 | grep -aq "not our volume"'; }

t_wipe() {       # level 3: a signed wipe order destroys the keys; the offline recovery copy still works
  clone "$B" w1; cp "$(vmdir "$B")/data.qcow2" /tmp/predata.qcow2
  start w1 start "$DISK" "$M"; unlockvm w1; J="$(vmdir w1)/jar"; adm "$J"
  ch=$(api "$J" POST /api/admin/wipe/challenge | sed 's/^[0-9]* //'); echo "$ch"
  n=$(echo "$ch" | python3 -c 'import json,sys;print(json.load(sys.stdin)["nonce"])'); rc=$(echo "$ch" | python3 -c 'import json,sys;print(json.load(sys.stdin)["recipient"])')
  sig=$("$V/bin/vault-tool" sign-wipe "$S" "$rc" "$n")
  out=$(api "$J" POST /api/admin/wipe/order "{\"nonce\":\"$n\",\"signature\":\"$sig\"}"); echo "$out"; sleep 3
  conlog w1 | grep -aE "LEVEL 3" | head -2
  check "signed wipe order accepted and keys destroyed" 'echo "$out" | grep -q "keys destroyed"'
  out=$(VT_TIMEOUT=15 api "$J" POST /api/admin/wipe/order "{\"nonce\":\"$n\",\"signature\":\"$sig\"}"); echo "replay: ${out:-no answer, the gateway is gone}"
  check "sending the same order again does nothing" '! echo "$out" | grep -q "^200"'
  vt w1 reboot-unlock.vt > /tmp/w1.txt; grep -E "state:|error" /tmp/w1.txt
  check "after the wipe the device is WIPED and cannot unlock" 'grep -q "state: WIPED" /tmp/w1.txt && ! grep -q "state: RUNNING" /tmp/w1.txt'
  stopvm w1
  # a copy of the data disk taken before the wipe, on the same (wiped) TPM, is useless too
  # w2 = the machine as it was before the wipe (UEFI variables and disk copy) but with the wiped TPM
  clone w1 w2; cp /tmp/predata.qcow2 "$(vmdir w2)/data.qcow2"; cp "$(vmdir "$B")/vars.fd" "$(vmdir w2)/vars.fd"; start w2 start x "$M"; out=$(vt w2 unlock.vt); sleep 8; echo "$out" | grep -E "state:|error"
  conlog w2 | grep -aE "LEVEL 2" | head -2
  check "pre-wipe disk copy on the wiped TPM does not unlock" '! echo "$out" | grep -q "state: RUNNING"'
  check "the TPM itself refused the old sealed key (storage seed replaced)" 'conlog w2 | grep -aqE "TPM refused the key.*(INTEGRITY|integrity)"'
  stopvm w2; rm -f /tmp/predata.qcow2
  # recovery with the owner's offline key
  out=$("$V/bin/vault-tool" verify-model "$M" "$S"); echo "$out"
  want=$(shasum -a 256 "$GG" | cut -d' ' -f1)
  check "offline recovery copy decrypts to the original model" 'echo "$out" | grep -q "$want"'
  # The wipe also replaced the TPM's counters; the new anti-rollback counter starts above the old
  # value, so re-provisioning uses the next release (version code 2), as the recovery guide says.
  cp "$V/dist/newer/signed/vaultos-disk.img" "$(vmdir w1)/boot.img"
  start w1 start x; vt w1 setup.vt | grep -E "setup complete|error|state:"
  REC=$(conlog w1 | grep -ao "age1[0-9a-z]\{58\}" | tail -1); M2=/tmp/w1-new.vmodel; rm -f $M2
  "$V/bin/vault-tool" rewrap "$M" "$M2" "$REC" "$S"; stopvm w1
  start w1 start x "$M2"; out=$(unlockvm w1); echo "$out"; vt w1 netapi.vt >/dev/null   # off by default on a new device
  J="$(vmdir w1)/jar2"; adm "$J"
  out=$(chat "$J" "What is 2 plus 2? Answer with the number only."); echo "$out"
  check "re-provisioned device runs the restored model" 'echo "$out" | grep -q "tokens/s"'
  stopvm w1; rm -f $M2; }

t_update() {     # signed A/B update; a failing update returns to the last working release; no downgrade
  clone "$B" u1; start u1 start "$DISK" "$M"; unlockvm u1; J="$(vmdir u1)/jar"; adm "$J"
  out=$(api "$J" POST /api/admin/update "@$V/dist/newer/signed/update.bundle"); echo "install v2: $out"
  check "the newer release bundle accepted" 'echo "$out" | grep -q "\"slot\":\"b\""'
  sleep 20; out=$(vt u1 unlock.vt); echo "$out" | grep -E "state:|error"; J="$(vmdir u1)/jar2"; adm "$J"
  st=$(api "$J" GET /api/admin/status); echo "$st" | grep -oE '"(version|slot|ident)":"[^"]*"'
  check "now running release 0.2.1 from slot b" 'echo "$st" | grep -q "\"version\":\"0.2.1\"" && echo "$st" | grep -q "\"slot\":\"b\""'
  out=$(api "$J" POST /api/admin/update "@$V/dist/$N/signed/update.bundle"); echo "install v1 over v2: $out"
  check "the older release's bundle is refused" 'echo "$out" | grep -q "not newer"'
  cp "$V/dist/newer/signed/update.bundle" /tmp/bad.bundle; printf 'X' | dd of=/tmp/bad.bundle bs=1 seek=300 count=1 conv=notrunc 2>/dev/null
  out=$(api "$J" POST /api/admin/update "@/tmp/bad.bundle"); echo "tampered bundle: $out"; rm -f /tmp/bad.bundle
  check "bundle with one changed byte refused" 'echo "$out" | grep -qE "signature|not match|error"'
  out=$(api "$J" POST /api/admin/update "@$V/dist/broken/signed/update.bundle"); echo "install v3 (fails to start): $out"
  sleep 60; conlog u1 | grep -aE "trial boot|returning|BdsDxe: starting" | tail -5
  out=$(vt u1 unlock.vt); echo "$out" | grep -E "state:|error"; J="$(vmdir u1)/jar3"; adm "$J"
  st=$(api "$J" GET /api/admin/status); echo "$st" | grep -oE '"(version|slot)":"[^"]*"'
  check "after the failed update the device is back on release 0.2.1 (slot b)" 'echo "$st" | grep -q "\"version\":\"0.2.1\"" && echo "$st" | grep -q "\"slot\":\"b\""'
  stopvm u1; }

t_extract() {    # many templated questions (typical distillation) are detected, slowed and reported
  clone "$B" x1; start x1 start "$DISK" "$M"; unlockvm x1; A="$(vmdir x1)/admin"; U="$(vmdir x1)/user"; adm "$A"
  api "$A" POST /api/admin/users "{\"name\":\"bob\",\"password\":\"$(head -1 "$TS/user-password.txt")\",\"role\":\"user\"}" >/dev/null
  login "$U" bob "$TS/user-password.txt"
  t0=$(date +%s)
  for i in $(seq 1 24); do
    c=$(curl -sk -o /dev/null -w "%{http_code}" -b "$U" -H "Content-Type: application/json" -H "X-VaultOS: 1" \
      --data-binary "{\"messages\":[{\"role\":\"user\",\"content\":\"Give the French for sentence $i of the list.\"}],\"max_tokens\":1}" https://127.0.0.1:${PORT:-8443}/api/chat)
    echo "request $i -> $c at +$(( $(date +%s) - t0 ))s"; done
  al=$(api "$A" GET /api/admin/alerts); echo "$al"
  check "templated questions raised an extraction alert" 'echo "$al" | grep -q "follow one template"'
  check "the alert is in the audit log" 'api "$A" GET /api/admin/audit | grep -q "possible model extraction"'
  stopvm x1; }

for t in "${@:5}"; do run "$t" "t_$t"; done
