#!/bin/bash
# The whole desktop through the virtual screen, keyboard and mouse of a real VM: setup, PIN, login,
# Chat with the real LLM (no network at all), every app, lock and shut down. Pictures and the log go to
# tests/results/desktop/. usage: desktop.sh <variant> <model.gguf> [vm-name]
set -uo pipefail
. "$(dirname "$0")/lib.sh"
N="$1"; GG="$2"; VM="${3:-desk}"; D="$(vmdir "$VM")"; O="$V/tests/results/desktop"; rm -rf "$O"; mkdir -p "$O"
export SCREEN=1 VNC=1 PORT="${PORT:-8445}"
ui() { python3 "$T/uivm.py" "$D/qmp.sock" "$@"; }
shot() { ui shot "$O/$1.png"; }
upto() { for i in $(seq 1 "$2"); do conlog "$VM" | grep -a -q "$1" && return 0; sleep 1; done; return 1; }  # wait for a line on the serial log
# A new PIN and password for every run, kept in the VM's own folder: pictures of a screen must never show a secret used elsewhere.
newsecrets() { (umask 077; python3 -c 'import secrets;print("".join(secrets.choice("0123456789") for _ in range(8)))' > "$D/pin.txt"
  python3 -c 'import secrets;print(secrets.token_urlsafe(15))' > "$D/pw.txt"); }
field() { ui click 960 "$1"; sleep 0.3; }   # secrets go only into a field that was clicked
{
echo "== $(date) variant $N"
stopvm "$VM"; rm -rf "$D"; mkdir -p "$D"; newsecrets; cp "${VARS:-$V/fw/vaultos-vars-aavmf.fd}" "$D/vars.fd"
start "$VM" start "$V/dist/$N/signed/vaultos-disk.img"
check "the system starts" 'upto "vaultos>" 60'; sleep 4; shot 01-setup
conlog "$VM" | grep -a -iE "desktop|vshell|vdesk|cgroup|qt\.|qml|FAULT" | head -20
ui type "000"; sleep 1; shot 01b-first-field-has-focus; ui key ctrl+a; ui key backspace
field 489; ui secret "$D/pin.txt"; field 539; ui secret "$D/pin.txt"; field 599; ui type "admin"; field 649; ui secret "$D/pw.txt"; field 699; ui secret "$D/pw.txt"; shot 02-setup-filled; ui key ret; sleep 2; shot 02b-setup-running
sleep 25; shot 03-after-setup
vt "$VM" keys.vt | grep -aE "recipient|sha256"
REC=$(conlog "$VM" | grep -ao "age1[0-9a-z]\{58\}" | tail -1); check "setup through the screen gave the device a key" '[ -n "$REC" ]'
[ -n "$REC" ] || { conlog "$VM" | tail -30; exit 1; }
M="$V/models/$(basename "$GG" .gguf)-$VM.vmodel"; rm -f "$M"; "$V/bin/vault-tool" encrypt-model "$GG" "$M" "$REC" "$S"
vt "$VM" poweroff.vt >/dev/null; for i in $(seq 1 20); do pgrep -F "$D/qemu.pid" >/dev/null 2>&1 || break; sleep 1; done
check "it switches itself off" '! pgrep -F "$D/qemu.pid" >/dev/null 2>&1'; stopvm "$VM"
start "$VM" start "$V/dist/$N/signed/vaultos-disk.img" "$M"
upto "vaultos>" 60; sleep 3; shot 04-pin
ui type "000000\n"; sleep 5; shot 05-wrong-pin
ui secret "$D/pin.txt"; ui key ret; sleep 2; shot 06-unlocking; sleep 20; shot 07-login
ui type "admin\t"; ui secret "$D/pw.txt"; ui key ret; sleep 4; shot 08-desktop
ui move 960 300 632 1025; ui click 632 1025; sleep 5; shot 09-chat
ui type "In two sentences, what is a TPM?\n"; sleep 2; shot 10-chat-streaming; sleep 14; shot 11-chat-done
x=740; for a in security attacklab activity monitor settings console; do ui click $x 1025; sleep 5; shot "12-$a"; ui key ctrl+q; sleep 1; x=$((x+108)); done
ui key ctrl+alt+l; sleep 2; shot 13-locked; ui secret "$D/pw.txt"; ui key ret; sleep 4; shot 14-unlocked
AT=$(vt "$VM" apptest.vt); echo "$AT" | grep -E "TEST (PASSED|FAILED)|ESCAPED|BROKEN|unknown|result:"
bad() { echo "$AT" | grep -qE "TEST FAILED|^ *ESCAPED|^ *BROKEN|^ *unknown |result:|TIMEOUT"; }
check "all seven hacked apps are blocked" '[ "$(echo "$AT" | grep -c "APP SANDBOX TEST PASSED")" = 7 ] && ! bad'
check "the hacked LLM process is blocked" 'echo "$AT" | grep -q "SANDBOX SELF-TEST PASSED" && ! bad'
check "the hacked gateway is blocked" 'echo "$AT" | grep -q "GATEWAY TEST PASSED" && ! bad'
vt "$VM" poweroff.vt >/dev/null; for i in $(seq 1 20); do pgrep -F "$D/qemu.pid" >/dev/null 2>&1 || break; sleep 1; done; stopvm "$VM"
NET=none start "$VM" start "$V/dist/$N/signed/vaultos-disk.img" "$M"; upto "vaultos>" 60
check "a shutdown with the LLM running is not taken for an attack" 'conlog "$VM" | grep -q "state: LOCKED"'
sleep 3; ui secret "$D/pin.txt"; ui key ret; upto "EXT4-fs.*mounted" 40
check "this start has no network card" 'conlog "$VM" | grep -q "eth0.*no such device" && ! ps -ww -o command= -p "$(cat "$D/qemu.pid")" | grep -q virtio-net'
sleep 5; ui type "admin\t"; ui secret "$D/pw.txt"; ui key ret; sleep 4; ui move 960 300 632 1025; ui click 632 1025; sleep 4
python3 "$T/measure.py" "$D"; shot 15-after-measuring
"$V/scripts/mac/vm.sh" "$VM" stop; for i in $(seq 1 30); do pgrep -F "$D/qemu.pid" >/dev/null 2>&1 || break; sleep 1; done
check "the power button shuts down cleanly" '! pgrep -F "$D/qemu.pid" >/dev/null 2>&1'; stopvm "$VM"
check "the data disk was closed cleanly" '! conlog "$VM" | grep -q "recovery complete"'
} 2>&1 | tee "$O/log.txt"
