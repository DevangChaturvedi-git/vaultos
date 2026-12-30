# Shared helpers for the Mac-side VaultOS tests. Source this file.
V="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"; S="${VAULTOS_SECRETS:-$HOME/Desktop/vault-os-secrets}"; T="$V/tests/mac"
# PIN and passwords of the throwaway test VMs: made here, never the owner's, never in Git.
TS="$V/vm/test-secrets"
[ -f "$TS/user-password.txt" ] || (umask 077; mkdir -p "$TS"; for f in admin-password user-password; do python3 -c 'import secrets;print(secrets.token_urlsafe(15))' > "$TS/$f.txt"; done
  python3 -c 'import secrets;print("%08d" % secrets.randbelow(10**8))' > "$TS/test-pin.txt")
vmdir() { echo "$V/vm/$1"; }
vt() { python3 "$T/vtest.py" console "$(vmdir "$1")" "$T/$2" 2>&1 | tr -d '\r' | sed 's/\x1b\[[0-9;=]*[a-zA-Z]//g'; }
start() { "$V/scripts/mac/vm.sh" "$@"; sleep 5; }          # start <vm> start <disk> [model]
stopvm() { "$V/scripts/mac/vm.sh" "$1" kill; }
api() { python3 "$T/vtest.py" api "${PORT:-8443}" "$@"; }   # api <jar> METHOD path [body]
login() { python3 "$T/vtest.py" login "${PORT:-8443}" "$1" "$2" "$3"; }
chat() { python3 "$T/vtest.py" chat "${PORT:-8443}" "$1" "$2"; }
ready() { # wait until the model answers (max ~3 min)
  for i in $(seq 1 60); do chat "$1" "Say OK." >/dev/null 2>&1 && return 0; sleep 3; done; return 1; }
clone() { # clone <from> <to> [notpm]: a throwaway copy of a VM (same disks; same TPM unless notpm)
  rm -rf "$(vmdir "$2")"; mkdir -p "$(vmdir "$2")"
  for f in boot.img data.qcow2 vars.fd; do cp "$(vmdir "$1")/$f" "$(vmdir "$2")/"; done
  [ -n "${DISK:-}" ] && [ -f "$DISK" ] && cp "$DISK" "$(vmdir "$2")/boot.img"   # run the variant under test
  [ "${3:-}" = notpm ] || cp -R "$(vmdir "$1")/tpm" "$(vmdir "$2")/"; }
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; }
# Checks run without pipefail: "grep -q" closing a pipe early must not count as a failure.
check() { if ( set +o pipefail; eval "$2" ); then pass "$1"; else fail "$1"; fi; }
conlog() { tr -d '\r' < "$(vmdir "$1")/console.log" | sed 's/\x1b\[[0-9;=]*[a-zA-Z]//g'; }
