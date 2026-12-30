#!/bin/bash
# Ten rounds of the sandbox tests of all apps, the LLM and the gateway.   Usage: rounds.sh <base VM> <model.vmodel> [rounds]
# The VM needs a screen: without a desktop the apps have nothing to connect to and the test rightly does not pass.
cd "$(dirname "$0")/../.." || exit 1; . tests/mac/lib.sh; N="${3:-10}"; L=/tmp/rounds; rm -rf $L; mkdir -p $L; ok=0
clone "$1" t1; SCREEN=1 VNC=1 start t1 start x "$2"; vt t1 unlock.vt | grep "state: RUNNING"; sleep 10
for i in $(seq 1 "$N"); do
  vt t1 apptest.vt > $L/$i.txt
  a=$(grep -c "APP SANDBOX TEST PASSED" $L/$i.txt); l=$(grep -c "SANDBOX SELF-TEST PASSED" $L/$i.txt); g=$(grep -c "GATEWAY TEST PASSED" $L/$i.txt)
  n=$(grep -cE '^(vaultos> *)? *blocked ' $L/$i.txt); first=${first:-$n}   # the prompt can stand before the first line
  b=$(grep -cE "TEST FAILED|^ *ESCAPED|^ *BROKEN|^ *unknown |^result:|TIMEOUT" $L/$i.txt)
  echo "round $i: apps $a/7, LLM $l, gateway $g, attempts blocked $n, bad lines $b"
  [ "$a" = 7 ] && [ "$l" = 1 ] && [ "$g" = 1 ] && [ "$b" = 0 ] && [ "$n" -gt 0 ] && [ "$n" = "$first" ] && ok=$((ok+1))
done
stopvm t1; rm -rf "$(vmdir t1)"
[ "$ok" = "$N" ] && echo "PASS: $N of $N rounds of all sandbox tests" || { echo "FAIL: $ok of $N rounds"; exit 1; }
