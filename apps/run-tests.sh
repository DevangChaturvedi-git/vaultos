#!/bin/bash
# Runs every app's tests at the same time, with the same software rendering as VaultOS.
# Needs: brew install qtdeclarative
set -uo pipefail
cd "$(dirname "$0")"; mkdir -p build/import/VaultUI
# The real look module. Only the saved settings, which vapp normally provides, are filled in here.
cp ../ui/VaultUI/* build/import/VaultUI/
sed -e 's/Prefs\.dark/true/' -e 's/Prefs\.scale/1/' ../ui/VaultUI/Theme.qml > build/import/VaultUI/Theme.qml
[ "${1:-}" = prepare ] && exit
runner="$(brew --prefix qtdeclarative)/bin/qmltestrunner"
pids=()
for t in */tests/tst_*.qml; do
  QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software "$runner" -silent -import "$PWD/build/import" -input "$t" > "build/$(basename "$t").log" 2>&1 &
  pids+=("$!:$t")
done
bad=0
for p in "${pids[@]}"; do
  wait "${p%%:*}" || { bad=1; echo "FAILED ${p#*:}"; }
  log="build/$(basename "${p#*:}").log"
  grep -E '^(FAIL|XPASS|Totals)|Error|Loc:|Actual|Expected|WARN.*(Main|\.js)' "$log"
done
exit $bad
