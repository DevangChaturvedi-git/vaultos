#!/bin/bash
# Builds the review proofs as Linux ARM64 test programs without changing services/.
# Usage: attacks/review/build.sh <empty output folder>
# Then run each one on Linux: ./gateway.test -test.v -test.run Poc
# A proof PASSES while the weakness exists and says "NOT REPRODUCED" once it is fixed.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; mkdir -p "$1"; out="$(cd "$1" && pwd)"; cd "$here/../../services"
python3 - "$PWD/internal" "$here" > "$out/overlay.json" <<'PY'
import json, sys
src, here = sys.argv[1:]
print(json.dumps({"Replace": {f"{src}/{p}/poc_test.go": f"{here}/{p}_poc.go.txt" for p in ("gateway", "audit", "vmodel", "tpmkeys")}}))
PY
for p in gateway audit vmodel tpmkeys; do
  GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -overlay "$out/overlay.json" -o "$out/$p.test" "./internal/$p"
done
echo "built in $out"
