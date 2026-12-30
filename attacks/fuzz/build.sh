#!/bin/bash
# Builds the fuzz tests as Linux ARM64 programs without changing services/.
# Usage: attacks/fuzz/build.sh <empty output folder>
# Without "minimizetime 1x" the vmodel target spends its whole run shrinking one input.
# gateway.fuzz holds three targets: FuzzGateway, FuzzLLMReply and FuzzLogin.
# Then, in a throwaway Linux container: ./vmodel.fuzz -test.fuzz FuzzModelContainer -test.fuzztime 60s -test.fuzzminimizetime 1x -test.fuzzcachedir /tmp/cache
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; mkdir -p "$1"; out="$(cd "$1" && pwd)"; cd "$here/../../services"
python3 - "$PWD/internal" "$here" > "$out/overlay.json" <<'PY'
import json, sys
src, here = sys.argv[1:]
r = {f"{src}/{p}/bfuzz_test.go": f"{here}/{p}_fuzz.go.txt" for p in ("gateway", "update", "vault", "vmodel")}
r |= {f"{src}/gateway/b{p}_test.go": f"{here}/{p}_fuzz.go.txt" for p in ("stream", "login")}
print(json.dumps({"Replace": r}))
PY
for p in gateway update vault vmodel; do
  GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -fuzz=Fuzz -overlay "$out/overlay.json" -o "$out/$p.fuzz" "./internal/$p"
done
echo "built in $out"
