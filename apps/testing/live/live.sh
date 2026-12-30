#!/bin/bash
# Runs every app against the real gateway and control socket code in a throwaway Linux ARM64 container.
# live.sh          run the tests
# live.sh preview  open the apps in a window on this Mac, for up to 60 minutes (this is not VaultOS)
# Needs Docker, Go and qtdeclarative. services/ is not changed.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; root="$(cd "$here/../../.." && pwd)"; out="$(mktemp -d)"; name="vaultos-b-live-$$"
lasts=100s; [ "${1:-}" = preview ] && lasts=60m
"$root/apps/run-tests.sh" prepare
cd "$root/services"
python3 - "$PWD/internal" "$here" > "$out/overlay.json" <<'PY'
import json, sys
src, here = sys.argv[1:]
print(json.dumps({"Replace": {f"{src}/{p}/live_test.go": f"{here}/{p}_live.go.txt" for p in ("gateway", "vinit")}}))
PY
for p in gateway vinit; do GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -overlay "$out/overlay.json" -o "$out/$p.test" "./internal/$p"; done
docker create --rm --name "$name" -e LIVE_FOR="$lasts" --memory 768m --cpus 1 -p 127.0.0.1:18080:8080 python:3.12-slim \
  sh -c '/vinit.test -test.timeout 70m -test.run TestServeControlSocket & sleep 1; exec /gateway.test -test.timeout 70m -test.run TestServeForApps' > /dev/null
trap 'docker stop -t 1 "$name" > /dev/null' EXIT   # only the container made above; --rm then removes it
for p in gateway vinit; do docker cp -q "$out/$p.test" "$name:/$p.test"; done
docker start "$name" > /dev/null
for _ in $(seq 50); do curl -s -m 1 -o /dev/null http://127.0.0.1:18080/api/health && break; sleep 0.3; done
if [ "${1:-}" = preview ]; then
  QT_QUICK_BACKEND=software "$(brew --prefix qtdeclarative)/bin/qml" -I "$root/apps/build/import" "$here/preview.qml"
  exit
fi
QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software "$(brew --prefix qtdeclarative)/bin/qmltestrunner" -import "$root/apps/build/import" -input "$here/tst_live.qml"
