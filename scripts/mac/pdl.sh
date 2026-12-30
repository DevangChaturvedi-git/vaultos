#!/bin/bash
# Parallel ranged download with resume and SHA-256 check (this Mac's link is throttled per connection).
# Usage: pdl.sh <url> <output> <sha256> [parts]
set -euo pipefail
U="$1"; OUT="$2"; SUM="$3"; N="${4:-12}"
[ -f "$OUT" ] && [ "$(shasum -a 256 "$OUT" | cut -d' ' -f1)" = "$SUM" ] && { echo "already ok: $OUT"; exit 0; }
H=(); [ -n "${PDL_HEADER:-}" ] && H=(-H "$PDL_HEADER")
S=$(curl -sIL ${H[@]+"${H[@]}"} "$U" | grep -i '^content-length' | tail -1 | tr -dc 0-9)
P="$OUT.parts"; mkdir -p "$P"; C=$(( (S + N - 1) / N ))
for i in $(seq 0 $((N-1))); do
  a=$((i*C)); b=$((a+C-1)); [ $b -ge $S ] && b=$((S-1)); f="$P/$(printf %03d $i)"; want=$((b-a+1))
  ( while :; do have=$( [ -f "$f" ] && stat -f %z "$f" || echo 0 ); [ "$have" -ge "$want" ] && break
      curl -sfL ${H[@]+"${H[@]}"} --retry 20 --retry-delay 3 -r $((a+have))-$b "$U" >> "$f" || sleep 3; done ) &
done
wait
cat "$P"/* > "$OUT.tmp"
got=$(shasum -a 256 "$OUT.tmp" | cut -d' ' -f1)
[ "$got" = "$SUM" ] || { echo "SHA-256 mismatch for $OUT: $got"; exit 1; }
mv "$OUT.tmp" "$OUT"; rm -rf "$P"; echo "ok: $OUT"
