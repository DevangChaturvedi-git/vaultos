#!/bin/bash
# Fetches the Go dependencies into third_party/ at the exact commits in third_party/LOCK.txt
# (downloaded sources are not stored in Git). Each checkout is verified against the pinned commit.
set -euo pipefail
cd "$(dirname "$0")/../third_party"
# bash 3.2 (macOS) has no associative arrays, so map with case.
dir_of() { case "$1" in
  github.com/google/go-tpm) echo go-tpm;; golang.org/x/*) echo "${1#golang.org/x/}";;
  filippo.io/*) echo "${1#filippo.io/}";; github.com/elastic/go-seccomp-bpf) echo go-seccomp-bpf;;
  github.com/google/nftables) echo nftables;; github.com/mdlayher/*) echo "${1#github.com/mdlayher/}";;
  github.com/josharian/native) echo native;; *) echo "unknown module $1" >&2; return 1;; esac; }
url_of() { case "$1" in
  golang.org/x/*) echo "https://github.com/golang/${1#golang.org/x/}";;
  filippo.io/*) echo "https://github.com/FiloSottile/${1#filippo.io/}";; *) echo "https://$1";; esac; }
grep -v '^#' LOCK.txt | while read -r mod tag commit; do
  [ -n "${mod:-}" ] || continue
  dir=$(dir_of "$mod"); url=$(url_of "$mod")
  if [ -d "$dir/.git" ] || [ -f "$dir/go.mod" ]; then
    got=$(git -C "$dir" rev-parse HEAD 2>/dev/null || echo present); [ "$got" = "$commit" ] && { echo "ok   $mod"; continue; }
  fi
  rm -rf "$dir"; git clone -q --depth 1 -b "$tag" "$url" "$dir"
  got=$(git -C "$dir" rev-parse HEAD); [ "$got" = "$commit" ] || { echo "COMMIT MISMATCH for $mod: $got"; exit 1; }
  echo "got  $mod $tag $commit"
done
