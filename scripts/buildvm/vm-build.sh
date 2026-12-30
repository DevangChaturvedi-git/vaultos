#!/bin/bash
# Runs inside the build VM. Starts (or resumes) the Buildroot build detached, logging to ~/build.log.
# usage: vm-build.sh [variant name] [VAR=value ...]   (see docs/images.md; without a name: a plain build)
# Buildroot resumes from its stamp files; downloads stay in ~/vaultos-work/dl.
set -u
cd ~
if pgrep -f '^/bin/bash [^ ]*/scripts/build[.]sh$' >/dev/null; then echo "build already running"; exit 0; fi
export VAULTOS_WORK=~/vaultos-work PATH=/usr/lib/go-1.26/bin:$PATH
( cd ~/vault-os && [ -d third_party/go-tpm ] || bash scripts/fetch-third-party.sh ) >> ~/build.log 2>&1
if [ $# -gt 0 ]; then set -- "$HOME/vault-os/scripts/variant.sh" "$@"; else set -- "$HOME/vault-os/scripts/build.sh"; fi
setsid nohup bash -c 'echo "=== build start $(date -u +%FT%TZ) $*"; time "$@"; echo "=== build exit $? $(date -u +%FT%TZ)"' build "$@" >> ~/build.log 2>&1 < /dev/null &
echo "started, log ~/build.log"
