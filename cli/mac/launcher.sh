#!/bin/bash
# Started by double-clicking VaultOS.app. Runs the same command as the terminal and shows its errors.
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
cmd="$(cat "$(dirname "$0")/../Resources/command-path")"
if ! out="$("$cmd" 2>&1)"; then
  # The text is passed as an argument, so nothing in it can run as AppleScript.
  osascript -e 'on run a' -e 'display alert "VaultOS did not start" message (item 1 of a) as critical' -e 'end run' -- "${out:-No message from $cmd}" >/dev/null
  exit 1
fi
