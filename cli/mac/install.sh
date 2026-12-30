#!/bin/bash
# Installs the vaultos command and VaultOS.app for this user only. No administrator rights.
# Remove:  rm ~/.local/bin/vaultos  and move ~/Applications/VaultOS.app to the Bin. Your VaultOS data stays.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; cmd="$(dirname "$here")/vaultos"
link="$HOME/.local/bin/vaultos"; app="$HOME/Applications/VaultOS.app"; id=local.vaultos.launcher
if [ -e "$link" ] || [ -L "$link" ]; then
  [ "$(readlink "$link")" = "$cmd" ] || { echo "$link already exists and is not ours; nothing was changed"; exit 1; }
fi
if [ -e "$app" ]; then
  [ "$(/usr/libexec/PlistBuddy -c 'Print CFBundleIdentifier' "$app/Contents/Info.plist" 2>/dev/null)" = "$id" ] ||
    { echo "$app already exists and is not ours; nothing was changed"; exit 1; }
fi
tmp="$(mktemp -d)"; set="$tmp/VaultOS.iconset"
mkdir -p "$set" "$HOME/.local/bin" "$app/Contents/MacOS" "$app/Contents/Resources"
sips -s format png "$here/icon.svg" --out "$tmp/full.png" >/dev/null
for s in 16 32 128 256 512; do
  sips -z $s $s "$tmp/full.png" --out "$set/icon_${s}x$s.png" >/dev/null
  sips -z $((s * 2)) $((s * 2)) "$tmp/full.png" --out "$set/icon_${s}x$s@2x.png" >/dev/null
done
iconutil -c icns "$set" -o "$app/Contents/Resources/VaultOS.icns"
cp "$here/launcher.sh" "$app/Contents/MacOS/VaultOS"; chmod 755 "$app/Contents/MacOS/VaultOS"
printf '%s' "$cmd" > "$app/Contents/Resources/command-path"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>VaultOS</string>
  <key>CFBundleIdentifier</key><string>$id</string>
  <key>CFBundleExecutable</key><string>VaultOS</string>
  <key>CFBundleIconFile</key><string>VaultOS</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.1</string>
  <key>LSUIElement</key><true/>
</dict></plist>
PLIST
ln -sf "$cmd" "$link"
echo "Installed $link and $app"
case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) echo "Add ~/.local/bin to your PATH to type vaultos in a terminal." ;; esac
