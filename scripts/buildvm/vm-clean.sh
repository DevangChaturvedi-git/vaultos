#!/bin/bash
# Runs inside the build VM. Empties the build folders of packages that are completely installed,
# keeping Buildroot's stamp files so nothing is built again, then gives the space back to the Mac.
# Qt's later parts still read files from the folder of qt6base, so Qt's folders lose only object files and precompiled headers.
B=~/vaultos-work/out/build
for d in "$B"/*/; do
  n=$(basename "$d")
  case "$n" in linux-custom*|linux-[0-9]*|llama-cpp*|vaultos-ui*|buildroot-*|toolchain*|skeleton*) continue ;; esac
  [ -f "$d/.vaultos_cleaned" ] && continue
  if [ "${n#host-}" != "$n" ]; then [ -f "$d/.stamp_host_installed" ] || continue
  else [ -f "$d/.stamp_installed" ] && [ -f "$d/.stamp_target_installed" -o -f "$d/.stamp_staging_installed" ] || continue; fi
  case "$n" in *qt6*) find "$d" \( -name '*.o' -o -name '*.gch' \) -delete; touch "$d/.vaultos_cleaned"; continue ;; esac
  find "$d" -mindepth 1 -maxdepth 1 ! -name '.stamp_*' ! -name '.files-list*' ! -name '.br2-*' -exec rm -rf {} +
  touch "$d/.vaultos_cleaned"
done
sudo fstrim /
df -h / | tail -1
