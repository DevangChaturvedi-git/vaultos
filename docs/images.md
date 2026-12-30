# Building the images

All variants use the same command inside the build machine; signing happens elsewhere.
`VAULTOS_PUBKEYS` is a folder with `release.pub`, `tamper-order.pub`, `model.pub` and, for
development images, `results.pub`. The build refuses the release keys there.

| Image | Command | Code |
|---|---|---|
| Release | `scripts/variant.sh release VAULTOS_WIPE=true` | no tags; `tests/release-check.sh` must pass on `usr/bin/vault` |
| Development | `scripts/variant.sh dev VAULTOS_GOTAGS=dev VAULTOS_PUBKEYS=$PWD/keys/dev VAULTOS_WIPE=true VAULTOS_VERSION=0.2.0-dev VAULTOS_VERSION_CODE=1` | network API starts on, `audit-attack` |
| Newer dev release (attack 12, updates) | as development, with `VAULTOS_VERSION_CODE=2` | |
| Broken dev release (attack 13) | as development, with `VAULTOS_VERSION_CODE=3 VAULTOS_FAILBOOT=true` | fails its own start check, so the old version comes back |
| Weakened test image | `scripts/variant.sh weak VAULTOS_GOTAGS=dev,unsafeweak VAULTOS_WEAK=1 VAULTOS_VERSION_CODE=0 VAULTOS_VERSION=UNSAFE-weakened VAULTOS_PUBKEYS=<its own keys> VAULTOS_WIPE=true` | no dm-verity, no TPM or PIN binding, no process sandbox rules, no limits, no signature checks |

Then, on the computer with the matching private keys:
`VAULTOS_SECRETS=<secrets folder> scripts/mac/release.sh dist/<name>`. It signs both kernels, approves the
release for the TPM and writes `dist/<name>/signed/` with the disk image and `update.bundle`. For attack 13,
rename that variant's bundle to `update-broken.bundle`.

Firmware with your own Secure Boot certificates: `scripts/firmware.sh <certificates> <output>`. By hand, from the empty template:
`virt-fw-vars --input AAVMF_VARS.fd --output vars.fd --set-pk <guid> PK.crt --add-kek <guid> KEK.crt --add-db <guid> db.crt --secure-boot`.
For the weakened image also leave Secure Boot off (use the empty template), so a changed kernel starts.

Changing only our own code or the variant rebuilds in minutes: Buildroot keeps every finished package. After a
change in `ui/` or `apps/` run `make -C <buildroot> O=<out> vaultos-ui-rebuild` first, or delete
`out/build/vaultos-ui-local`.

## Two builds: the same bytes?

`BR2_REPRODUCIBLE` and `BUILD_EPOCH` remove build times, builder names and counters. Two builds can be compared only if they
use the same commit, the same Go package (Ubuntu's `golang-1.26-go`) and the **same folders**: `/home/vb/vault-os` for the
project and `/home/vb/vaultos-work` for the build. Turning `BR2_REPRODUCIBLE` on needs one clean build (delete `out/`).
Compare `SHA256SUMS` of the unsigned parts. Signed files always differ, because every signature is new.
