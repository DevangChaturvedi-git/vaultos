# The `vaultos` command

Needs macOS on Apple silicon, Python 3.9+, and `brew install qemu swtpm mtools`.

Put these files in `~/.vaultos/image/`: `disk.img`, `code.fd` (firmware), `vars.fd` (firmware variables with the
keys enrolled) and `model.vmodel` (the encrypted model). Then:

- Install the command and the app icon for your user only: `cli/mac/install.sh`. The app is in `~/Applications`.
- Remove: `rm ~/.local/bin/vaultos`, and move `~/Applications/VaultOS.app` to the Bin. Your VaultOS data stays in `~/.vaultos/main`.
- Test: `python3 -m unittest discover cli/tests`

**Full screen:** start `vaultos`, choose View > Zoom To Fit in the menu at the top of the Mac screen, then press Command+F. Command+F
also leaves it. `vaultos --fullscreen` alone shows the picture small with black around it, because QEMU does not enlarge it by itself.
VaultOS takes the shape of the Mac's main screen when it starts, so start it again after changing the screen.

`vaultos --no-network` starts VaultOS without any network card, to show that the LLM needs none.

`VAULTOS_DEV_PORT=8443 vaultos` also forwards the network API to 127.0.0.1, for app development only.

Attacks run on copies in `~/.vaultos/copies`. The main VM must be shut down first, and its files are compared by
SHA-256 before and after. Exit codes of `vaultos attack n`: 0 = a result was proved (read it, it can be
"Attack succeeded"), 2 = could not confirm, 1 = could not run.
