# Tests on the real screen

These tests use VaultOS like a person: they read the picture of its virtual screen, click and type through the virtual
mouse and keyboard, and check what appears. No browser and no access to the inside of the system.

| Command | What it does | Time |
|---|---|---|
| `desktop_test.py [part ...]` | every app, most buttons, shortcuts, accounts, password, limits, screen lock, a normal user | 9 min |
| `start_screens.py [setup] [pin] [restart] [update]` | first setup with wrong input, wrong PINs, lockdown, change of PIN, restart, an update from Settings | 6 min |
| `sandbox_rounds.py [rounds]` | a hacked LLM, seven hacked apps and a hacked network service, ten times | 5 min |
| `first_start.py <signed folder> <model.gguf> <keys>` | the owner's first start as in README step 6, then `vaultos --no-network`, in a new home folder that is removed afterwards | 4 min |
| `three_runs.py [times]` | start, PIN, login, one question, shutdown, attacks 4 and 9, three times in a row | 15 min |

**Before you start:** macOS on Apple silicon, 6 GB of free memory, a main VM made by `cli/dev_setup.py`. The PIN and the
password come from `~/.vaultos-dev/keys`; without these files the tests ask for them and store nothing. The parts that make an
account or change a password expect the admin to be called `admin`. `start_screens.py update` needs a newer signed release
in `~/.vaultos/image/update.bundle`.

Every test works on a throwaway copy, except `three_runs.py`, which starts the main VM itself. Pictures and reports are in
`~/.vaultos/desktop-test` and `~/.vaultos/start-screens`. The pictures show user names and chats of the test, so do not publish them.

**How to read a result:** `PASS` and `FAIL` count. `NOTE` is something true that a person should see, for example a warning in
the Security Centre. A picture that cannot be read stops the test: an unread screen proves nothing.

**Not covered:** changing the size of a window at its edge, the emergency wipe on the screen, and a
real graphics card. macOS reads the text, so these tests do not run on Linux.
