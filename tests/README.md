# Tests

One command each (on the Mac, from the project folder):

| Command | What it proves |
|---|---|
| (build machine) `cd services && go test ./...` | all unit tests: TPM rules, audit log, sandbox rules, gateway, updates, disks |
| `tests/release-check.sh <usr/bin/vault>` | the release binary holds no test command and no weakening |
| `tests/mac/desktop.sh <variant> <model.gguf>` | the whole desktop through the virtual screen, keyboard and mouse: setup, wrong PIN, unlock, login, Chat, all apps, lock, `app-test`, `sandbox-test`, clean shutdown, next start is not a false lockdown |
| `tests/mac/first_start_test.py <signed> <model.gguf>` | the owner's first start, with the keyboard only |
| `tests/mac/base.sh <vm> <variant> <model.gguf>` | makes the provisioned VM that the two suites below copy |
| `tests/mac/attacks.sh <vm> <variant> <model.vmodel> sandbox copy kernel_byte root_byte model_byte rawsearch wrongpins api rollback` | attack tests, part 1 |
| `tests/mac/attacks2.sh <vm> <variant> <model.vmodel> <model.gguf> powercut rogue wipe update extract` | attack tests, part 2 |
| `vaultos attack <n>` | the 16 presentation attacks (`attacks/RESULTS.md`) |

`rollback`, `wipe` and `update` need two more signed variants: `newer` (0.2.1, code 3) and `broken` (0.2.2, code 4,
`VAULTOS_FAILBOOT=true`). See `docs/images.md`.

Every test runs on a throwaway copy of the VM (`vm/<test>`), never on the Mac itself.
Evidence: every check with its result is in `tests/results/REPORT.md`.

| Required test | Script |
|---|---|
| clean build boots and answers with the network disconnected | base + desktop (QEMU `restrict=on`: no route out) + sandbox (`TCP connect` blocked) |
| survives reboots and a sudden power cut | attacks2 `powercut` |
| one changed byte in kernel / root filesystem / encrypted model stops startup | attacks `kernel_byte`, `root_byte`, `model_byte`; unit test `vmodel` |
| copied disk does not unlock with a different TPM, even with the right PIN | attacks `copy`; unit test `TestCopyToOtherTPMFails` |
| no plaintext model, key, password or chat on the raw disks | attacks `rawsearch` |
| a fake encrypted partition cannot trick the key out | attacks2 `rogue` |
| an old signed version cannot be installed over a newer one | attacks2 `update` (bundle refused) + attacks `rollback` (TPM refuses) |
| a compromised LLM cannot read keys, open connections or start a shell | attacks `sandbox` |
| users cannot reach admin functions, model files or token probabilities | attacks `api` |
| wrong PINs, bad requests and heavy traffic cannot trigger a wipe | attacks `wrongpins`, `api` |
| after level 3 the model cannot be decrypted on that device; the recovery copy works | attacks2 `wipe` |
| a failed update returns to the last working version | attacks2 `update` |
