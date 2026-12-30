# Fuzzing

`build.sh` makes the programs. They run in a throwaway Linux ARM64 container, not in VaultOS.

| Target | What must always hold | Runs on 2026-12-30 | Failures |
|---|---|---|---|
| `gateway` | no crash; no 200 from an admin path for a normal user; no hidden LLM fields | 277,726 | 0 |
| `update` | only the exact signed manifest is accepted | 139,506 | 0 |
| `vault` | a forged wipe order is refused; a nonce works once | 374,100 | 0 |
| `vmodel` | the output is the original model or an error | 373,340 | 0 |

About 45 seconds each, one worker, on commit `7e4c3d3`. This is a first short run, not proof that the parsers have no bugs.
After the fixes, 45 seconds each: `gateway` 374,501, `vault` 470,783, `vmodel` 179,845 runs, 0 failures. `update` had not changed and was not run again.

With the desktop backend (commit `ca37847`): `gateway` 754,850 runs in 45 seconds, 0 failures. It now also covers chats, preferences, limits, console and deleting accounts.

Hostile LLM replies (`FuzzLLMReply`): 82,013 runs in 40 seconds, 0 failures. Login (`FuzzLogin`): only 184 runs in 40 seconds, 0 failures, because each run computes real password hashes. Run it for hours before a release.

Not covered: changing a password, and the update steps after the signature check.
