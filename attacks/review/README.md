# Review proofs

A proof passes while a weakness exists. It prints `NOT REPRODUCED` and fails once the weakness is fixed. See `build.sh`.

Result, 2026-12-30, Linux ARM64 container with swtpm, not a booted VaultOS:

| Proof | Result |
|---|---|
| `TestPocDisconnectSkipsQuota` | fixed |
| `TestPocParallelLoginRace` | fixed |
| `TestPocUnknownUserAction` | fixed |
| `TestPocTailTruncation` | fixed |
| `TestPocForeignModelAccepted` | fixed |
| `TestPocDeletedUsersChatReappears` | fixed |
| `TestPocAuditHeadDeleted` | fixed |
| `TestPocAuditHeadReplacedByOwnIndex` | fixed |
| `TestPocWipeRaisesRollbackCounter` | fixed: 300 saves no longer raise the anti-rollback counter |
| `TestPocOldPinWorksWithOldHeader` | still prints "reproduced", because the TPM does release the old secret. The volume refuses it (`vault: TestBinding`). A complete old disk copy is a stated limit (`docs/threat-model.md`) |
| `TestPocIdleLogoutNeverHappens` | fixed for the desktop socket (`TestIdleSessionEnds`); the proof uses the network path, where every request still counts as use |
