# Key management

## Keys and where they live
| Key | Purpose | Where | Who can use it |
|---|---|---|---|
| PK, KEK, db (RSA-2048) | UEFI Secure Boot: only kernels signed with `db` boot | `~/Desktop/vault-os-secrets` (owner's Mac), certificates enrolled in the UEFI variable store | owner, offline |
| release key (ECDSA P-256) | signs TPM approvals and update manifests | owner's secrets folder; public half in the image | owner, offline |
| tamper-order key (Ed25519) | signs level-3 wipe orders | owner's secrets folder; public half in the image | owner, offline |
| model key (Ed25519) | signs every model file; the device refuses models without it | owner's secrets folder; public half in the image | owner, offline |
| recovery key (age X25519) | second recipient of every model file | owner's secrets folder | owner, offline |
| device secret S (256-bit) | root of the device's keys | sealed in the TPM (policy below); plaintext only in vinit for milliseconds | the TPM decides |
| LUKS key = HKDF(S, "luks") | opens the data volume | never stored | vinit |
| audit secret (256-bit) | gives the HMAC key of the audit log and the TPM password of its saved position | on the LUKS volume, encrypted with a key derived from S (`keys/binding.json`) | vinit |
| identity key = HKDF(S, "identity") | proves the data volume belongs to the current S | never stored; its MAC is in `keys/binding.json` | vinit |
| device age key (X25519) | per-device key that unwraps each model's file key | on the LUKS volume, mode 0400 | vinit |
| model file key | per-model random key (age) | inside the model's age header, wrapped to device + recovery keys | vinit |
| TPM lockout secret | protects PIN-guess limits; allows TPM2_Clear for level 3 | on the LUKS volume | vinit |
| TLS key (ECDSA P-256) | gateway HTTPS | on the LUKS volume | gateway |

Hierarchy: **model file key → device age key → LUKS volume → HKDF(S) → S sealed in the TPM (PIN + policy)**.

## TPM policy of S
`PolicyAuthorize(release key, "vaultos-release")` then `PolicyPCR(7, 15=0)` then `PolicyAuthValue(PIN)`.
Each release ships an approval of `PolicyPCR(8 = this release) + PolicyNV(counter ≤ release)`.
- Another TPM: the sealed blob does not even load (TPM_RC_INTEGRITY).
- Changed Secure Boot keys or state: PCR 7 differs.
- Another or modified OS: PCR 8 / Secure Boot differ.
- Older signed release after an update: counter > release → refused.
- Second unseal in the same boot: PCR 15 is no longer zero.
- PIN guessing: TPM dictionary-attack protection (10 tries, then one try per 5 minutes); the lockout
  secret is on the encrypted volume, so nobody can reset the counter while the device is locked.
- All TPM commands that carry secrets use sessions salted to the storage key with AES-128-CFB
  parameter encryption; the kernel's own TPM traffic is protected by `CONFIG_TCG_TPM2_HMAC`.

## Rotating keys
- **PIN:** "Change PIN" on the PIN screen, or `change-pin` on the console. This makes a new S, a new keyslot and a
  new binding, then removes the old keyslot. It can be interrupted at any point. The volume key itself stays.
- New Secure Boot `db`: enroll it with the PK (offline), build and sign a release with it, then
  remove the old certificate. Devices sealed to PCR 7 must be re-provisioned or recovered.
- New release key: requires re-sealing S (the policy names the key). Plan it as a recovery.
