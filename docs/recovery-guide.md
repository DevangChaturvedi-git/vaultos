# Recovery guide

## What you must keep offline
- `~/Desktop/vault-os-secrets` (all owner keys). **Move it to an encrypted USB drive or offline
  storage and delete it from the Mac once you have a copy.** Anyone holding it can sign releases,
  sign wipe orders and decrypt the recovery copy of the model.
- The encrypted model file (`*.vmodel`): it is encrypted to the device key **and** to your recovery key.
- There is no LUKS header backup by design. A header backup plus an old passphrase would defeat a
  key wipe (see cryptsetup-luksHeaderBackup(8)). VaultOS never creates one.

## After a level-3 wipe (or a dead device)
0. Level 3 also cleared the TPM (TPM2_Clear), which deletes the anti-rollback counter. A new counter
   starts above the old value, so **set the device up with the next release** (version code at least
   one higher than the release that was running). Setup tells you if the release is too old.
1. Boot the device. The console says `WIPED`. Type `setup` and choose a new PIN and admin account.
   A new device secret and a new device key are created; the old ones are gone.
2. On the console type `keys` and note the new **model recipient** (`age1…`).
3. On your Mac:
   `bin/vault-tool rewrap model.vmodel model-new.vmodel <new-recipient> ~/Desktop/vault-os-secrets`
   (decrypts with your recovery key and re-encrypts to the new device; the plaintext never touches disk).
4. Attach `model-new.vmodel` as the model disk and unlock.

## After a level-2 lockdown
The console shows the reason (for example "three wrong PINs" or "integrity monitor: …"). Investigate,
then type `unlock`, confirm with `reviewed`, and enter the PIN. The event is in the audit log.

## Forgotten PIN
There is no back door. Wipe (re-provision) and restore the model from the recovery copy as above.
Users, audit log and TLS key on the old volume are lost with it.
