# Key procedure (ticket E1)

## What holds the keys
A sealed vault file (AES-256-GCM) holds the signing keys, the serial-scrambling key, the short-code hashing key, the audit-log key and the PIN pepper. The vault's **master key** is a separate file, readable only by root/the service, and must never sit in the same backup as the vault file. The code reaches keys only through the Signer, Permuter and Hasher interfaces, so an HSM can replace the vault later without changing the registry.

Honest limit: a software vault still loads keys into the running process. It protects keys at rest and enforces who may change them; it does not protect against someone who has taken over the running server. An HSM is the fix for that.

## Changing a key (two people, always)
Actions: add_signing_key, set_current_signing, retire_signing_key, destroy_signing_key.
1. An ADMIN runs `vaultctl request <action> <key_id> --reason "..."`.
2. Two different ADMINs run `vaultctl approve <id>` (the requester may be one of them). Each proves identity with login and PIN.
3. Any ADMIN runs `vaultctl execute <id>` within 24 hours. A request runs once, then closes.
Every step is written to the audit chain. A key ID is never reused after destruction. A key is not destroyed while codes issued under it are still live.

## Yearly rotation
add new key -> make it current -> retire the old key (it still verifies existing codes) -> destroy only when no live codes use it.

## Backups and loss
Back up the vault file and the master key separately. Losing the master key means losing every key: codes already issued could no longer be checked. Keep the master key in two sealed places held by different people.

## Open decision
Who holds the root key / ADMIN role (see D-18).
