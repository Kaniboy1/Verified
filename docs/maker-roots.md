# Maker roots for the proof checkers (J5)

The TPM checker (`tpm_attest.py`) and the YubiKey checker (`piv_attest.py`) trust only the roots they are given. `verified/trust_roots.py` builds that list from two inputs: a folder of certificate files, and an approval file listing the SHA-256 fingerprints the auditor has approved. A certificate in the folder that is not approved is never trusted, so a stray or planted file cannot widen trust.

## Where the certificates come from

- TPM makers: Microsoft publishes a collection of trusted TPM root and intermediate certificates as `TrustedTpm.cab` (linked from its page "Install trusted TPM root certificates"). If a maker is missing from it, ask the TPM vendor or the PC maker. Anchoring at a listed intermediate is accepted, as Windows does.
- YubiKey: Yubico's PIV attestation roots, including the newer chain for firmware 5.7.4 and later and the intermediates issued in October 2025 for FIPS 140-3 keys.
- Download on a trusted machine, check the source over HTTPS, and keep the files in a folder outside the code.

## Steps

1. `python -m verified.trust_roots <folder>` prints one line per certificate: fingerprint, self-signed or not, end date, name, file.
2. The auditor reviews the lines and writes the approval file: `{"approved": [{"sha256": "...", "name": "...", "approved_by": "...", "date": "..."}]}`.
3. `python -m verified.trust_roots <folder> <approval.json>` prints how many are trusted, not approved, expired, or approved but missing from the folder.
4. The service loads `load_approved(folder, approval_file).roots` into `TpmAttestor(roots, binder=...)` and `PivAttestor(roots)`.
5. Review the list at least every 6 months, and when a maker rotates its roots.

The lists are not downloaded yet: the build environment cannot reach the maker sites, so the first list is collected by a person on a trusted machine.
