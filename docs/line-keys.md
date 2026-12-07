# Line keys and certificates (J5)

Steps: add a line for a maker; get a challenge (valid 15 minutes, tied to that line); register the line's public key with proof of where it lives; the auditor certifies it for 12 months and a list of products; blocks are sealed to the key only while the certificate is current; revoke stops a key for good.

Code: `verified/line_keys.py` (registry, certificates), `verified/tpm_attest.py` (TPM proof), `verified/tpm_credential.py` (credential activation), migration `007_line_keys.sql`, tests `tests/test_line_keys.py`, `tests/test_tpm_attest.py`, `tests/test_tpm_credential.py`. Decision: D-31.

## Checked against a real TPM implementation (7 Dec 2026)

The unit tests build TPM structures in software, so they only prove the code agrees with itself. On 7 Dec 2026 the pieces were also run against a software TPM (swtpm 0.7.3 with tpm2-tools 5.6, Ubuntu 24.04):

- Credential activation: a credential made by `make_credential` was released by the TPM's own ActivateCredential, for both an RSA and an ECC endorsement key. A credential made for a different attestation key was refused by the TPM (integrity check failed).
- Key statement: the public area of a P-256 ECDH key made in the TPM, the TPM's signed certify statement and its ECDSA signature all parsed and verified with `tpm_attest.py`; the key's name matched, its attributes passed, and a tampered statement was refused.

Not covered by that run: the manufacturer endorsement certificate chain (swtpm has none), and the qualifying data (tpm2-tools 5.6 `tpm2_certify` cannot set it, so the challenge check is tested only in software). Both are covered at the pilot with a real machine.

To repeat: `apt install swtpm tpm2-tools`, start `swtpm socket --tpm2 --server type=tcp,port=2321 --ctrl type=tcp,port=2322 --flags not-need-init,startup-clear`, set `TPM2TOOLS_TCTI=swtpm:host=127.0.0.1,port=2321`, make an endorsement key with `tpm2_createek -c 0x81010001`, read its public key with `tpm2_readpublic -f der`, make an attestation key with `tpm2_createak`, wrap a credential with `make_credential`, write it with the header `BADCC0DE 00000001` then the blob then the encrypted seed, and release it with `tpm2_activatecredential` using a `tpm2_policysecret` session on the endorsement hierarchy (0x4000000B). Flush transient objects between steps or the TPM runs out of object slots.

Not built yet: the YubiKey verifier, the manufacturer root list, the HSM for the CA key, and the review of reports made between compromise and revocation.
