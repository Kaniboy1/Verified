# Line keys and certificates (J5)

Steps: add a line for a maker; get a challenge (valid 15 minutes, tied to that line); register the line's public key with proof of where it lives; the auditor certifies it for 12 months and a list of products; blocks are sealed to the key only while the certificate is current; revoke stops a key for good.

Code: `verified/line_keys.py`, migration `007_line_keys.sql`, tests `tests/test_line_keys.py`. Decision: D-31.

Not built yet: the TPM verifier (endorsement chain to a manufacturer-root list, then TPM2_Certify with the challenge and checks that the key cannot be exported), the YubiKey PIV verifier, the HSM for the CA key, report review for the period between compromise and revocation.
