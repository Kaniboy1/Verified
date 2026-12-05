# Encrypting a block to a line (J6, first part)

`block_wrap.py` seals a block's codes so that only one line's private key can open them.

- `seal_block(codes, line_point, block_id, gtin, batch)` returns an envelope (UTF-8 JSON).
- `open_block(envelope, line_private, expect_block_id)` opens it. This is the Line Connector's job; here it serves the tests and the test connector.
- `registry.sealed_block(block_id, line_point)` seals a registry block. It is refused for an expired block, a released batch or an unknown block.
- Scheme (D-30): new P-256 key per block, ECDH, HKDF-SHA256, AES-256-GCM; the header is authenticated.
- Line keys are the 65-byte uncompressed P-256 point. `key_fingerprint` names one by the first 16 hex characters of SHA-256 of the point.

## Not built yet
- Registering a line key, proving it sits in a chip (attestation) and certifying the line (J5). Until then the caller supplies the line's public key.
- Sending `block_codes` anywhere: no API route returns plain codes today, and none should once line keys exist.
- Revocation of a line key (VER-309), signed reports and mutual TLS (VER-308), and the Line Connector itself.
