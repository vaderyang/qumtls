# Security

`qum_rustls` implements TLS 1.3 and has no formal verification.

## What the handshake is for

A full TLS 1.3 handshake is meant to authenticate the server with an X.509 path, then protect application data with an AEAD. Ephemeral X25519, secp256r1, secp384r1, or X25519MLKEM768 supplies the shared secret. The hybrid uses ML-KEM-768 (FIPS 203, via `qum::mlkem`) concatenated with X25519, then the ordinary TLS 1.3 HKDF schedule (RFC 8446 / RFC 9846, hybrid layout from RFC 10024). It is not X-Wing.

The adversary considered here can read, insert, drop, replay, and modify network messages. The code is not offered as a defense against a local attacker who can read process memory, or against side channels in the handshake logic beyond what `ring` and `qum` provide for their primitives. Finished verify data is compared in constant time.

## Limits that matter

- TLS 1.2 is refused rather than negotiated. There is no downgrade path inside this crate.
- 0-RTT is not implemented, so there is no early-data replay surface and also no 0-RTT.
- Session tickets are ignored. Resumption is not implemented.
- Client certificates are not implemented.
- Path validation covers name, time, chain signatures, serverAuth EKU and signing KeyUsage. Revocation and Certificate Transparency are outside this verification.
- HelloRetryRequest is not implemented. A client must send a key share this server supports.
- KeyUpdate is rejected. The connection fails at the per-key AES-GCM record limit of `2^24`.
- Record padding is accepted. Outgoing records are not padded for traffic analysis.
- `QUM_RUSTLS_TRACE=1` prints handshake progress to stderr. It does not print traffic keys.

## Reporting

This crate is unpublished (`publish = false`). Report problems to the repository owner with a handshake transcript and the peer implementation, and without private keys.
