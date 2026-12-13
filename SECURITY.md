# Security

`qumtls` implements TLS 1.3 and has no formal verification.

## What the handshake is for

A full TLS 1.3 handshake is meant to authenticate the server with an X.509 path, then protect application data with an AEAD. Ephemeral X25519, secp256r1, secp384r1, or X25519MLKEM768 supplies the shared secret. The hybrid uses ML-KEM-768 (FIPS 203, via `qum::mlkem`) concatenated with X25519, then the ordinary TLS 1.3 HKDF schedule (RFC 8446 / RFC 9846, hybrid layout from RFC 10024). It is not X-Wing.

The adversary considered here can read, insert, drop, replay, and modify network messages. The code is not offered as a defense against a local attacker who can read process memory, or against side channels in the handshake logic beyond what `ring` and `qum` provide for their primitives. Finished verify data is compared in constant time.

## Limits that matter

- TLS 1.2 is refused rather than negotiated. There is no downgrade path inside this crate.
- Every connection performs a full handshake. The client validates and counts session tickets and discards their contents. Session resumption and 0-RTT are unavailable.
- Client certificates are not implemented.
- Path validation covers name, time, chain signatures, serverAuth EKU and signing KeyUsage. Revocation and Certificate Transparency are outside this verification.
- HelloRetryRequest is not implemented. A client must send a key share this server supports.
- A peer `KeyUpdate` is fatal. An AES-GCM connection closes if a read or write would exceed `2^24` records under one directional traffic key.
- Record padding is accepted. Outgoing records are not padded for traffic analysis.
- `QUMTLS_TRACE=1` prints handshake progress to stderr. It does not print traffic keys.

## Reporting

Report problems to the repository owner with a handshake transcript and the peer implementation. Omit private keys.
