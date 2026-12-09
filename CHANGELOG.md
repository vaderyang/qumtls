# Changelog

## Unreleased

- Rename the crate from `qum_rustls` to `qumtls`. Use `qumtls::` for imports and `QUMTLS_TRACE` to enable handshake tracing.
- Depend on `qum` 0.10 for ML-KEM-768.
- Require authenticated closure after the handshake and preserve separate read and write closure. Reject records that cross handshake protection levels, violate size limits, or interleave a partial handshake message.
- Match rustls 0.23 reader EOF and backpressure semantics and preserve accepted write counts across transport errors. Flush handshake flights and drive reads on established connections.
- Require successful Finished verification before exporting key material, expose peer certificates after CertificateVerify, and release spent traffic secrets. Enforce a `2^24`-record cap for AES-GCM traffic keys and reject empty exporter labels.
- Enforce X.509 KeyUsage on server leaves and verified intermediates, support parameterless P-384 SEC1 keys, and advertise certificate signature algorithms separately from CertificateVerify.
- Validate server extensions, ClientHello offers, SNI, CCS, and tickets. Bound ClientHello parsing work and reject invalid group, ALPN, and fragment settings at connection setup.
- Restore the RFC 8448 trace fixtures as hex and cover the protocol and I/O changes with regression tests.

## 0.1.0

Initial release.

- TLS 1.3 client and server with a rustls-shaped configuration and I/O API.
- Cipher suites `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, and `TLS_CHACHA20_POLY1305_SHA256`.
- Groups X25519, secp256r1, secp384r1, and X25519MLKEM768 (RFC 10024, code point 4588). ML-KEM-768 comes from `qum::mlkem`; the hybrid concatenation and the TLS key schedule are local.
- X.509 server authentication through `rustls-webpki`, plus SNI and ALPN.
- RFC 8448 key-schedule test, in-memory handshakes, and interop with OpenSSL, curl, rustls, and OpenSSL 3.5.10 for the hybrid group.

Not in this version: resumption, 0-RTT, KeyUpdate, client authentication, HelloRetryRequest, OCSP, and SCTs. See `DESIGN.md`.
