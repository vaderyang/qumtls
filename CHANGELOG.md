# Changelog

## 0.1.0 (2026-12-11)

Initial release.

- Rename the crate from `qum_rustls` to `qumtls`. Use `qumtls::` for imports and `QUMTLS_TRACE` to enable handshake tracing.
- Provide TLS 1.3 client and server connections with a rustls-shaped configuration and I/O API, X.509 server authentication, SNI, and ALPN. Support AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305 with X25519, secp256r1, secp384r1, or X25519MLKEM768.
- Depend on `qum` 0.10 for ML-KEM-768.
- Require authenticated closure after the handshake and preserve separate read and write closure. Reject records that cross handshake protection levels, violate size limits, or interleave a partial handshake message.
- Match rustls 0.23 reader EOF and backpressure semantics and preserve accepted write counts across transport errors. Flush handshake flights and drive reads on established connections.
- Require successful Finished verification before exporting key material, expose peer certificates after CertificateVerify, and release spent traffic secrets. Enforce a `2^24`-record cap for AES-GCM traffic keys and reject empty exporter labels.
- Enforce X.509 KeyUsage on server leaves and verified intermediates, support parameterless P-384 SEC1 keys, and advertise certificate signature algorithms separately from CertificateVerify.
- Validate server extensions, ClientHello offers, SNI, CCS, and tickets. Bound ClientHello parsing work and reject invalid group, ALPN, and fragment settings at connection setup.
- Cover the protocol and I/O changes with regression tests, including the RFC 8448 key-schedule trace. Check interoperability with OpenSSL, curl, and rustls, including the hybrid group with OpenSSL 3.5.
- Add `cargo-fuzz` robustness tests for TLS processing.
- Package the crate for crates.io and configure tag-triggered Trusted Publishing.

Session resumption, 0-RTT, KeyUpdate, client certificate authentication, HelloRetryRequest, OCSP, and SCTs are unavailable. [Protocol design](https://github.com/vaderyang/qumtls/blob/v0.1.0/DESIGN.md)
