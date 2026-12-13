# qumtls

**To be audited soon.** Until the independent audit is complete, prefer an audited TLS implementation for production use.

`qumtls` implements standard IETF TLS 1.3 (RFC 8446 / RFC 9846) with a rustls-shaped API and the X25519MLKEM768 hybrid key exchange group (RFC 10024, IANA `0x11EC`). The crate implements its own TLS engine independently of rustls and uses `qum` only for FIPS 203 ML-KEM-768.

The standard TLS 1.3 record format, handshake messages, cipher suites, and HKDF key schedule let servers interoperate with browsers, curl, OpenSSL, and rustls. Server authentication uses WebPKI X.509 certificates. For the hybrid group, the crate feeds the concatenated ML-KEM-768 and X25519 shared secrets directly into the TLS 1.3 key schedule.

The implementation has no formal verification.

## Installation

Add `qumtls` to your `Cargo.toml`. The crate requires Rust 1.96 or later.

```toml
[dependencies]
qumtls = "0.1"
```

## Run the examples

Run these commands in a checkout of the release. [v0.1.0 source](https://github.com/vaderyang/qumtls/tree/v0.1.0)

Create a local CA and a localhost certificate.

```bash
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 30 \
  -keyout ca.key -out ca.pem \
  -subj "/CN=qumtls-local-ca" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

openssl req -newkey rsa:2048 -sha256 -nodes \
  -keyout server.key -out server.csr -subj "/CN=localhost"

cat > server.ext <<'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF

openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -out server.pem -days 30 -extfile server.ext
```

Start the server (port 18443):

```bash
cargo run --example https_server -- 127.0.0.1:18443 server.pem server.key
```

In another shell:

```bash
curl --cacert ca.pem --http1.1 --resolve localhost:18443:127.0.0.1 \
  https://localhost:18443/
cargo run --example https_client -- 127.0.0.1:18443 ca.pem
openssl s_client -connect 127.0.0.1:18443 -servername localhost \
  -tls1_3 -alpn http/1.1 -CAfile ca.pem -brief
```

A browser on the same machine can open `https://localhost:18443` after `ca.pem` is trusted. The server accepts both `X25519MLKEM768` and X25519 shares.

The checkout pins Rust 1.96.0. [Toolchain configuration](https://github.com/vaderyang/qumtls/blob/v0.1.0/rust-toolchain.toml)

```bash
cargo test
cargo build --examples
```

## What a connection can do

- TLS 1.3 only. TLS 1.2 and earlier are refused.
- Cipher suites: `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`.
- Groups: `X25519MLKEM768` (`0x11EC`), X25519, secp256r1, secp384r1.
- SNI, ALPN, X.509 server authentication, TLS 1.3 `CertificateVerify`.
- The usual rustls read/write shape: `read_tls`, `process_new_packets`, `write_tls`, `reader`, `writer`, `Stream`, `StreamOwned`.

## Limitations

- HelloRetryRequest is unavailable. The server requires a supported key share in the first ClientHello, and the client rejects a peer's HelloRetryRequest.
- A peer `KeyUpdate` is fatal. An AES-GCM connection closes if a read or write would exceed `2^24` records under one directional traffic key.
- Client certificate authentication is unavailable in both roles.
- Every connection performs a full handshake. Session resumption and 0-RTT are unavailable.
- OCSP, SCTs, ECH, and QUIC are unavailable.

## Interoperability tests

| Peer | Suite | Group | ALPN | SNI |
| --- | --- | --- | --- | --- |
| OpenSSL 3.0 `s_client` | `TLS_AES_256_GCM_SHA384` | X25519 | `http/1.1` | `localhost` |
| curl 8.5 `--http1.1` | `TLS_AES_256_GCM_SHA384` | X25519 | `http/1.1` | `localhost` |
| rustls 0.23 client (ring) | `TLS_AES_256_GCM_SHA384` | secp384r1 | `http/1.1` | `localhost` |
| OpenSSL 3.0 `s_client`, suite pinned | AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305 | X25519 | `http/1.1` | `localhost` |
| this crate's client to OpenSSL 3.0 `s_server` | `TLS_AES_128_GCM_SHA256` | X25519 | `http/1.1` | sent |
| OpenSSL 3.5.10 `s_client` | `TLS_AES_256_GCM_SHA384` | `X25519MLKEM768` | `http/1.1` | `localhost` |
| this crate's client to OpenSSL 3.5.10 `s_server -groups X25519MLKEM768` | `TLS_AES_128_GCM_SHA256` | `X25519MLKEM768` (4588) | `http/1.1` | sent |

Certificate checks use a private test CA with RSA and ECDSA P-256 leaves. `cargo test` runs the hybrid test when `OPENSSL_PQC` points at a hybrid-capable OpenSSL binary, or when `/tmp/openssl-pqc/bin/openssl` exists.

In-memory tests also cover both directions of application data, ALPN server preference, a rejected hostname, fragmented records, and the RFC 8448 key-schedule trace.

## Project documentation

- Library source and HTTPS examples. [Source](https://github.com/vaderyang/qumtls/tree/v0.1.0/src) · [Examples](https://github.com/vaderyang/qumtls/tree/v0.1.0/examples)
- Architecture and the rustls API map. [Design](https://github.com/vaderyang/qumtls/blob/v0.1.0/DESIGN.md)
- Switching a rustls server or client. [Migration guide](https://github.com/vaderyang/qumtls/blob/v0.1.0/MIGRATION.md)
- Security scope and reporting. [Security](https://github.com/vaderyang/qumtls/blob/v0.1.0/SECURITY.md)
