# qumtls

`qumtls` implements standard IETF TLS 1.3 (RFC 8446 / RFC 9846) with a rustls-shaped API and the X25519MLKEM768 hybrid key exchange group (RFC 10024, IANA `0x11EC`). The crate implements its own TLS engine independently of rustls and uses `qum` only for FIPS 203 ML-KEM-768.

The standard TLS 1.3 record format, handshake messages, cipher suites, and HKDF key schedule let servers interoperate with browsers, curl, OpenSSL, and rustls. Server authentication uses WebPKI X.509 certificates. For the hybrid group, the crate feeds the concatenated ML-KEM-768 and X25519 shared secrets directly into the TLS 1.3 key schedule.

`MIGRATION.md` lists the API differences from rustls. The implementation has no formal verification. The crate is `publish = false`.

## Run the example

Create a local CA and a localhost certificate:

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

Toolchain: Rust 1.96.0 (`rust-toolchain.toml`).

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

Not in this version: session resumption, 0-RTT, KeyUpdate, client certificates, HelloRetryRequest, OCSP, SCTs, ECH, and QUIC. A client that does not put a supported group in `key_share` cannot connect, because there is no HelloRetryRequest. Details are in `DESIGN.md`.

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

## Layout

- `src/` — the crate
- `examples/https_server.rs`, `examples/https_client.rs`
- `DESIGN.md` — architecture and the rustls API map
- `MIGRATION.md` — switching a rustls server or client
- `SECURITY.md` — what is and is not claimed
