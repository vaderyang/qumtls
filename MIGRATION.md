# Migrating from rustls

`qumtls` follows the rustls 0.23 server and client API closely enough for a typical TLS terminator to switch crates. The API differences are listed below.

Add this dependency to your project's `Cargo.toml`.

```toml
[dependencies]
qumtls = "0.1"
```

## A server

rustls:

```rust
let config = rustls::ServerConfig::builder()
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
```

This crate:

```rust
let config = qumtls::ServerConfig::builder()
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
```

`CertificateDer`, `PrivateKeyDer`, and `ServerName` are the `rustls_pki_types` types, re-exported at `qumtls::pki_types`. PEM loading is `CertificateDer::pem_file_iter` and `PrivateKeyDer::from_pem_file`.

After the builder:

```rust
config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
let mut conn = qumtls::ServerConnection::new(Arc::new(config))?;
conn.read_tls(&mut sock)?;
conn.process_new_packets()?;
conn.write_tls(&mut sock)?;
```

`StreamOwned::new(conn, sock)` works the same way. On the server, `conn.server_name()` gives the validated, lowercase DNS SNI when present. On the client, `conn.peer_certificates()` becomes available after successful CertificateVerify. `conn.handshake_kind()` and the exporter require a successful handshake, and the exporter requires a nonempty label.

## A client

```rust
let mut roots = qumtls::RootCertStore::empty();
roots.add(ca_der)?;
let config = qumtls::ClientConfig::builder()
    .with_root_certificates(roots)
    .with_no_client_auth();
let name = qumtls::ServerName::try_from("example.com")?.to_owned();
let mut conn = qumtls::ClientConnection::new(Arc::new(config), name)?;
```

`RootCertStore::add` returns `qumtls::Error`, not `webpki::Error`. Mozilla roots are not bundled. Add `webpki-roots` in the application and extend `roots.roots`, or call `roots.extend(...)`.

## Differences that need a code change

| rustls | Here |
| --- | --- |
| `CryptoProvider`, `builder_with_provider` | Set `config.cipher_suites` and `config.groups`. |
| `negotiated_key_exchange_group()` returns `Option<&dyn SupportedKxGroup>` | Returns `Option<NamedGroup>`. |
| `SupportedCipherSuite` is provider-specific | Concrete value. Use `.suite()` for the IANA id. |
| `with_single_cert_with_ocsp` | Not implemented. OCSP is not stapled. |
| Ed25519 server signing with the ring provider | Server keys support RSA, ECDSA P-256, and ECDSA P-384. Clients can verify Ed25519 server signatures. |
| `with_cert_resolver` / per-SNI certificates | One chain for every connection. |
| `with_client_cert_verifier`, `with_client_auth_cert` | Client certificate authentication is unavailable. The client rejects `CertificateRequest`. |
| `dangerous().with_custom_certificate_verifier` | Not implemented. |
| `ClientConnection::new_with_alpn` | Set `ClientConfig::alpn_protocols` before `new`. |
| `early_data()`, session stores, ticketers | Session resumption and 0-RTT are unavailable. Clients count well-formed tickets via `tls13_tickets_received` and discard their contents. |
| `refresh_traffic_keys` | A peer `KeyUpdate` is fatal. AES-GCM connections close if a read or write would exceed `2^24` records under one directional traffic key. |
| `Acceptor`, `unbuffered`, QUIC, ECH | Not implemented. |
| `Error` variants | `#[non_exhaustive]` and smaller. Do not match rustls variants exhaustively. |
| `log` crate | Set `QUMTLS_TRACE=1` for stderr progress. |

`ClientConfig::cipher_suites` is the offer order. This crate offers AES-128-GCM first by default. The rustls 0.23 ring provider offers AES-256-GCM first. `ServerConfig::ignore_client_order` defaults to `false`, so the peer's offer order controls selection. When set to `true`, the server uses its configured order.

HelloRetryRequest is unavailable. The server requires a supported key share in the first ClientHello, and the client rejects HelloRetryRequest. The default group list includes X25519MLKEM768, X25519, secp256r1, and secp384r1. A rustls 0.23 client using the default ring provider initially shares secp384r1.

## I/O and configuration

- For a nonempty destination, `reader()` returns `WouldBlock` when the connection is open and needs more data. It delivers buffered data before returning `UnexpectedEof` on transport truncation or zero after authenticated `close_notify`.
- `Stream::write` and `StreamOwned::write` complete prior handshake and transport work before accepting plaintext. Once accepted, the byte count tells the caller where to resume. The next operation that drives output or calls `flush` can report a transport error.
- `complete_io` flushes handshake flights before reading. Once established, it flushes queued TLS bytes or reads if the connection wants input. Premature `close_notify` is a handshake error. After a successful handshake, the notification closes only one direction.
- `set_buffer_limit` controls outbound buffering, with 64 KiB by default. `Some(0)` prevents new application writes and `None` removes the limit. Record framing and encryption add to the wire bytes. `read_tls` has a separate receive bound and signals backpressure before reading a full buffer.
- `max_fragment_size` accepts `32..=16389`, as in rustls 0.23. A setting of `4096` budgets 4091 plaintext bytes per outgoing fragment. A protected TLS 1.3 wire record can be 4113 bytes. The setting only affects outgoing fragmentation. A server can also apply a `record_size_limit` offered in ClientHello.
- Both roles reject duplicate or unsupported configured groups and ALPN identifiers outside 1 to 255 bytes. `with_single_cert` requires a signing-capable leaf when KeyUsage is present. P-256 and P-384 SEC1 keys can use the matching certificate to supply omitted parameters.
