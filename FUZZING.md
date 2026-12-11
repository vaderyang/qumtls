# Fuzzing qumtls

The cargo-fuzz crate under `fuzz/` checks that every path that reads bytes from a network peer returns an error for bad input. It must never panic, hang or allocate without bound. A panic, failed assertion, sanitizer finding, timeout or exceeded memory limit fails a run. The crate has its own workspace and is excluded from the published package (`exclude = ["/fuzz"]` in `Cargo.toml`).

## Targets

All targets use a test-only P-256 CA and a `localhost` leaf issued by it, valid until 2126 (`fuzz/certs/`). These certificates and their key are used only for fuzzing. Thirteen configuration variants exist. Variants 0 to 11 pair one key-exchange group (X25519MLKEM768, X25519, secp256r1, secp384r1) with one cipher suite. Variant 12 is the default configuration and offers everything. Both sides offer ALPN `h2` and `http/1.1`.

- **record** feeds raw bytes to a fresh `ClientConnection` (after its ClientHello is written) or `ServerConnection` through `read_tls` and `process_new_packets`. Byte 0: bit 0 selects the server, the other bits select the variant. Byte 1 caps each `read_tls` input (0 means unlimited, 1 means byte by byte). The rest is the peer's byte stream. Plaintext is drained after every call so the receive buffer cannot block progress. After an error, the error must persist, writes must fail and no further output may be queued.
- **client_hello** frames the input as the body of one ClientHello message, splits it into plaintext handshake records and gives it to a server with the default configuration. Every complete ClientHello must produce a server flight or an alert. A failed connection must keep failing.
- **server_flight** drives a client after it has sent its ClientHello. A real server answers that ClientHello, and the harness reads the server's plaintext ServerHello, EncryptedExtensions, Certificate, CertificateVerify and Finished from its transcript. Byte 0 selects the variant. Each following byte below `0x80` delivers the real message with that index modulo 5. A byte from `0x80` is followed by a big-endian `u16` length and delivers that many raw bytes as one handshake fragment. Fragments go to the client at its current read protection level, as after record decryption (which the record target covers). This lets mutated messages reach certificate validation, CertificateVerify, Finished and the post-handshake messages (NewSessionTicket, KeyUpdate). If the client completes the handshake, it accepted the server Finished, so the real server must accept the client's Finished.
- **codec** runs one of 19 decoders from `codec.rs`, `msgs.rs` and `der.rs`, selected by byte 0 modulo 19: ClientHello, ServerHello, extension blocks, `u16` lists, supported_versions, key_share (byte 1 counts the supported_groups entries that follow), the server key share, ALPN, SNI, Certificate (and the KeyUsage DER walk on every entry), psk_key_exchange_modes, pre_shared_key, NewSessionTicket, CertificateVerify, Finished, the KeyUsage DER walk on one certificate, a DER SEQUENCE walk, inner-plaintext unpadding, and a script of `Rd` reads. Accepted ClientHello, ServerHello extension, extension block, ALPN, CertificateVerify and Finished inputs must re-encode byte for byte. Failed fixed-width reads must not consume input.

### Fuzzing entry points

The decoders are crate-private, and handshake messages after the ServerHello are encrypted under keys that the harness cannot know. When the crate is compiled with `--cfg fuzzing` (cargo-fuzz sets it; `fuzz/.cargo/config.toml` sets it for plain Cargo builds of the fuzz crate), a hidden `qumtls::fuzzing` module exports `decode`, `deliver_handshake` and `server_transcript`. These do not exist in normal builds and are not part of the public API.

## Seed corpora

`fuzz/examples/seed.rs` performs one in-memory handshake per variant in the same way as `tests/handshake.rs`, followed by an HTTP-style request, a response and `close_notify`. It writes the captured bytes as `*.seed` files: each side's view of the full record stream (plus byte-by-byte variants), every ClientHello body, real and raw server-flight scripts (including a NewSessionTicket and a KeyUpdate), and one input per decoder built from the captured messages. Only `*.seed` files are tracked. Inputs found by libFuzzer stay local.

```sh
cd fuzz && cargo run --release --example seed     # writes fuzz/corpus/<target>/*.seed
```

## Running

Use Rust nightly 2026-11-25 and cargo-fuzz 0.13.2 from the repository root. The default cargo-fuzz build on x86_64 Linux enables AddressSanitizer, debug assertions and overflow checks.

```sh
cargo +nightly-2026-11-25 install cargo-fuzz --version 0.13.2 --locked
cargo +nightly-2026-11-25 fuzz build
cargo +nightly-2026-11-25 fuzz run server_flight -- -max_total_time=1800 -rss_limit_mb=4096 -timeout=10
```

Replace `server_flight` with `record`, `client_hello` or `codec`. To reproduce or minimize a failing input:

```sh
cargo +nightly-2026-11-25 fuzz run record fuzz/artifacts/record/crash-<hash>
cargo +nightly-2026-11-25 fuzz tmin record fuzz/artifacts/record/crash-<hash>
```

Each fixed finding gets a unit test with the minimized input in `src/`.

## Results

On 2026-12-11 each target ran for 1,801 seconds as one worker, four at a time, with `-rss_limit_mb=4096 -timeout=10`, starting from the seed corpora. No target reported a failure (panic, failed assertion, sanitizer finding, timeout or memory limit), so no library changes were needed.

| Target | Executions | Final cov | Final ft | Corpus inputs (size) | Peak RSS |
|---|---:|---:|---:|---:|---:|
| record | 12,196,098 | 3,678 | 5,525 | 484 (269 KB) | 487 MB |
| client_hello | 15,826,557 | 2,291 | 3,044 | 335 (237 KB) | 568 MB |
| server_flight | 937,530 | 4,422 | 6,739 | 383 (131 KB) | 462 MB |
| codec | 394,095,629 | 1,206 | 2,481 | 655 (91 KB) | 518 MB |

`cov` counts covered libFuzzer edges and `ft` counts feedback features across the instrumented binary, including the harness and dependencies. Corpus figures are libFuzzer's final `corp` values. The server_flight target is slower because every input runs a real key exchange, signature and certificate validation.
