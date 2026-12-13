//! Raw TLS records from the network into a fresh client or server.
//!
//! Byte 0: bit 0 selects the server (1) or the client (0), the other bits
//! select the configuration variant. Byte 1: the largest `read_tls` input,
//! with 0 meaning unlimited. The rest is the peer's byte stream.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qumtls_fuzz::{client, feed, server, take_output, Conn};

fn check(conn: &mut impl Conn, wire: &[u8], chunk: usize) {
    let result = feed(conn, wire, chunk);
    take_output(conn);
    if result.is_err() {
        assert!(conn.process_new_packets().is_err(), "error is not sticky");
        assert!(conn.write_plaintext(b"x").is_err(), "write after error");
        assert!(!conn.wants_write(), "output after error");
    } else {
        let _ = conn.write_plaintext(b"ping");
        take_output(conn);
    }
}

fuzz_target!(|input: &[u8]| {
    let [mode, chunk, wire @ ..] = input else {
        return;
    };
    let chunk = match chunk {
        0 => usize::MAX,
        n => usize::from(*n),
    };
    if mode & 1 == 0 {
        let mut conn = client(mode >> 1);
        take_output(&mut conn);
        check(&mut conn, wire, chunk);
    } else {
        check(&mut server(mode >> 1), wire, chunk);
    }
});
