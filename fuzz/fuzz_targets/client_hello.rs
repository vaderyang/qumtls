//! A ClientHello body, framed as one handshake message in plaintext records,
//! processed by a server with the default configuration.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qumtls_fuzz::{feed, handshake_records, server, take_output, VARIANTS};

fuzz_target!(|body: &[u8]| {
    let Ok(len) = u32::try_from(body.len()) else {
        return;
    };
    if len > 0x00ff_ffff {
        return;
    }
    let mut msg = vec![1];
    msg.extend_from_slice(&len.to_be_bytes()[1..]);
    msg.extend_from_slice(body);
    let mut conn = server(VARIANTS - 1);
    let result = feed(&mut conn, &handshake_records(&msg), usize::MAX);
    let out = take_output(&mut conn);
    // Every complete ClientHello is answered by a flight or an alert.
    assert!(!out.is_empty(), "no response to ClientHello");
    match result {
        Ok(()) => assert!(
            conn.is_handshaking(),
            "handshake complete after ClientHello"
        ),
        Err(_) => assert!(conn.process_new_packets().is_err(), "error is not sticky"),
    }
});
