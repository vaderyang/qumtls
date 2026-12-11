//! The client after it has sent its ClientHello, fed handshake messages.
//!
//! Byte 0 selects the configuration variant. A real server answers the
//! client's ClientHello, and the following bytes are a script of operations:
//! a byte below 0x80 delivers the real server message with that index modulo
//! 5 (ServerHello, EncryptedExtensions, Certificate, CertificateVerify,
//! Finished); a byte from 0x80 is followed by a big-endian u16 length and
//! delivers that many raw bytes as one handshake fragment.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qumtls::fuzzing::deliver_handshake;
use qumtls_fuzz::{feed, server_flight, take_output};

fuzz_target!(|input: &[u8]| {
    let Some((&variant, mut script)) = input.split_first() else {
        return;
    };
    let (mut client, mut server, messages) = server_flight(variant);
    let mut failed = false;
    while let Some((&op, rest)) = script.split_first() {
        let fragment = if op < 0x80 {
            script = rest;
            &messages[usize::from(op) % messages.len()][..]
        } else {
            let [hi, lo, body @ ..] = rest else {
                break;
            };
            let len = usize::from(u16::from_be_bytes([*hi, *lo])).min(body.len());
            script = &body[len..];
            &body[..len]
        };
        if deliver_handshake(&mut client, fragment).is_err() {
            failed = true;
            assert!(client.process_new_packets().is_err(), "error is not sticky");
            break;
        }
    }
    let out = take_output(&mut client);
    if !failed && !client.is_handshaking() {
        // A client that accepted the server Finished agreed on the transcript,
        // so the real server must accept the client's Finished.
        assert!(client.peer_certificates().is_some());
        feed(&mut server, &out, usize::MAX).expect("server rejected the client Finished");
        assert!(!server.is_handshaking(), "server handshake incomplete");
    }
});
