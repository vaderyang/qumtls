//! Write seed corpora captured from in-memory handshakes.
//!
//! The handshakes follow `tests/handshake.rs`: a client and a server exchange
//! their flights through `write_tls`, `read_tls` and `process_new_packets`,
//! then application data and `close_notify`. Usage:
//! `cargo run --example seed [corpus-dir]` (default `fuzz/corpus`).
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use qumtls_fuzz::{
    feed, handshake_records, server_flight, split_handshake, take_output, LEAF_DER, VARIANTS,
};

fn seed(root: &Path, target: &str, name: &str, parts: &[&[u8]]) -> io::Result<()> {
    let dir = root.join(target);
    fs::create_dir_all(&dir)?;
    fs::write(dir.join(format!("{name}.seed")), parts.concat())
}

/// Extension bodies of a ClientHello by type, in wire order.
fn client_hello_extensions(msg: &[u8]) -> Vec<(u16, &[u8])> {
    let sid = usize::from(msg[38]);
    let mut i = 39 + sid;
    let suites = usize::from(u16::from_be_bytes([msg[i], msg[i + 1]]));
    i += 2 + suites;
    i += 1 + usize::from(msg[i]);
    let mut rest = &msg[i + 2..];
    let mut out = Vec::new();
    while rest.len() >= 4 {
        let typ = u16::from_be_bytes([rest[0], rest[1]]);
        let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        out.push((typ, &rest[4..4 + len]));
        rest = &rest[4 + len..];
    }
    out
}

fn ext<'a>(exts: &[(u16, &'a [u8])], typ: u16) -> &'a [u8] {
    exts.iter().find(|(t, _)| *t == typ).unwrap().1
}

fn raw(fragment: &[u8]) -> Vec<u8> {
    let mut out = vec![0x80];
    out.extend_from_slice(&u16::try_from(fragment.len()).unwrap().to_be_bytes());
    out.extend_from_slice(fragment);
    out
}

fn new_session_ticket() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&7200u32.to_be_bytes()); // ticket_lifetime
    body.extend_from_slice(&[1, 2, 3, 4]); // ticket_age_add
    body.extend_from_slice(&[1, 0]); // ticket_nonce
    body.extend_from_slice(&[0, 4, 9, 9, 9, 9]); // ticket
    body.extend_from_slice(&[0, 8, 0, 42, 0, 4, 0, 0, 64, 0]); // early_data
    let mut msg = vec![4, 0, 0, body.len() as u8];
    msg.extend_from_slice(&body);
    msg
}

fn main() -> io::Result<()> {
    let root = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus"));
    let ticket = new_session_ticket();
    for variant in 0..VARIANTS {
        let (mut client, mut server, flight) = server_flight(variant);
        let client_hello = split_handshake(qumtls::fuzzing::server_transcript(&server))[0].to_vec();
        let server_wire = take_output(&mut server);
        feed(&mut client, &server_wire, usize::MAX).expect("client accepts server flight");
        let client_wire = take_output(&mut client);
        feed(&mut server, &client_wire, usize::MAX).expect("server accepts client Finished");
        assert!(!client.is_handshaking() && !server.is_handshaking());
        client.writer().write_all(b"GET / HTTP/1.1\r\n\r\n")?;
        let request = take_output(&mut client);
        feed(&mut server, &request, usize::MAX).expect("request");
        server.writer().write_all(b"HTTP/1.1 200 OK\r\n\r\n")?;
        server.send_close_notify();
        let response = take_output(&mut server);
        feed(&mut client, &response, usize::MAX).expect("response");

        let name = format!("v{variant}");
        let v = [variant];
        // Record layer: each side's view of the full conversation.
        let server_view = [
            &handshake_records(&client_hello)[..],
            &client_wire,
            &request,
        ]
        .concat();
        let client_view = [&server_wire[..], &response].concat();
        seed(
            &root,
            "record",
            &format!("server-{name}"),
            &[&[1 | variant << 1, 0], &server_view],
        )?;
        seed(
            &root,
            "record",
            &format!("client-{name}"),
            &[&[variant << 1, 0], &client_view],
        )?;
        if variant % 3 == 0 {
            seed(
                &root,
                "record",
                &format!("client-{name}-bytewise"),
                &[&[variant << 1, 1], &client_view],
            )?;
        }
        // Server flight: the real messages, then the same bytes as raw
        // fragments, then a session ticket and a KeyUpdate.
        seed(
            &root,
            "server_flight",
            &format!("real-{name}"),
            &[&v, &[0, 1, 2, 3, 4]],
        )?;
        let mut script = vec![variant, 0];
        script.extend(raw(&flight[1]));
        script.extend(raw(&flight[2][..flight[2].len() / 2]));
        script.extend(raw(&flight[2][flight[2].len() / 2..]));
        script.extend([3, 4]);
        script.extend(raw(&ticket));
        seed(&root, "server_flight", &format!("raw-{name}"), &[&script])?;
        if variant == VARIANTS - 1 {
            let key_update = [24, 0, 0, 1, 0];
            seed(
                &root,
                "server_flight",
                "key-update",
                &[&v, &[0, 1, 2, 3, 4], &raw(&key_update)],
            )?;
        }
        // ClientHello bodies.
        seed(&root, "client_hello", &name, &[&client_hello[4..]])?;
        // Decoders.
        if variant % 3 == 0 || variant == VARIANTS - 1 {
            let exts = client_hello_extensions(&client_hello);
            let groups = &ext(&exts, 10)[2..];
            let codec = |sel: u8, label: &str, data: &[u8]| {
                seed(
                    &root,
                    "codec",
                    &format!("{sel:02}-{label}-{name}"),
                    &[&[sel], data],
                )
            };
            codec(0, "client-hello", &client_hello)?;
            codec(1, "server-hello", &flight[0])?;
            codec(2, "extensions", &flight[1][4..])?;
            codec(3, "groups", ext(&exts, 10))?;
            codec(4, "versions", ext(&exts, 43))?;
            codec(
                5,
                "key-shares",
                &[&[(groups.len() / 2) as u8], groups, ext(&exts, 51)].concat(),
            )?;
            let sh_exts = server_key_share(&flight[0]);
            codec(6, "server-share", sh_exts)?;
            codec(9, "certificate", &flight[2])?;
            codec(13, "cert-verify", &flight[3])?;
            codec(14, "finished", &flight[4])?;
            if variant == VARIANTS - 1 {
                codec(7, "alpn", ext(&exts, 16))?;
                codec(8, "sni", ext(&exts, 0))?;
                codec(10, "psk-modes", &[1, 1])?;
                let mut offer = vec![0, 10, 0, 4, 1, 2, 3, 4, 0, 0, 0, 0, 0, 33, 32];
                offer.extend([7; 32]);
                codec(11, "psk-offer", &offer)?;
                codec(12, "ticket", &ticket[4..])?;
                codec(15, "leaf", LEAF_DER)?;
                codec(16, "der", &[&[0x30], LEAF_DER].concat())?;
                codec(17, "unpad", &[1, 2, 22, 0, 0])?;
                codec(18, "reader", &[0, 1, 2, 3, 2, 1, 0, 3, 0, 1, 9, 4, 5])?;
            }
        }
    }
    Ok(())
}

/// The key_share extension body of a ServerHello.
fn server_key_share(msg: &[u8]) -> &[u8] {
    let sid = usize::from(msg[38]);
    let mut rest = &msg[39 + sid + 3 + 2..];
    while rest.len() >= 4 {
        let typ = u16::from_be_bytes([rest[0], rest[1]]);
        let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        if typ == 51 {
            return &rest[4..4 + len];
        }
        rest = &rest[4 + len..];
    }
    panic!("ServerHello without key_share");
}
