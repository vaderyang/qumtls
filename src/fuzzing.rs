//! Entry points for the cargo-fuzz harnesses under `fuzz/`.
//!
//! This module exists only when the crate is compiled with `--cfg fuzzing`,
//! which cargo-fuzz sets. It is not part of the public API.

use crate::codec::{self, Rd};
use crate::conn::{ClientConnection, IoState, ServerConnection};
use crate::error::Result;
use crate::{crypto, der, msgs, verify};

/// Deliver one handshake-content fragment to the client as if it had arrived
/// in a record at the current read protection level. This skips record
/// decryption, which the `record` target covers, so that mutated handshake
/// messages reach the state machine after the ServerHello.
pub fn deliver_handshake(conn: &mut ClientConnection, fragment: &[u8]) -> Result<IoState> {
    conn.fuzz_handshake_fragment(fragment)
}

/// The handshake transcript of a server connection. After a ClientHello it
/// holds ClientHello, ServerHello, EncryptedExtensions, Certificate,
/// CertificateVerify and Finished in plaintext.
pub fn server_transcript(conn: &ServerConnection) -> &[u8] {
    conn.fuzz_transcript()
}

/// Number of decoders that [`decode`] selects from.
pub const DECODERS: u8 = 19;

/// Run the decoder chosen by the first byte on the remaining bytes. Decoders
/// that accept their input must re-encode it byte for byte where the wire
/// format is canonical.
pub fn decode(input: &[u8]) {
    let Some((&selector, data)) = input.split_first() else {
        return;
    };
    match selector % DECODERS {
        0 => {
            if let Ok(ch) = msgs::parse_client_hello(data) {
                let random: [u8; 32] = data[6..38].try_into().unwrap();
                let exts: Vec<Vec<u8>> = ch
                    .extensions
                    .iter()
                    .map(|e| msgs::ext(e.typ, e.data).unwrap())
                    .collect();
                let rebuilt =
                    msgs::build_client_hello(&random, &ch.session_id, &ch.cipher_suites, &exts)
                        .unwrap();
                // An absent extension block is re-encoded as an empty one.
                let mut padded = data.to_vec();
                if rebuilt.len() == data.len() + 2 {
                    padded[1..4].copy_from_slice(&rebuilt[1..4]);
                    padded.extend_from_slice(&[0, 0]);
                }
                assert_eq!(rebuilt, padded, "ClientHello re-encoding");
            }
        }
        1 => {
            if let Ok(sh) = msgs::parse_server_hello(data) {
                assert_eq!(sh.random, data[6..38]);
                let _ = (sh.session_id, sh.cipher_suite);
                check_extensions(&data[39 + data[38] as usize + 3..], &sh.extensions);
            }
        }
        2 => {
            if let Ok(exts) = msgs::parse_extensions(data) {
                check_extensions(data, &exts);
            }
        }
        3 => {
            if let Ok(list) = msgs::parse_u16_list(data) {
                assert_eq!(list.len() * 2 + 2, data.len());
            }
        }
        4 => {
            if let Ok(list) = msgs::parse_versions(data) {
                assert_eq!(list.len() * 2 + 1, data.len());
            }
        }
        5 => {
            let (&count, rest) = data.split_first().unwrap_or((&0, &[]));
            let (groups, shares) = rest.split_at(rest.len().min(2 * usize::from(count)));
            let groups: Vec<u16> = groups
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            if let Ok(parsed) = msgs::parse_key_shares(shares, &groups) {
                assert!(parsed.len() <= groups.len());
            }
        }
        6 => {
            if let Ok((_, share)) = msgs::parse_server_share(data) {
                assert_eq!(share.len() + 4, data.len());
            }
        }
        7 => {
            if let Ok(protos) = msgs::parse_alpn(data) {
                let mut list = Vec::new();
                for proto in &protos {
                    codec::put_vec8(&mut list, proto).unwrap();
                }
                let mut out = Vec::new();
                codec::put_vec16(&mut out, &list).unwrap();
                assert_eq!(out, data, "ALPN re-encoding");
            }
        }
        8 => {
            if let Ok(Some(name)) = msgs::parse_sni(data) {
                msgs::validate_sni_dns(&name).unwrap();
            }
        }
        9 => {
            if let Ok(entries) = msgs::parse_certificate(data) {
                assert!(!entries.is_empty() && entries.len() <= 16);
                for entry in entries {
                    let der = rustls_pki_types::CertificateDer::from(entry.der);
                    let _ = verify::verify_signing_leaf(&der);
                }
            }
        }
        10 => {
            let _ = msgs::validate_psk_modes(data);
        }
        11 => {
            let _ = msgs::validate_psk_offer(data);
        }
        12 => {
            let _ = msgs::parse_new_session_ticket(data);
        }
        13 => {
            if let Ok((scheme, sig)) = msgs::parse_cert_verify(data) {
                assert_eq!(msgs::build_cert_verify(scheme, &sig).unwrap(), data);
            }
        }
        14 => {
            if let Ok(vd) = msgs::parse_finished(data) {
                assert_eq!(msgs::build_finished(vd).unwrap(), data);
            }
        }
        15 => {
            let der = rustls_pki_types::CertificateDer::from(data);
            let _ = verify::verify_signing_leaf(&der);
        }
        16 => {
            // Alternate tag bytes and DER values: tag, value, tag, value, ...
            let (&tag, rest) = data.split_first().unwrap_or((&0x30, &[]));
            if let Ok(mut seq) = der::sequence(rest) {
                let mut tag = tag;
                while !seq.is_empty() {
                    let before = seq.rest().len();
                    match der::take(&mut seq, tag) {
                        Ok(value) => assert!(value.len() < before),
                        Err(_) => break,
                    }
                    tag = tag.wrapping_add(1);
                }
            }
        }
        17 => {
            if let Ok((content, typ)) = crypto::unpad(data) {
                assert_ne!(typ, 0);
                assert!(content.len() < data.len());
            }
        }
        _ => read_ops(data),
    }
}

/// Every extension must re-encode to its position in the original block.
fn check_extensions(block: &[u8], exts: &[msgs::Extension<'_>]) {
    let parts: Vec<Vec<u8>> = exts
        .iter()
        .map(|e| msgs::ext(e.typ, e.data).unwrap())
        .collect();
    assert_eq!(
        msgs::ext_block(&parts).unwrap(),
        block,
        "extension re-encoding"
    );
}

/// Interpret the input as a sequence of reader operations on itself.
fn read_ops(data: &[u8]) {
    let mut rd = Rd::new(data);
    while let Ok(op) = rd.u8() {
        let before = rd.rest().len();
        // Fixed-width reads either succeed or leave the reader unchanged.
        let atomic = match op % 6 {
            0 => Some(rd.u16().is_ok()),
            1 => Some(rd.u24().is_ok()),
            2 => rd.vec8().map(|_| ()).err().map(|_| true),
            3 => rd.vec16().map(|_| ()).err().map(|_| true),
            4 => Some(rd.take(usize::from(op)).is_ok()),
            _ => {
                let mut out = Vec::new();
                codec::put_u24(&mut out, before);
                assert_eq!(codec::u24_at(&out), before & 0x00ff_ffff);
                None
            }
        };
        if atomic == Some(false) {
            assert_eq!(rd.rest().len(), before, "failed read consumed input");
        }
        assert_eq!(rd.is_empty(), rd.rest().is_empty());
    }
}
