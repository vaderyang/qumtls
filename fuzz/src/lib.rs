//! Shared configurations and helpers for the qumtls fuzz targets.
use std::io::Read;
use std::sync::{Arc, LazyLock};

use qumtls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use qumtls::{
    ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
};

/// Test-only P-256 CA, a `localhost` leaf it issued (valid until 2126) and
/// the leaf's PKCS#8 key. These certificates carry no trust anywhere else.
pub const CA_DER: &[u8] = include_bytes!("../certs/ca.der");
pub const LEAF_DER: &[u8] = include_bytes!("../certs/server.der");
pub const LEAF_KEY: &[u8] = include_bytes!("../certs/server.key.der");

pub const GROUPS: [NamedGroup; 4] = [
    NamedGroup::X25519MLKEM768,
    NamedGroup::X25519,
    NamedGroup::SECP256R1,
    NamedGroup::SECP384R1,
];

/// Number of configuration variants: one per (group, cipher suite) pair,
/// followed by the default configuration that offers everything.
pub const VARIANTS: u8 = 13;

const ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];

fn roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(CA_DER.to_vec())).unwrap();
    roots
}

fn build_client(variant: u8) -> Arc<ClientConfig> {
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots())
        .with_no_client_auth();
    config.alpn_protocols = ALPN.iter().map(|p| p.to_vec()).collect();
    if variant < 12 {
        config.groups = vec![GROUPS[usize::from(variant / 3)]];
        config.cipher_suites = vec![config.cipher_suites[usize::from(variant % 3)]];
    }
    Arc::new(config)
}

fn build_server(variant: u8) -> Arc<ServerConfig> {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY.to_vec()));
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(LEAF_DER.to_vec())], key)
        .unwrap();
    config.alpn_protocols = ALPN.iter().rev().map(|p| p.to_vec()).collect();
    if variant < 12 {
        config.groups = vec![GROUPS[usize::from(variant / 3)]];
        config.cipher_suites = vec![config.cipher_suites[usize::from(variant % 3)]];
    }
    Arc::new(config)
}

static CLIENTS: LazyLock<Vec<Arc<ClientConfig>>> =
    LazyLock::new(|| (0..VARIANTS).map(build_client).collect());
static SERVERS: LazyLock<Vec<Arc<ServerConfig>>> =
    LazyLock::new(|| (0..VARIANTS).map(build_server).collect());

pub fn client(variant: u8) -> ClientConnection {
    let config = Arc::clone(&CLIENTS[usize::from(variant % VARIANTS)]);
    ClientConnection::new(config, ServerName::try_from("localhost").unwrap()).unwrap()
}

pub fn server(variant: u8) -> ServerConnection {
    ServerConnection::new(Arc::clone(&SERVERS[usize::from(variant % VARIANTS)])).unwrap()
}

/// The subset of the connection API that the harnesses drive.
pub trait Conn {
    fn read_tls(&mut self, rd: &mut dyn Read) -> std::io::Result<usize>;
    fn write_tls(&mut self, wr: &mut dyn std::io::Write) -> std::io::Result<usize>;
    fn process_new_packets(&mut self) -> Result<qumtls::IoState, qumtls::Error>;
    fn wants_write(&self) -> bool;
    fn is_handshaking(&self) -> bool;
    fn read_plaintext(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
    fn write_plaintext(&mut self, buf: &[u8]) -> std::io::Result<usize>;
}

macro_rules! conn {
    ($ty:ty) => {
        impl Conn for $ty {
            fn read_tls(&mut self, rd: &mut dyn Read) -> std::io::Result<usize> {
                <$ty>::read_tls(self, rd)
            }
            fn write_tls(&mut self, wr: &mut dyn std::io::Write) -> std::io::Result<usize> {
                <$ty>::write_tls(self, wr)
            }
            fn process_new_packets(&mut self) -> Result<qumtls::IoState, qumtls::Error> {
                <$ty>::process_new_packets(self)
            }
            fn wants_write(&self) -> bool {
                <$ty>::wants_write(self)
            }
            fn is_handshaking(&self) -> bool {
                <$ty>::is_handshaking(self)
            }
            fn read_plaintext(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                std::io::Read::read(&mut self.reader(), buf)
            }
            fn write_plaintext(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                std::io::Write::write(&mut self.writer(), buf)
            }
        }
    };
}

conn!(ClientConnection);
conn!(ServerConnection);

/// Drain every queued TLS byte.
pub fn take_output(conn: &mut impl Conn) -> Vec<u8> {
    let mut out = Vec::new();
    while conn.wants_write() {
        let n = conn.write_tls(&mut out).unwrap();
        assert!(n > 0, "write_tls made no progress");
    }
    out
}

/// Feed `wire` through `read_tls` in reads of at most `chunk` bytes, calling
/// `process_new_packets` after each read. Plaintext is consumed so that the
/// receive buffer never blocks progress. Returns the first protocol error.
pub fn feed(conn: &mut impl Conn, mut wire: &[u8], chunk: usize) -> Result<(), qumtls::Error> {
    let mut sink = [0u8; 4096];
    let mut stalled = false;
    while !wire.is_empty() {
        let len = wire.len().min(chunk.max(1));
        let mut piece = &wire[..len];
        match conn.read_tls(&mut piece) {
            // The peer closed the connection; later bytes are never read.
            Ok(0) => return conn.process_new_packets().map(|_| ()),
            Ok(n) => {
                assert!(n <= len, "read_tls returned {n} for {len} bytes");
                wire = &wire[n..];
                stalled = false;
            }
            // A failed connection must keep reporting its error below. A
            // full buffer gets one retry after processing and draining.
            Err(_) if stalled => return conn.process_new_packets().map(|_| ()),
            Err(_) => stalled = true,
        }
        conn.process_new_packets()?;
        while conn.read_plaintext(&mut sink).is_ok_and(|n| n > 0) {}
    }
    Ok(())
}

/// Plaintext handshake records carrying `msg`, split at 16 KiB.
pub fn handshake_records(msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in msg.chunks(1 << 14) {
        out.extend_from_slice(&[22, 3, 3]);
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

/// Split a sequence of handshake messages at their length prefixes.
pub fn split_handshake(mut bytes: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while bytes.len() >= 4 {
        let len =
            (usize::from(bytes[1]) << 16) | (usize::from(bytes[2]) << 8) | usize::from(bytes[3]);
        let (msg, rest) = bytes.split_at((4 + len).min(bytes.len()));
        out.push(msg);
        bytes = rest;
    }
    out
}

/// A client that has sent its ClientHello, the server that answered it, and
/// the server's plaintext ServerHello, EncryptedExtensions, Certificate,
/// CertificateVerify and Finished messages.
pub fn server_flight(variant: u8) -> (ClientConnection, ServerConnection, Vec<Vec<u8>>) {
    let mut client = client(variant);
    let mut server = server(variant);
    let hello = take_output(&mut client);
    feed(&mut server, &hello, usize::MAX).expect("server accepts ClientHello");
    let transcript = qumtls::fuzzing::server_transcript(&server);
    let messages: Vec<Vec<u8>> = split_handshake(transcript)
        .into_iter()
        .skip(1)
        .map(<[u8]>::to_vec)
        .collect();
    assert_eq!(messages.len(), 5, "server flight");
    (client, server, messages)
}
