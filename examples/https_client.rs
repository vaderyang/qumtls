//! Minimal HTTPS client.
//!
//! ```text
//! cargo run --example https_client -- localhost:18443 ca.pem
//! ```

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use qumtls::pki_types::pem::PemObject;
use qumtls::pki_types::{CertificateDer, ServerName};
use qumtls::{ClientConfig, ClientConnection, RootCertStore, Stream};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let target = args.next().unwrap_or_else(|| "127.0.0.1:18443".to_string());
    let ca_path = args.next().expect("CA or server certificate PEM path");
    let host = target.split(':').next().unwrap_or("localhost");

    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(&ca_path)? {
        roots.add(cert?)?;
    }
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = ServerName::try_from(host)?.to_owned();
    let mut conn = ClientConnection::new(Arc::new(config), name)?;
    let mut sock = TcpStream::connect(&target)?;
    let mut tls = Stream::new(&mut conn, &mut sock);
    let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    tls.write_all(request.as_bytes())?;
    let mut response = Vec::new();
    tls.read_to_end(&mut response)?;
    print!("{}", String::from_utf8_lossy(&response));
    eprintln!(
        "suite {} group {:?} alpn {:?}",
        conn.negotiated_cipher_suite()
            .map(|s| s.to_string())
            .unwrap_or_else(|| "-".into()),
        conn.negotiated_key_exchange_group(),
        conn.alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned())
    );
    Ok(())
}
