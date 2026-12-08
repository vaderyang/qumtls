//! Minimal HTTPS server.
//!
//! ```text
//! cargo run --example https_server -- 127.0.0.1:18443 cert.pem key.pem
//! ```
//!
//! The certificate must be a normal X.509 chain (end-entity first) with a
//! subjectAltName for the name clients will check. See the README for the
//! OpenSSL commands and for how to point a browser at this process.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;

use qumtls::pki_types::pem::PemObject;
use qumtls::pki_types::{CertificateDer, PrivateKeyDer};
use qumtls::{ServerConfig, ServerConnection, StreamOwned};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let addr = args.next().unwrap_or_else(|| "127.0.0.1:18443".to_string());
    let cert_path = args.next().expect("certificate PEM path");
    let key_path = args.next().expect("private key PEM path");

    let certs = CertificateDer::pem_file_iter(&cert_path)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(&key_path)?;
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let config = Arc::new(config);

    let listener = TcpListener::bind(&addr)?;
    eprintln!("https://{addr}  (HTTP/1.1, TLS 1.3)");
    for conn in listener.incoming() {
        let sock = conn?;
        let addr = sock.peer_addr().ok();
        let config = Arc::clone(&config);
        std::thread::spawn(move || {
            if let Err(err) = serve(config, sock) {
                eprintln!("connection {addr:?} failed: {err}");
            }
        });
    }
    Ok(())
}

fn serve(
    config: Arc<ServerConfig>,
    sock: std::net::TcpStream,
) -> Result<(), Box<dyn std::error::Error>> {
    let conn = ServerConnection::new(config)?;
    let mut tls = StreamOwned::new(conn, sock);
    let mut request = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        let n = tls.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        request.extend_from_slice(&buf[..n]);
        if request.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if request.len() > 64 * 1024 {
            break;
        }
    }
    let path = request_path(&request);
    let body = format!(
        "hello from qumtls\npath: {path}\nsni: {}\nalpn: {}\nsuite: {}\ngroup: {}\n",
        tls.conn.server_name().unwrap_or("-"),
        tls.conn
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .unwrap_or_else(|| "-".into()),
        tls.conn
            .negotiated_cipher_suite()
            .map(|s| s.to_string())
            .unwrap_or_else(|| "-".into()),
        tls.conn
            .negotiated_key_exchange_group()
            .map(|g| g.to_string())
            .unwrap_or_else(|| "-".into()),
    );
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    tls.write_all(header.as_bytes())?;
    tls.write_all(body.as_bytes())?;
    tls.flush()?;
    let qumtls::StreamOwned { mut conn, mut sock } = tls;
    conn.send_close_notify();
    while conn.wants_write() {
        let _ = conn.write_tls(&mut sock);
    }
    Ok(())
}

fn request_path(request: &[u8]) -> String {
    let line = request.split(|&b| b == b'\n').next().unwrap_or(b"");
    let mut parts = line.split(|&b| b == b' ');
    let _method = parts.next();
    parts
        .next()
        .map(|p| String::from_utf8_lossy(p).trim().to_string())
        .unwrap_or_else(|| "/".into())
}
