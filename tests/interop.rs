//! Standard-peer interoperability. System OpenSSL and curl exercise
//! classical TLS 1.3. `OPENSSL_PQC`, or `/tmp/openssl-pqc/bin/openssl` when
//! that binary exists, exercises X25519MLKEM768.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use qumtls::pki_types::pem::PemObject;
use qumtls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use qumtls::{
    ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
    Stream, StreamOwned, SupportedCipherSuite,
};

struct Identity {
    dir: PathBuf,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

fn openssl_bin() -> &'static str {
    "openssl"
}

fn run(bin: &str, args: &[&str]) {
    let output = Command::new(bin).args(args).output().expect(bin);
    if !output.status.success() {
        panic!(
            "{bin} {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

fn identity(kind: &str) -> Identity {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("qumtls-interop-{}-{kind}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ca_key = dir.join("ca.key");
    let ca_crt = dir.join("ca.crt");
    let srv_key = dir.join("server.key");
    let srv_csr = dir.join("server.csr");
    let srv_crt = dir.join("server.crt");
    let ext = dir.join("ext.cnf");
    std::fs::write(
        &ext,
        "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();
    let (newkey, extra): (&[&str], &[&str]) = if kind == "ecdsa" {
        (
            &["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
            &[],
        )
    } else {
        (&["-newkey", "rsa:2048"], &[])
    };
    let _ = extra;
    let mut ca_args = vec![
        "req",
        "-x509",
        "-sha256",
        "-nodes",
        "-days",
        "30",
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca_crt.to_str().unwrap(),
        "-subj",
        "/CN=qumtls-test-ca",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ];
    ca_args.splice(2..2, newkey.iter().copied());
    run(openssl_bin(), &ca_args);
    let mut csr_args = vec![
        "req",
        "-sha256",
        "-nodes",
        "-keyout",
        srv_key.to_str().unwrap(),
        "-out",
        srv_csr.to_str().unwrap(),
        "-subj",
        "/CN=localhost",
    ];
    csr_args.splice(1..1, newkey.iter().copied());
    run(openssl_bin(), &csr_args);
    run(
        openssl_bin(),
        &[
            "x509",
            "-req",
            "-in",
            srv_csr.to_str().unwrap(),
            "-CA",
            ca_crt.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            srv_crt.to_str().unwrap(),
            "-days",
            "30",
            "-extfile",
            ext.to_str().unwrap(),
        ],
    );
    let chain = CertificateDer::pem_file_iter(&srv_crt)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(&srv_key).unwrap();
    Identity { dir, chain, key }
}

struct Report {
    sni: Option<String>,
    alpn: Option<Vec<u8>>,
    suite: String,
    group: String,
    saw_request: bool,
}

fn serve(
    id: &Identity,
    groups: Option<Vec<NamedGroup>>,
    suites: Option<Vec<SupportedCipherSuite>>,
) -> (u16, thread::JoinHandle<Report>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let chain = id.chain.clone();
    let key = id.key.clone_key();
    let handle = thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        sock.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        let mut config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec(), b"h2".to_vec()];
        if let Some(groups) = groups {
            config.groups = groups;
        }
        if let Some(suites) = suites {
            config.cipher_suites = suites;
        }
        let conn = ServerConnection::new(Arc::new(config)).unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        let mut req = Vec::new();
        let mut buf = [0u8; 2048];
        loop {
            match tls.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    req.extend_from_slice(&buf[..n]);
                    if req.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(err) => panic!("server read failed: {err}"),
            }
        }
        let body = b"hello from qumtls\n";
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        tls.write_all(header.as_bytes()).unwrap();
        tls.write_all(body).unwrap();
        tls.flush().unwrap();
        let qumtls::StreamOwned { mut conn, mut sock } = tls;
        conn.send_close_notify();
        while conn.wants_write() {
            conn.write_tls(&mut sock).ok();
        }
        Report {
            sni: conn.server_name().map(str::to_string),
            alpn: conn.alpn_protocol().map(|p| p.to_vec()),
            suite: conn.negotiated_cipher_suite().unwrap().to_string(),
            group: conn.negotiated_key_exchange_group().unwrap().to_string(),
            saw_request: req.windows(4).any(|w| w == b"GET ".as_slice())
                || req.windows(3).any(|w| w == b"GET".as_slice()),
        }
    });
    (port, handle)
}

fn openssl_client(
    bin: &str,
    port: u16,
    ca: &Path,
    groups: Option<&str>,
    alpn: &str,
) -> (String, String) {
    let mut args = vec![
        "s_client".to_string(),
        "-connect".into(),
        format!("127.0.0.1:{port}"),
        "-servername".into(),
        "localhost".into(),
        "-tls1_3".into(),
        "-alpn".into(),
        alpn.into(),
        "-CAfile".into(),
        ca.display().to_string(),
        "-verify_return_error".into(),
        "-ign_eof".into(),
        "-brief".into(),
    ];
    if let Some(groups) = groups {
        args.push("-groups".into());
        args.push(groups.into());
    }
    let mut child = Command::new(bin)
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let stdout_thread = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let stderr_thread = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf);
        buf
    });
    stdin
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let _ = stdin.flush();
    thread::sleep(Duration::from_millis(400));
    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
    let stdout = String::from_utf8_lossy(&stdout_thread.join().unwrap()).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_thread.join().unwrap()).into_owned();
    if !stdout.contains("hello from qumtls") || !stderr.contains("TLSv1.3") {
        panic!("openssl s_client failed\nstdout:\n{stdout}\nstderr:\n{stderr}");
    }
    (stdout, stderr)
}

#[test]
fn openssl_curl_and_rustls_clients() {
    let id = identity("rsa");
    let ca = id.dir.join("ca.crt");

    let (port, handle) = serve(&id, Some(vec![NamedGroup::X25519]), None);
    let (_out, err) = openssl_client(openssl_bin(), port, &ca, None, "http/1.1");
    let report = handle.join().unwrap();
    println!(
        "peer=openssl s_client suite={} group={} alpn={:?} sni={:?}",
        report.suite, report.group, report.alpn, report.sni
    );
    println!("openssl stderr: {err}");
    assert!(report.saw_request);
    assert_eq!(report.sni.as_deref(), Some("localhost"));
    assert_eq!(report.alpn.as_deref(), Some(b"http/1.1".as_slice()));
    assert!(err.contains("TLSv1.3"), "{err}");
    assert!(
        err.to_ascii_lowercase().contains("verify") || err.contains("Verification"),
        "{err}"
    );
    assert!(report.group.contains("x25519"), "{}", report.group);

    let (port, handle) = serve(&id, Some(vec![NamedGroup::X25519]), None);
    let curl = Command::new("curl")
        .args([
            "--cacert",
            ca.to_str().unwrap(),
            "--http1.1",
            "-sS",
            "--max-time",
            "8",
            "--resolve",
            &format!("localhost:{port}:127.0.0.1"),
            &format!("https://localhost:{port}/"),
        ])
        .output()
        .unwrap();
    let body = String::from_utf8_lossy(&curl.stdout);
    let curl_err = String::from_utf8_lossy(&curl.stderr);
    assert!(
        curl.status.success() && body.contains("hello from qumtls"),
        "curl failed: {body} {curl_err}"
    );
    let report = handle.join().unwrap();
    println!(
        "peer=curl suite={} group={} alpn={:?} sni={:?}",
        report.suite, report.group, report.alpn, report.sni
    );
    assert_eq!(report.sni.as_deref(), Some("localhost"));
    assert_eq!(report.alpn.as_deref(), Some(b"http/1.1".as_slice()));

    let (port, handle) = serve(&id, None, None);
    let ca_der = CertificateDer::from_pem_slice(std::fs::read(&ca).unwrap().as_slice()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_der).unwrap();
    let mut client_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let name = rustls::pki_types::ServerName::try_from("localhost")
        .unwrap()
        .to_owned();
    let mut conn = rustls::ClientConnection::new(Arc::new(client_cfg), name).unwrap();
    let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    sock.set_write_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut resp = Vec::new();
    tls.read_to_end(&mut resp).unwrap();
    let expected = b"hello from qumtls\n";
    assert!(resp.windows(expected.len()).any(|w| w == expected));
    assert_eq!(conn.alpn_protocol(), Some(b"http/1.1".as_slice()));
    assert_eq!(
        conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    let report = handle.join().unwrap();
    println!(
        "peer=rustls suite={} group={} alpn={:?} sni={:?} rustls_suite={:?}",
        report.suite,
        report.group,
        report.alpn,
        report.sni,
        conn.negotiated_cipher_suite()
    );
    assert_eq!(report.sni.as_deref(), Some("localhost"));

    let _ = std::fs::remove_dir_all(&id.dir);
}

#[test]
fn openssl_each_cipher_suite_and_ecdsa() {
    let id = identity("ecdsa");
    let ca = id.dir.join("ca.crt");
    for suite in [
        SupportedCipherSuite::TLS13_AES_128_GCM_SHA256,
        SupportedCipherSuite::TLS13_AES_256_GCM_SHA384,
        SupportedCipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    ] {
        let (port, handle) = serve(&id, Some(vec![NamedGroup::X25519]), Some(vec![suite]));
        let (_out, err) = openssl_client(openssl_bin(), port, &ca, Some("X25519"), "http/1.1");
        let report = handle.join().unwrap();
        println!(
            "peer=openssl suite={} group={} stderr_has_suite={}",
            report.suite,
            report.group,
            err.contains(&report.suite)
        );
        assert_eq!(report.suite, suite.to_string());
        assert!(err.contains(&report.suite), "{err}");
    }
    let _ = std::fs::remove_dir_all(&id.dir);
}

#[test]
fn our_client_against_openssl_server() {
    let id = identity("rsa");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let mut child = Command::new(openssl_bin())
        .args([
            "s_server",
            "-accept",
            &port.to_string(),
            "-cert",
            id.dir.join("server.crt").to_str().unwrap(),
            "-key",
            id.dir.join("server.key").to_str().unwrap(),
            "-tls1_3",
            "-alpn",
            "http/1.1",
            "-www",
            "-naccept",
            "1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = std::time::Instant::now();
    let mut sock = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(sock) => break sock,
            Err(err) if start.elapsed() < Duration::from_secs(3) => {
                thread::sleep(Duration::from_millis(30));
                let _ = err;
            }
            Err(err) => panic!("connect to openssl s_server: {err}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    sock.set_write_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(
            CertificateDer::from_pem_slice(&std::fs::read(id.dir.join("ca.crt")).unwrap()).unwrap(),
        )
        .unwrap();
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.groups = vec![NamedGroup::X25519, NamedGroup::SECP256R1];
    let mut conn = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("localhost").unwrap().to_owned(),
    )
    .unwrap();
    let text = {
        let mut tls = Stream::new(&mut conn, &mut sock);
        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        read_some(&mut tls)
    };
    assert!(
        text.contains("Ciphersuite") || text.contains("TLSv1.3") || text.contains("Cipher"),
        "{text}"
    );
    println!(
        "peer=openssl s_server client_suite={} alpn={:?} body_prefix={}",
        conn.negotiated_cipher_suite().unwrap(),
        conn.alpn_protocol(),
        text.chars().take(180).collect::<String>()
    );
    assert_eq!(
        conn.protocol_version(),
        Some(qumtls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(conn.alpn_protocol(), Some(b"http/1.1".as_slice()));
    drop(sock);
    thread::sleep(Duration::from_millis(200));
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&id.dir);
}

fn read_some(tls: &mut impl Read) -> String {
    let mut resp = Vec::new();
    let mut buf = [0u8; 1024];
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    while std::time::Instant::now() < deadline && resp.len() < 12_000 {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => resp.extend_from_slice(&buf[..n]),
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                if !resp.is_empty() {
                    break;
                }
            }
            Err(err) => panic!("read failed after {} bytes: {err}", resp.len()),
        }
        if resp.windows(12).any(|w| w.eq_ignore_ascii_case(b"</html>")) {
            break;
        }
    }
    String::from_utf8_lossy(&resp).into_owned()
}

fn pqc_openssl() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("OPENSSL_PQC") {
        let path = PathBuf::from(path);
        if path.exists() {
            return Some(path);
        }
    }
    let fallback = PathBuf::from("/tmp/openssl-pqc/bin/openssl");
    fallback.exists().then_some(fallback)
}

#[test]
fn x25519mlkem768_against_openssl_35() {
    let Some(bin) = pqc_openssl() else {
        eprintln!("skip: no OpenSSL with X25519MLKEM768 (set OPENSSL_PQC)");
        return;
    };
    let id = identity("ecdsa");
    let ca = id.dir.join("ca.crt");
    let bin_str = bin.to_str().unwrap();

    let (port, handle) = serve(&id, Some(vec![NamedGroup::X25519MLKEM768]), None);
    let (_out, err) = openssl_client(bin_str, port, &ca, Some("X25519MLKEM768"), "h2,http/1.1");
    let report = handle.join().unwrap();
    println!(
        "peer=openssl-3.5 s_client suite={} group={} alpn={:?} sni={:?}",
        report.suite, report.group, report.alpn, report.sni
    );
    println!("pqc openssl stderr: {err}");
    assert!(report.group.contains("X25519MLKEM768"), "{}", report.group);
    assert!(err.contains("X25519MLKEM768"), "{err}");
    assert_eq!(report.alpn.as_deref(), Some(b"http/1.1".as_slice()));
    assert_eq!(report.sni.as_deref(), Some("localhost"));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let mut child = Command::new(bin_str)
        .args([
            "s_server",
            "-accept",
            &port.to_string(),
            "-cert",
            id.dir.join("server.crt").to_str().unwrap(),
            "-key",
            id.dir.join("server.key").to_str().unwrap(),
            "-tls1_3",
            "-groups",
            "X25519MLKEM768",
            "-alpn",
            "http/1.1",
            "-www",
            "-naccept",
            "1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = std::time::Instant::now();
    let mut sock = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(sock) => break sock,
            Err(_) if start.elapsed() < Duration::from_secs(3) => {
                thread::sleep(Duration::from_millis(30));
            }
            Err(err) => panic!("{err}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    sock.set_write_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(&std::fs::read(&ca).unwrap()).unwrap())
        .unwrap();
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.groups = vec![NamedGroup::X25519MLKEM768];
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut conn = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("localhost").unwrap().to_owned(),
    )
    .unwrap();
    let text = {
        let mut tls = Stream::new(&mut conn, &mut sock);
        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        read_some(&mut tls)
    };
    assert!(
        text.contains("Ciphersuite")
            || text.contains("TLSv1.3")
            || text.contains("Cipher")
            || text.contains("X25519"),
        "{text}"
    );
    println!(
        "peer=openssl-3.5 s_server suite={} group={:?}",
        conn.negotiated_cipher_suite().unwrap(),
        conn.negotiated_key_exchange_group()
    );
    assert_eq!(
        conn.negotiated_key_exchange_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    drop(sock);
    thread::sleep(Duration::from_millis(200));
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&id.dir);
}
