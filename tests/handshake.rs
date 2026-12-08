use std::io::{Read, Write};
use std::process::Command;
use std::sync::Arc;

use qum_rustls::pki_types::pem::PemObject;
use qum_rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use qum_rustls::{
    ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
    SupportedCipherSuite,
};

struct Identity {
    dir: std::path::PathBuf,
    ca: Vec<u8>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

fn openssl(args: &[&str]) {
    let output = Command::new("openssl")
        .args(args)
        .output()
        .expect("openssl");
    if !output.status.success() {
        panic!(
            "openssl {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

fn identity(alg: &str) -> Identity {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("qum_rustls-hs-{}-{alg}-{n}", std::process::id()));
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
    if alg == "rsa" {
        openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-sha256",
            "-nodes",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_crt.to_str().unwrap(),
            "-days",
            "30",
            "-subj",
            "/CN=qum-rustls-test-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ]);
        openssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-sha256",
            "-nodes",
            "-keyout",
            srv_key.to_str().unwrap(),
            "-out",
            srv_csr.to_str().unwrap(),
            "-subj",
            "/CN=localhost",
        ]);
    } else {
        let server_curve = if alg == "p384" {
            "ec_paramgen_curve:P-384"
        } else {
            "ec_paramgen_curve:P-256"
        };
        openssl(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-sha256",
            "-nodes",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_crt.to_str().unwrap(),
            "-days",
            "30",
            "-subj",
            "/CN=qum-rustls-test-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ]);
        openssl(&[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            server_curve,
            "-sha256",
            "-nodes",
            "-keyout",
            srv_key.to_str().unwrap(),
            "-out",
            srv_csr.to_str().unwrap(),
            "-subj",
            "/CN=localhost",
        ]);
    }
    openssl(&[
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
    ]);
    let ca = std::fs::read(ca_crt).unwrap();
    let chain = CertificateDer::pem_file_iter(&srv_crt)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(&srv_key).unwrap();
    Identity {
        dir,
        ca,
        chain,
        key,
    }
}

fn pair(
    id: &Identity,
    suites: Option<Vec<SupportedCipherSuite>>,
    groups: Option<Vec<NamedGroup>>,
    name: &str,
) -> (ClientConnection, ServerConnection) {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(&id.ca).unwrap())
        .unwrap();
    let client_cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut client_cfg = client_cfg;
    client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    if let Some(suites) = suites.clone() {
        client_cfg.cipher_suites = suites;
    }
    if let Some(groups) = groups.clone() {
        client_cfg.groups = groups;
    }
    let mut server = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(id.chain.clone(), id.key.clone_key())
        .unwrap();
    server.alpn_protocols = vec![b"http/1.1".to_vec(), b"h2".to_vec()];
    if let Some(suites) = suites {
        server.cipher_suites = suites;
    }
    if let Some(groups) = groups {
        server.groups = groups;
    }
    let client = ClientConnection::new(
        Arc::new(client_cfg),
        ServerName::try_from(name).unwrap().to_owned(),
    )
    .unwrap();
    let server = ServerConnection::new(Arc::new(server)).unwrap();
    (client, server)
}

fn push(dst: &mut impl Io, bytes: &[u8], bytewise: bool) -> Result<(), qum_rustls::Error> {
    if bytewise {
        for chunk in bytes.chunks(1) {
            let mut input = chunk;
            let n = dst.read_tls(&mut input).unwrap();
            assert_eq!(n, chunk.len());
        }
    } else {
        let mut rest = bytes;
        while !rest.is_empty() {
            let before = rest.len();
            let n = dst.read_tls(&mut rest).unwrap();
            assert!(n > 0);
            assert_eq!(rest.len(), before - n);
        }
    }
    dst.process_new_packets().map(|_| ())
}

trait Io {
    fn read_tls(&mut self, rd: &mut dyn Read) -> std::io::Result<usize>;
    fn process_new_packets(&mut self) -> Result<qum_rustls::IoState, qum_rustls::Error>;
}

impl Io for ClientConnection {
    fn read_tls(&mut self, rd: &mut dyn Read) -> std::io::Result<usize> {
        ClientConnection::read_tls(self, rd)
    }
    fn process_new_packets(&mut self) -> Result<qum_rustls::IoState, qum_rustls::Error> {
        ClientConnection::process_new_packets(self)
    }
}

impl Io for ServerConnection {
    fn read_tls(&mut self, rd: &mut dyn Read) -> std::io::Result<usize> {
        ServerConnection::read_tls(self, rd)
    }
    fn process_new_packets(&mut self) -> Result<qum_rustls::IoState, qum_rustls::Error> {
        ServerConnection::process_new_packets(self)
    }
}

fn drive(client: &mut ClientConnection, server: &mut ServerConnection, bytewise: bool) {
    for _ in 0..12 {
        let mut from_client = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut from_client).unwrap();
        }
        let mut from_server = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut from_server).unwrap();
        }
        if from_client.is_empty() && from_server.is_empty() {
            assert!(!client.is_handshaking() && !server.is_handshaking());
            return;
        }
        if !from_client.is_empty() {
            push(server, &from_client, bytewise).expect("server");
        }
        if !from_server.is_empty() {
            push(client, &from_server, bytewise).expect("client");
        }
    }
    panic!("handshake did not finish");
}

fn exchange(client: &mut ClientConnection, server: &mut ServerConnection) {
    client.writer().write_all(b"ping-from-client").unwrap();
    server.writer().write_all(b"pong-from-server").unwrap();
    drive(client, server, false);
    let mut got = [0u8; 16];
    assert_eq!(server.reader().read(&mut got).unwrap(), 16);
    assert_eq!(&got, b"ping-from-client");
    let mut got = [0u8; 16];
    assert_eq!(client.reader().read(&mut got).unwrap(), 16);
    assert_eq!(&got, b"pong-from-server");
}

#[test]
fn memory_default_hybrid_and_alpn() {
    let id = identity("rsa");
    let (mut client, mut server) = pair(&id, None, None, "localhost");
    drive(&mut client, &mut server, false);
    assert_eq!(
        client.protocol_version(),
        Some(qum_rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        server.protocol_version(),
        Some(qum_rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        client.negotiated_key_exchange_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        server.negotiated_key_exchange_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        client.negotiated_cipher_suite().unwrap().suite(),
        SupportedCipherSuite::TLS13_AES_128_GCM_SHA256.suite()
    );
    assert_eq!(client.alpn_protocol(), Some(b"http/1.1".as_slice()));
    assert_eq!(server.alpn_protocol(), Some(b"http/1.1".as_slice()));
    assert_eq!(server.server_name(), Some("localhost"));
    assert!(!client.peer_certificates().unwrap().is_empty());
    let mut material = [0u8; 32];
    client
        .export_keying_material(&mut material, b"EXPORTER-test", Some(b"ctx"))
        .unwrap();
    let mut other = [0u8; 32];
    server
        .export_keying_material(&mut other, b"EXPORTER-test", Some(b"ctx"))
        .unwrap();
    assert_eq!(material, other);
    exchange(&mut client, &mut server);
    let _ = std::fs::remove_dir_all(&id.dir);
}

#[test]
fn memory_each_suite_and_classical_group() {
    let id = identity("ecdsa");
    let suites = [
        SupportedCipherSuite::TLS13_AES_128_GCM_SHA256,
        SupportedCipherSuite::TLS13_AES_256_GCM_SHA384,
        SupportedCipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    let groups = [
        NamedGroup::X25519,
        NamedGroup::SECP256R1,
        NamedGroup::SECP384R1,
    ];
    for suite in suites {
        for group in groups {
            let (mut client, mut server) =
                pair(&id, Some(vec![suite]), Some(vec![group]), "localhost");
            drive(&mut client, &mut server, true);
            assert_eq!(client.negotiated_cipher_suite(), Some(suite));
            assert_eq!(server.negotiated_key_exchange_group(), Some(group));
            exchange(&mut client, &mut server);
        }
    }
    let _ = std::fs::remove_dir_all(&id.dir);
}

#[test]
fn rejects_wrong_server_name() {
    let id = identity("rsa");
    let (mut client, mut server) = pair(&id, None, Some(vec![NamedGroup::X25519]), "example.com");
    let mut failed = false;
    for _ in 0..12 {
        let mut from_client = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut from_client).unwrap();
        }
        let mut from_server = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut from_server).unwrap();
        }
        if from_client.is_empty() && from_server.is_empty() {
            break;
        }
        if !from_client.is_empty() && push(&mut server, &from_client, false).is_err() {
            failed = true;
            break;
        }
        if !from_server.is_empty() {
            if let Err(err) = push(&mut client, &from_server, false) {
                let text = err.to_string();
                assert!(
                    text.contains("not valid for the server name") || text.contains("certificate"),
                    "{text}"
                );
                failed = true;
                break;
            }
        }
    }
    assert!(failed, "expected the name check to fail");
    let _ = std::fs::remove_dir_all(&id.dir);
}

fn issue_cert(
    id: &Identity,
    csr: &str,
    issuer_cert: &str,
    issuer_key: &str,
    cert: &str,
    extensions: &str,
) -> CertificateDer<'static> {
    let extension_file = id.dir.join("issue.cnf");
    std::fs::write(&extension_file, extensions).unwrap();
    let csr = id.dir.join(csr);
    let issuer_cert = id.dir.join(issuer_cert);
    let issuer_key = id.dir.join(issuer_key);
    let cert = id.dir.join(cert);
    openssl(&[
        "x509",
        "-req",
        "-in",
        csr.to_str().unwrap(),
        "-CA",
        issuer_cert.to_str().unwrap(),
        "-CAkey",
        issuer_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        cert.to_str().unwrap(),
        "-days",
        "1",
        "-extfile",
        extension_file.to_str().unwrap(),
    ]);
    CertificateDer::from_pem_file(cert).unwrap()
}

fn verify_external_chain(
    id: &Identity,
    root: CertificateDer<'static>,
    chain: Vec<CertificateDer<'static>>,
) -> Result<(), qum_rustls::Error> {
    // The reference server can offer a signing key whose certificate lacks digitalSignature.
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, id.key.clone_key())
        .unwrap();
    let mut server = rustls::ServerConnection::new(Arc::new(config)).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(root).unwrap();
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut client =
        ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
            .unwrap();
    let mut hello = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut hello).unwrap();
    }
    let mut hello = hello.as_slice();
    while !hello.is_empty() {
        assert_ne!(server.read_tls(&mut hello).unwrap(), 0);
        server.process_new_packets().unwrap();
    }
    let mut flight = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut flight).unwrap();
    }
    push(&mut client, &flight, false)?;
    assert_eq!(
        client.handshake_kind(),
        Some(qum_rustls::HandshakeKind::Full)
    );
    let mut finished = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut finished).unwrap();
    }
    let mut finished = finished.as_slice();
    while !finished.is_empty() {
        assert_ne!(server.read_tls(&mut finished).unwrap(), 0);
        server.process_new_packets().unwrap();
    }
    assert!(!server.is_handshaking());
    Ok(())
}

const SERVER_EXTENSIONS: &str =
    "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n";

#[test]
fn signing_leaf_key_usage_is_checked_locally_and_on_the_wire() {
    let id = identity("ecdsa");
    let root = CertificateDer::from_pem_slice(&id.ca).unwrap();
    let unsuitable = issue_cert(
        &id,
        "server.csr",
        "ca.crt",
        "ca.key",
        "encipher-only.crt",
        &format!("{SERVER_EXTENSIONS}keyUsage=critical,keyEncipherment\n"),
    );
    let result = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![unsuitable.clone()], id.key.clone_key());
    assert!(
        matches!(result, Err(qum_rustls::Error::InvalidCertificate(qum_rustls::CertificateError::Other(msg))) if msg.contains("digitalSignature"))
    );
    let result = verify_external_chain(&id, root.clone(), vec![unsuitable]);
    assert!(
        matches!(result, Err(qum_rustls::Error::InvalidCertificate(qum_rustls::CertificateError::Other(msg))) if msg.contains("digitalSignature"))
    );

    let unrestricted = issue_cert(
        &id,
        "server.csr",
        "ca.crt",
        "ca.key",
        "no-key-usage.crt",
        SERVER_EXTENSIONS,
    );
    assert!(ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![unrestricted.clone()], id.key.clone_key())
        .is_ok());
    verify_external_chain(&id, root, vec![unrestricted]).unwrap();
    std::fs::remove_dir_all(&id.dir).unwrap();
}

#[test]
fn key_cert_sign_is_required_only_for_intermediates_on_a_verified_path() {
    let id = identity("ecdsa");
    let key = id.dir.join("issuer.key");
    let csr = id.dir.join("issuer.csr");
    openssl(&[
        "req",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        key.to_str().unwrap(),
        "-out",
        csr.to_str().unwrap(),
        "-subj",
        "/CN=Test Intermediate",
    ]);
    let restricted = issue_cert(
        &id,
        "issuer.csr",
        "ca.crt",
        "ca.key",
        "crl-issuer.crt",
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,cRLSign\n",
    );
    let permitted = issue_cert(
        &id,
        "issuer.csr",
        "ca.crt",
        "ca.key",
        "cert-issuer.crt",
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n",
    );
    let leaf = issue_cert(
        &id,
        "server.csr",
        "crl-issuer.crt",
        "issuer.key",
        "issued-leaf.crt",
        &format!("{SERVER_EXTENSIONS}keyUsage=critical,digitalSignature\n"),
    );
    let root = CertificateDer::from_pem_slice(&id.ca).unwrap();
    assert!(matches!(
        verify_external_chain(&id, root.clone(), vec![leaf.clone(), restricted.clone()]),
        Err(qum_rustls::Error::InvalidCertificate(_))
    ));
    verify_external_chain(&id, root, vec![leaf.clone(), restricted.clone(), permitted]).unwrap();
    verify_external_chain(&id, restricted, vec![leaf]).unwrap();
    std::fs::remove_dir_all(&id.dir).unwrap();
}

#[test]
fn p384_sec1_uses_the_matching_leaf_when_parameters_are_omitted() {
    let mut id = identity("p384");
    let key_path = id.dir.join("server.key");
    let sec1_path = id.dir.join("server-sec1.der");
    openssl(&[
        "ec",
        "-in",
        key_path.to_str().unwrap(),
        "-outform",
        "DER",
        "-out",
        sec1_path.to_str().unwrap(),
    ]);
    let full = std::fs::read(sec1_path).unwrap();
    assert_eq!(&full[..2], &[0x30, 0x81]);
    let body = &full[3..];
    assert_eq!(&body[..5], &[2, 1, 1, 4, 48]);
    let scalar_end = 5 + 48;
    assert_eq!(body[scalar_end], 0xa0);
    let public_start = scalar_end + 2 + usize::from(body[scalar_end + 1]);
    assert_eq!(body[public_start], 0xa1);

    for include_public in [true, false] {
        let public = if include_public {
            &body[public_start..]
        } else {
            &[]
        };
        let len = u8::try_from(scalar_end + public.len()).unwrap();
        let mut parameterless = if len < 128 {
            vec![0x30, len]
        } else {
            vec![0x30, 0x81, len]
        };
        parameterless.extend_from_slice(&body[..scalar_end]);
        parameterless.extend_from_slice(public);
        id.key = qum_rustls::pki_types::PrivateSec1KeyDer::from(parameterless).into();
        let (mut client, mut server) = pair(&id, None, None, "localhost");
        drive(&mut client, &mut server, false);
    }
    id.key = qum_rustls::pki_types::PrivateSec1KeyDer::from(full).into();
    let (mut client, mut server) = pair(&id, None, None, "localhost");
    drive(&mut client, &mut server, false);
    std::fs::remove_dir_all(&id.dir).unwrap();
}
