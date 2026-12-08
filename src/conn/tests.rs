use super::*;
use crate::pki_types::pem::PemObject;
use crate::{CertificateError, RootCertStore, Stream, StreamOwned};
use std::io::{Cursor, ErrorKind};
use std::process::Command;
use std::sync::OnceLock;

fn configs() -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    static CONFIGS: OnceLock<(Arc<ClientConfig>, Arc<ServerConfig>)> = OnceLock::new();
    CONFIGS
        .get_or_init(|| {
            let dir = std::env::temp_dir()
                .join(format!("qum-rustls-record-tests-{}", std::process::id()));
            std::fs::create_dir(&dir).unwrap();
            let output = Command::new("openssl")
                .current_dir(&dir)
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                    "-nodes",
                    "-keyout",
                    "key.pem",
                    "-out",
                    "cert.pem",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=localhost",
                    "-addext",
                    "basicConstraints=CA:FALSE",
                    "-addext",
                    "keyUsage=critical,digitalSignature",
                    "-addext",
                    "subjectAltName=DNS:localhost,IP:127.0.0.1",
                ])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let cert = CertificateDer::from_pem_file(dir.join("cert.pem")).unwrap();
            let key = crate::PrivateKeyDer::from_pem_file(dir.join("key.pem")).unwrap();
            std::fs::remove_dir_all(dir).unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(cert.clone()).unwrap();
            let mut client = ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let mut server = ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap();
            client.groups = vec![NamedGroup::X25519];
            server.groups = client.groups.clone();
            (Arc::new(client), Arc::new(server))
        })
        .clone()
}

fn pair() -> (ClientConnection, ServerConnection) {
    let (client, server) = configs();
    let client = ClientConnection::new(client, ServerName::try_from("localhost").unwrap()).unwrap();
    (client, ServerConnection::new(server).unwrap())
}

fn connected() -> (ClientConnection, ServerConnection) {
    let (mut client, mut server) = pair();
    transfer(&mut client.core, &mut server.core);
    transfer(&mut server.core, &mut client.core);
    transfer(&mut client.core, &mut server.core);
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(server.handshake_kind(), Some(HandshakeKind::Full));
    (client, server)
}

fn outgoing(conn: &mut Core) -> Vec<u8> {
    let mut tls = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut tls).unwrap();
    }
    tls
}

fn inject(conn: &mut Core, mut tls: &[u8]) -> Result<IoState> {
    while !tls.is_empty() {
        assert!(conn.read_tls(&mut tls).unwrap() > 0);
    }
    conn.process_new_packets()
}

fn transfer(sender: &mut Core, receiver: &mut Core) -> IoState {
    inject(receiver, &outgoing(sender)).unwrap()
}

fn plaintext_record(typ: u8, payload: &[u8]) -> Vec<u8> {
    let [hi, lo] = u16::try_from(payload.len()).unwrap().to_be_bytes();
    let mut record = vec![typ, 3, 3, hi, lo];
    record.extend_from_slice(payload);
    record
}

fn take_record(wire: &[u8]) -> (&[u8], &[u8]) {
    let len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
    wire.split_at(RECORD_HEADER_LEN + len)
}

fn protected(conn: &mut Core, typ: u8, payload: &[u8]) -> Vec<u8> {
    conn.write_key.as_mut().unwrap().seal(typ, payload).unwrap()
}

fn assert_alert(receiver: &mut Core, sender: &mut Core, expected: AlertDescription) {
    let error = inject(receiver, &outgoing(sender)).unwrap_err();
    assert!(
        matches!(error, Error::AlertReceived(desc) if desc == expected),
        "{error:?}"
    );
}

fn assert_plaintext_alert(conn: &mut Core, alert: AlertDescription) {
    assert!(outgoing(conn).ends_with(&plaintext_record(CONTENT_ALERT, &[2, alert.as_u8()])));
}

// Deliver ServerHello and CCS, then expose the server's still-pending encrypted flight.
fn before_encrypted_extensions() -> (ClientConnection, ServerConnection, TrafficKey, Vec<u8>) {
    let (mut client, mut server) = pair();
    transfer(&mut client.core, &mut server.core);
    let flight = outgoing(&mut server.core);
    let (hello, tail) = take_record(&flight);
    let (ccs, sealed) = take_record(tail);
    inject(&mut client.core, hello).unwrap();
    inject(&mut client.core, ccs).unwrap();
    let suite = client.core.suite.unwrap();
    let secret = &client.core.ks.as_ref().unwrap().server_hs;
    let mut reader = TrafficKey::from_secret(suite, secret).unwrap();
    let writer = TrafficKey::from_secret(suite, secret).unwrap();
    let mut body = sealed[RECORD_HEADER_LEN..].to_vec();
    let len = reader
        .open(&sealed[..RECORD_HEADER_LEN], &mut body)
        .unwrap();
    let (handshake, typ) = crypto::unpad(&body[..len]).unwrap();
    assert_eq!(typ, CONTENT_HANDSHAKE);
    (client, server, writer, handshake.to_vec())
}

fn take_handshake(wire: &[u8]) -> (&[u8], &[u8]) {
    wire.split_at(4 + codec::u24_at(&wire[1..4]))
}

const CLOSE: &[u8] = &[1, 0];

#[derive(Default)]
struct MemoryIo {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
    flushed: usize,
    require_flush_before_read: bool,
    read_end: Option<ErrorKind>,
    write_budget: Option<usize>,
    write_error: Option<ErrorKind>,
    flush_error: Option<ErrorKind>,
}

impl MemoryIo {
    fn with_input(input: Vec<u8>) -> Self {
        Self {
            input: Cursor::new(input),
            ..Self::default()
        }
    }
}

impl Read for MemoryIo {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        if self.require_flush_before_read {
            assert_eq!(
                self.flushed,
                self.output.len(),
                "outgoing flight must be flushed before reading"
            );
        }
        let n = self.input.read(data)?;
        if n == 0 {
            if let Some(err) = self.read_end {
                return Err(err.into());
            }
        }
        Ok(n)
    }
}

impl Write for MemoryIo {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = match &mut self.write_budget {
            Some(0) => return Err(self.write_error.unwrap_or(ErrorKind::WouldBlock).into()),
            Some(room) => {
                let n = (*room).min(data.len());
                *room -= n;
                n
            }
            None => data.len(),
        };
        self.output.write(&data[..n])
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(err) = self.flush_error {
            return Err(err.into());
        }
        self.flushed = self.output.len();
        Ok(())
    }
}

#[test]
fn plaintext_alert_after_read_keys_is_rejected() {
    let (mut client, mut server) = connected();
    let mut wire = protected(&mut server.core, CONTENT_APP, b"prefix");
    wire.extend_from_slice(&plaintext_record(CONTENT_ALERT, CLOSE));
    let mut transport = MemoryIo::with_input(wire);
    let error = Stream::new(&mut client, &mut transport)
        .read(&mut [0; 16])
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    assert!(matches!(
        client.process_new_packets(),
        Err(Error::InappropriateMessage)
    ));
    assert!(!client.core.read_closed);
    let mut data = [0; 6];
    client.reader().read_exact(&mut data).unwrap();
    assert_eq!(&data, b"prefix");
    assert!(matches!(
        inject(&mut server.core, &transport.output),
        Err(Error::AlertReceived(AlertDescription::UnexpectedMessage))
    ));

    let (mut client, _, _, _) = before_encrypted_extensions();
    let forged = plaintext_record(CONTENT_ALERT, &[2, AlertDescription::InternalError.as_u8()]);
    assert!(matches!(
        inject(&mut client.core, &forged),
        Err(Error::InappropriateMessage)
    ));
}

#[test]
fn early_close_notify_fails_complete_io_and_stream() {
    let close = plaintext_record(CONTENT_ALERT, CLOSE);
    let (mut client, _) = pair();
    client.writer().write_all(b"queued").unwrap();
    let mut transport = MemoryIo::with_input(close.clone());
    let err = client.complete_io(&mut transport).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(matches!(
        client.process_new_packets(),
        Err(Error::AlertReceived(AlertDescription::CloseNotify))
    ));
    assert!(client.core.pending_app.is_empty());
    assert_eq!(
        client.reader().read(&mut [0]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(take_record(&transport.output).1, []);

    let (mut client, _) = pair();
    let mut transport = MemoryIo::with_input(close.clone());
    assert_eq!(
        Stream::new(&mut client, &mut transport)
            .write(b"queued")
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidData
    );
    assert!(client.core.pending_app.is_empty());
    let (client, _) = pair();
    let mut tls = StreamOwned::new(client, MemoryIo::with_input(close));
    assert_eq!(
        tls.read(&mut [0]).unwrap_err().kind(),
        ErrorKind::InvalidData
    );

    let (mut client, mut server, _, _) = before_encrypted_extensions();
    server.writer().write_all(b"queued").unwrap();
    let close = protected(&mut client.core, CONTENT_ALERT, CLOSE);
    let mut transport = MemoryIo::with_input(close);
    assert_eq!(
        server.complete_io(&mut transport).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert!(server.core.pending_app.is_empty());
    assert!(transport.output.is_empty());
    assert!(!server.core.read_closed);
}

#[test]
fn authenticated_close_discards_trailing_records_and_preserves_half_close() {
    let (mut client, mut server) = connected();
    let mut wire = protected(&mut server.core, CONTENT_APP, b"prefix");
    wire.extend(protected(&mut server.core, CONTENT_ALERT, CLOSE));
    wire.extend(protected(&mut server.core, CONTENT_APP, b"discarded"));
    let state = inject(&mut client.core, &wire).unwrap();
    assert!(state.peer_has_closed());
    assert_eq!(state.plaintext_bytes_to_read(), 6);
    let mut data = Vec::new();
    client.reader().read_to_end(&mut data).unwrap();
    assert_eq!(data, b"prefix");
    let mut trailing = wire.as_slice();
    assert_eq!(client.read_tls(&mut trailing).unwrap(), 0);
    assert_eq!(trailing, wire);
    assert!(client.core.incoming.is_empty());

    client.writer().write_all(b"opposite direction").unwrap();
    client.send_close_notify();
    let bytes = client.process_new_packets().unwrap().tls_bytes_to_write();
    client.send_close_notify();
    assert_eq!(
        client.process_new_packets().unwrap().tls_bytes_to_write(),
        bytes
    );
    assert_eq!(
        client.writer().write(b"closed").unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
    assert!(transfer(&mut client.core, &mut server.core).peer_has_closed());
    let mut data = Vec::new();
    server.reader().read_to_end(&mut data).unwrap();
    assert_eq!(data, b"opposite direction");
}

#[test]
fn local_close_during_handshake_discards_queued_plaintext() {
    let (mut client, mut server, _, _) = before_encrypted_extensions();
    client.writer().write_all(b"queued").unwrap();
    client.send_close_notify();
    assert!(client.core.pending_app.is_empty());
    assert_eq!(
        client.writer().write(b"later").unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
    assert_alert(
        &mut server.core,
        &mut client.core,
        AlertDescription::CloseNotify,
    );
    assert!(!server.core.read_closed);
    assert_eq!(
        client
            .complete_io(&mut MemoryIo::default())
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidData
    );
}

#[test]
fn key_changing_handshake_messages_end_on_record_boundaries() {
    let (mut client, mut server) = pair();
    let hello = outgoing(&mut client.core);
    let mut content = hello[RECORD_HEADER_LEN..].to_vec();
    content.push(HS_CLIENT_HELLO);
    assert!(matches!(
        inject(
            &mut server.core,
            &plaintext_record(CONTENT_HANDSHAKE, &content)
        ),
        Err(Error::InappropriateMessage)
    ));
    assert_plaintext_alert(&mut server.core, AlertDescription::UnexpectedMessage);

    let (mut client, mut server) = pair();
    transfer(&mut client.core, &mut server.core);
    let flight = outgoing(&mut server.core);
    let (server_hello, _) = take_record(&flight);
    let mut content = server_hello[RECORD_HEADER_LEN..].to_vec();
    content.extend(msgs::build_encrypted_extensions(&[]).unwrap());
    assert!(matches!(
        inject(
            &mut client.core,
            &plaintext_record(CONTENT_HANDSHAKE, &content)
        ),
        Err(Error::InappropriateMessage)
    ));
    assert_plaintext_alert(&mut client.core, AlertDescription::UnexpectedMessage);

    let (mut client, mut server, mut key, mut flight) = before_encrypted_extensions();
    flight.extend(valid_ticket());
    let wire = key.seal(CONTENT_HANDSHAKE, &flight).unwrap();
    assert!(matches!(
        inject(&mut client.core, &wire),
        Err(Error::InappropriateMessage)
    ));
    assert_eq!(client.handshake_kind(), None);
    assert_eq!(client.tls13_tickets_received(), 0);
    assert_alert(
        &mut server.core,
        &mut client.core,
        AlertDescription::UnexpectedMessage,
    );
}

#[test]
fn incomplete_handshakes_reject_interleaved_content() {
    for (typ, payload) in [(CONTENT_CCS, &[1][..]), (CONTENT_ALERT, CLOSE)] {
        let (mut client, mut server) = pair();
        let hello = outgoing(&mut client.core);
        inject(
            &mut server.core,
            &plaintext_record(CONTENT_HANDSHAKE, &hello[RECORD_HEADER_LEN..10]),
        )
        .unwrap();
        assert!(matches!(
            server.core.hs_protection,
            Some(Protection::Plaintext)
        ));
        assert!(matches!(
            inject(&mut server.core, &plaintext_record(typ, payload)),
            Err(Error::InappropriateMessage)
        ));
        assert_plaintext_alert(&mut server.core, AlertDescription::UnexpectedMessage);
    }
    for (typ, payload) in [(CONTENT_APP, b"data".as_slice()), (CONTENT_ALERT, CLOSE)] {
        let (mut client, mut server) = connected();
        let ticket_start = protected(&mut server.core, CONTENT_HANDSHAKE, &valid_ticket()[..2]);
        inject(&mut client.core, &ticket_start).unwrap();
        assert!(matches!(
            client.core.hs_protection,
            Some(Protection::Application)
        ));
        let other = protected(&mut server.core, typ, payload);
        assert!(matches!(
            inject(&mut client.core, &other),
            Err(Error::InappropriateMessage)
        ));
        assert_alert(
            &mut server.core,
            &mut client.core,
            AlertDescription::UnexpectedMessage,
        );
    }
}

#[test]
fn certificates_become_visible_only_after_certificate_verify() {
    for valid_signature in [false, true] {
        let (mut client, _, mut key, flight) = before_encrypted_extensions();
        let (ee, tail) = take_handshake(&flight);
        let (cert, tail) = take_handshake(tail);
        let (cv, finished) = take_handshake(tail);
        let cert_record = key.seal(CONTENT_HANDSHAKE, &[ee, cert].concat()).unwrap();
        inject(&mut client.core, &cert_record).unwrap();
        assert!(client.peer_certificates().is_none());
        assert!(client.core.pending_peer_certs.is_some());

        let mut signature = cv.to_vec();
        if !valid_signature {
            *signature.last_mut().unwrap() ^= 1;
        }
        let cv_record = key.seal(CONTENT_HANDSHAKE, &signature).unwrap();
        let result = inject(&mut client.core, &cv_record);
        assert!(client.core.pending_peer_certs.is_none());
        if valid_signature {
            result.unwrap();
            assert!(client.peer_certificates().is_some());
            assert!(matches!(
                client.export_keying_material([0; 8], b"context", None),
                Err(Error::HandshakeNotComplete)
            ));
            let mut bad_finished = finished.to_vec();
            *bad_finished.last_mut().unwrap() ^= 1;
            assert!(matches!(
                inject(
                    &mut client.core,
                    &key.seal(CONTENT_HANDSHAKE, &bad_finished).unwrap()
                ),
                Err(Error::DecryptError)
            ));
            assert!(client.peer_certificates().is_none());
        } else {
            assert!(matches!(
                result,
                Err(Error::InvalidCertificate(CertificateError::BadSignature))
            ));
            assert!(client.peer_certificates().is_none());
        }
        assert!(client.core.ks.is_none());
    }
}

#[test]
fn exporter_requires_successful_finished_and_spent_secrets_are_dropped() {
    let (mut client, mut server, _, _) = before_encrypted_extensions();
    assert!(server.core.ks.as_ref().unwrap().server_hs.is_empty());
    assert!(server.core.exporter.is_some());
    assert!(matches!(
        server.export_keying_material([0; 8], b"context", None),
        Err(Error::HandshakeNotComplete)
    ));
    let bad = msgs::build_finished(&[0; 32]).unwrap();
    let wire = protected(&mut client.core, CONTENT_HANDSHAKE, &bad);
    assert!(matches!(
        inject(&mut server.core, &wire),
        Err(Error::DecryptError)
    ));
    assert!(server.core.ks.is_none());
    assert!(server.core.exporter.is_none());
    assert!(server.core.next_read_key.is_none());
    assert_eq!(server.handshake_kind(), None);
    assert!(matches!(
        server.export_keying_material([0; 8], b"context", None),
        Err(Error::HandshakeNotComplete)
    ));

    let (client, server) = connected();
    for core in [&client.core, &server.core] {
        assert!(core.ks.is_none() && core.next_read_key.is_none());
        assert!(core.exporter.is_some());
    }
    let mut output = [0x55; 8];
    assert!(client
        .export_keying_material(&mut output, b"", None)
        .is_err());
    assert_eq!(output, [0x55; 8]);
}

#[test]
fn exhausting_a_traffic_key_fails_the_connection() {
    let (mut client, mut server) = connected();
    client.core.write_key.as_mut().unwrap().leave_records(1);
    server.core.read_key.as_mut().unwrap().1.leave_records(1);
    let err = client
        .writer()
        .write(&vec![1; MAX_PLAINTEXT + 1])
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(matches!(
        client.process_new_packets(),
        Err(Error::RecordLimitReached)
    ));
    assert_alert(
        &mut server.core,
        &mut client.core,
        AlertDescription::InternalError,
    );
    assert!(server.core.plaintext.is_empty());

    let (mut client, mut server) = connected();
    client.core.read_key.as_mut().unwrap().1.leave_records(0);
    let wire = protected(&mut server.core, CONTENT_APP, b"one past the limit");
    assert!(matches!(
        inject(&mut client.core, &wire),
        Err(Error::RecordLimitReached)
    ));
    assert_alert(
        &mut server.core,
        &mut client.core,
        AlertDescription::InternalError,
    );
}

#[test]
fn reader_and_stream_report_transport_truncation() {
    let (mut client, mut server) = connected();
    assert_eq!(client.reader().read(&mut []).unwrap(), 0);
    assert_eq!(
        client.reader().read(&mut [0]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    let wire = protected(&mut server.core, CONTENT_APP, b"first record");
    inject(&mut client.core, &wire).unwrap();
    assert_eq!(client.read_tls(&mut io::empty()).unwrap(), 0);
    let mut data = [0; 12];
    client.reader().read_exact(&mut data).unwrap();
    assert_eq!(&data, b"first record");
    assert_eq!(
        client.reader().read(&mut [0]).unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
    assert!(!client.wants_read());

    let (client, mut server) = connected();
    let mut wire = protected(&mut server.core, CONTENT_APP, b"prefix");
    wire.extend(protected(&mut server.core, CONTENT_APP, b"incomplete"));
    wire.pop();
    let mut tls = StreamOwned::new(client, MemoryIo::with_input(wire));
    let mut data = Vec::new();
    assert_eq!(
        tls.read_to_end(&mut data).unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
    assert_eq!(data, b"prefix");

    let (mut client, _) = pair();
    client.writer().write_all(b"unsent").unwrap();
    assert_eq!(
        client
            .complete_io(&mut MemoryIo::default())
            .unwrap_err()
            .kind(),
        ErrorKind::UnexpectedEof
    );
    assert!(client.core.pending_app.is_empty() && client.core.client_shares.is_empty());
}

#[test]
fn stream_write_retries_do_not_duplicate_plaintext() {
    let (client, mut server) = connected();
    let io = MemoryIo {
        write_budget: Some(3),
        read_end: Some(ErrorKind::WouldBlock),
        ..MemoryIo::default()
    };
    let mut tls = StreamOwned::new(client, io);
    assert_eq!(tls.write(b"first").unwrap(), 5);
    assert_eq!(tls.sock.output.len(), 3);
    assert_eq!(
        tls.write(b"second").unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    tls.sock.write_budget = None;
    tls.write_all(b"second").unwrap();
    tls.flush().unwrap();
    let state = inject(&mut server.core, &tls.sock.output).unwrap();
    assert_eq!(state.plaintext_bytes_to_read(), 11);
    let mut got = [0; 11];
    server.reader().read_exact(&mut got).unwrap();
    assert_eq!(&got, b"firstsecond");

    let (mut client, _) = connected();
    let mut transport = MemoryIo {
        write_budget: Some(0),
        write_error: Some(ErrorKind::BrokenPipe),
        ..MemoryIo::default()
    };
    let mut tls = Stream::new(&mut client, &mut transport);
    assert_eq!(tls.write(b"accepted").unwrap(), 8);
    assert_eq!(tls.flush().unwrap_err().kind(), ErrorKind::BrokenPipe);
}

#[test]
fn input_backpressure_precedes_transport_reads() {
    let (mut client, mut server) = connected();
    let record = protected(&mut server.core, CONTENT_APP, &vec![9; MAX_PLAINTEXT]);
    let next = protected(&mut server.core, CONTENT_APP, b"next");
    assert_eq!(
        inject(&mut client.core, &record)
            .unwrap()
            .plaintext_bytes_to_read(),
        MAX_PLAINTEXT
    );
    assert!(!client.wants_read());
    let mut pending = next.as_slice();
    assert_eq!(
        client.read_tls(&mut pending).unwrap_err().kind(),
        ErrorKind::Other
    );
    assert_eq!(pending, next);
    client
        .reader()
        .read_exact(&mut vec![0; MAX_PLAINTEXT])
        .unwrap();
    assert!(client.wants_read());
    assert_eq!(
        inject(&mut client.core, &next)
            .unwrap()
            .plaintext_bytes_to_read(),
        4
    );

    let (mut client, _) = connected();
    let mut input = Cursor::new(vec![0; MAX_BUFFERED_TLS]);
    let cap = MAX_CIPHERTEXT + RECORD_HEADER_LEN;
    let mut read = 0;
    while read < cap {
        read += client.read_tls(&mut input).unwrap();
    }
    assert_eq!(read, cap);
    assert_eq!(
        client.read_tls(&mut input).unwrap_err().kind(),
        ErrorKind::Other
    );
    assert_eq!(input.position(), cap as u64);
}

#[test]
fn output_buffer_limit_applies_before_and_after_handshake() {
    let (mut client, mut server) = pair();
    client.set_buffer_limit(Some(13));
    assert_eq!(client.writer().write(&[9; 32]).unwrap(), 13);
    assert_eq!(client.writer().write(&[9]).unwrap(), 0);
    transfer(&mut client.core, &mut server.core);
    transfer(&mut server.core, &mut client.core);
    assert_eq!(
        transfer(&mut client.core, &mut server.core).plaintext_bytes_to_read(),
        13
    );
    server.reader().read_exact(&mut [0; 13]).unwrap();

    assert_eq!(client.writer().write(&[8; 32]).unwrap(), 13);
    assert_eq!(client.writer().write(&[8]).unwrap(), 0);
    assert_eq!(
        transfer(&mut client.core, &mut server.core).plaintext_bytes_to_read(),
        13
    );
    assert_eq!(client.writer().write(&[7; 2]).unwrap(), 2);
    client.set_buffer_limit(Some(0));
    assert_eq!(client.writer().write(&[9]).unwrap(), 0);
    client.set_buffer_limit(None);
    assert_eq!(client.writer().write(&[1; 65537]).unwrap(), 65537);
}

#[test]
fn complete_io_flushes_handshake_flights_and_reads_application_records() {
    let (mut client, mut server) = pair();
    let hello: Vec<_> = client.core.outgoing.iter().copied().collect();
    inject(&mut server.core, &hello).unwrap();
    let flight = outgoing(&mut server.core);
    let mut transport = MemoryIo {
        require_flush_before_read: true,
        read_end: Some(ErrorKind::WouldBlock),
        ..MemoryIo::with_input(flight.clone())
    };
    let (read, sent) = client.complete_io(&mut transport).unwrap();
    assert_eq!(read, flight.len());
    assert_eq!(sent, transport.flushed);
    let second_flight = &transport.output[hello.len()..];
    let (ccs, finished) = take_record(second_flight);
    assert_eq!(ccs, plaintext_record(CONTENT_CCS, &[1]));
    assert_eq!(finished[0], CONTENT_APP);
    inject(&mut server.core, &transport.output[hello.len()..]).unwrap();

    server.writer().write_all(b"from peer").unwrap();
    let record = outgoing(&mut server.core);
    let mut io = MemoryIo::with_input(record.clone());
    assert_eq!(client.complete_io(&mut io).unwrap(), (record.len(), 0));
    let mut got = [0; 9];
    client.reader().read_exact(&mut got).unwrap();
    assert_eq!(&got, b"from peer");

    let mut io = MemoryIo {
        flush_error: Some(ErrorKind::WouldBlock),
        read_end: Some(ErrorKind::BrokenPipe),
        ..MemoryIo::default()
    };
    let mut tls = Stream::new(&mut client, &mut io);
    assert_eq!(tls.write(b"buffered by transport").unwrap(), 21);
    assert!(tls.conn.core.transport_needs_flush);
    tls.sock.flush_error = None;
    tls.flush().unwrap();
    assert_eq!(tls.sock.flushed, tls.sock.output.len());
}

#[test]
fn nonblocking_complete_io_flushes_before_reporting_would_block() {
    let (mut client, _) = pair();
    let mut transport = MemoryIo {
        require_flush_before_read: true,
        read_end: Some(ErrorKind::WouldBlock),
        ..MemoryIo::default()
    };
    let err = client.complete_io(&mut transport).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WouldBlock);
    assert!(client.is_handshaking());
    assert_eq!(transport.flushed, transport.output.len());
    assert!(!transport.output.is_empty());
    let mut tls = Stream::new(&mut client, &mut transport);
    assert_eq!(
        tls.write(b"not yet accepted").unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert!(tls.conn.core.pending_app.is_empty());
}

#[test]
fn ccs_is_limited_to_the_handshake_window() {
    let ccs = plaintext_record(CONTENT_CCS, &[1]);
    let (_, mut server) = pair();
    assert!(matches!(
        inject(&mut server.core, &ccs),
        Err(Error::InappropriateMessage)
    ));
    assert_plaintext_alert(&mut server.core, AlertDescription::UnexpectedMessage);

    let (mut client, mut server) = pair();
    transfer(&mut client.core, &mut server.core);
    inject(&mut server.core, &ccs).unwrap();
    inject(&mut server.core, &ccs).unwrap();
    assert!(matches!(
        inject(&mut server.core, &ccs),
        Err(Error::InappropriateMessage)
    ));

    let (mut client, mut server) = connected();
    assert!(matches!(
        inject(&mut client.core, &ccs),
        Err(Error::InappropriateMessage)
    ));
    assert_alert(
        &mut server.core,
        &mut client.core,
        AlertDescription::UnexpectedMessage,
    );
}

#[test]
fn record_sizes_and_alert_framing_are_enforced() {
    for (typ, size) in [
        (CONTENT_HANDSHAKE, MAX_PLAINTEXT + 1),
        (CONTENT_APP, MAX_CIPHERTEXT + 1),
    ] {
        let (mut client, _) = pair();
        let record = plaintext_record(typ, &vec![0; size]);
        assert!(matches!(
            inject(&mut client.core, &record[..RECORD_HEADER_LEN]),
            Err(Error::PeerMisbehaved("record too large"))
        ));
        assert_plaintext_alert(&mut client.core, AlertDescription::RecordOverflow);
    }

    let (mut client, mut server) = connected();
    let mut padded = vec![0; MAX_PLAINTEXT + 1];
    padded[0] = CONTENT_APP;
    let cap = server
        .core
        .write_key
        .as_mut()
        .unwrap()
        .seal_inner(padded.clone())
        .unwrap();
    assert_eq!(
        inject(&mut client.core, &cap)
            .unwrap()
            .plaintext_bytes_to_read(),
        0
    );
    padded.push(0);
    let oversized = server
        .core
        .write_key
        .as_mut()
        .unwrap()
        .seal_inner(padded)
        .unwrap();
    assert!(matches!(
        inject(&mut client.core, &oversized),
        Err(Error::PeerMisbehaved("inner plaintext too large"))
    ));
    assert_alert(
        &mut server.core,
        &mut client.core,
        AlertDescription::RecordOverflow,
    );

    for alert in [&[1][..], &[1, 0, 2, 80], &[3, 0]] {
        let (mut client, mut server) = connected();
        let wire = protected(&mut server.core, CONTENT_ALERT, alert);
        assert!(matches!(
            inject(&mut client.core, &wire),
            Err(Error::Decode("invalid alert"))
        ));
        assert_alert(
            &mut server.core,
            &mut client.core,
            AlertDescription::DecodeError,
        );
    }
    let (_, mut server) = pair();
    assert!(matches!(
        inject(&mut server.core, &plaintext_record(CONTENT_HANDSHAKE, &[])),
        Err(Error::InappropriateMessage)
    ));
    assert_plaintext_alert(&mut server.core, AlertDescription::UnexpectedMessage);
    let (mut client, mut server) = connected();
    let empty = protected(&mut server.core, CONTENT_HANDSHAKE, &[]);
    assert!(matches!(
        inject(&mut client.core, &empty),
        Err(Error::InappropriateMessage)
    ));
    assert_alert(
        &mut server.core,
        &mut client.core,
        AlertDescription::UnexpectedMessage,
    );
}

#[test]
fn stream_attempts_to_send_fatal_alert_on_read_and_write() {
    for read in [true, false] {
        let (mut client, _) = pair();
        let mut io = MemoryIo::with_input(plaintext_record(CONTENT_HANDSHAKE, &[]));
        let mut tls = Stream::new(&mut client, &mut io);
        let result = if read {
            tls.read(&mut [0])
        } else {
            tls.write(b"data")
        };
        assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
        assert_eq!(io.flushed, io.output.len());
        assert!(io.output.ends_with(&plaintext_record(
            CONTENT_ALERT,
            &[2, AlertDescription::UnexpectedMessage.as_u8()]
        )));
    }
}

#[test]
fn server_extensions_must_be_offered_and_permitted_in_the_message() {
    for (typ, data, expected) in [
        (
            EXT_RECORD_SIZE_LIMIT,
            &[0, 64][..],
            AlertDescription::UnsupportedExtension,
        ),
        (EXT_KEY_SHARE, &[], AlertDescription::IllegalParameter),
        (
            EXT_SIGNATURE_ALGORITHMS,
            &[],
            AlertDescription::IllegalParameter,
        ),
        (
            EXT_ALPN,
            &[0, 2, 1, b'x'],
            AlertDescription::UnsupportedExtension,
        ),
        (EXT_SERVER_NAME, &[1], AlertDescription::DecodeError),
        (0xffee, &[], AlertDescription::UnsupportedExtension),
    ] {
        let (mut client, mut server, mut key, _) = before_encrypted_extensions();
        let ee = msgs::build_encrypted_extensions(&[msgs::ext(typ, data).unwrap()]).unwrap();
        assert!(inject(&mut client.core, &key.seal(CONTENT_HANDSHAKE, &ee).unwrap()).is_err());
        assert_alert(&mut server.core, &mut client.core, expected);
    }

    let (mut client, mut server, mut key, _) = before_encrypted_extensions();
    let group = msgs::ext(EXT_SUPPORTED_GROUPS, &[0, 0]).unwrap();
    let ee = msgs::build_encrypted_extensions(&[group.clone(), group]).unwrap();
    assert!(inject(&mut client.core, &key.seal(CONTENT_HANDSHAKE, &ee).unwrap()).is_err());
    assert_alert(
        &mut server.core,
        &mut client.core,
        AlertDescription::IllegalParameter,
    );

    let (mut client, mut server) = pair();
    transfer(&mut client.core, &mut server.core);
    let wire = outgoing(&mut server.core);
    let (hello, _) = take_record(&wire);
    let mut hello = hello.to_vec();
    hello[RECORD_HEADER_LEN + 5] = 2; // ServerHello legacy_version
    assert!(inject(&mut client.core, &hello).is_err());
    assert_plaintext_alert(&mut client.core, AlertDescription::IllegalParameter);
}

#[test]
fn certificate_entry_extensions_are_framed_and_checked() {
    let status = msgs::ext(EXT_STATUS_REQUEST, &[]).unwrap();
    let cases = [
        (Some(vec![1]), AlertDescription::DecodeError),
        (
            Some([status.clone(), status.clone()].concat()),
            AlertDescription::IllegalParameter,
        ),
        (Some(status), AlertDescription::UnsupportedExtension),
        (
            Some(msgs::ext(EXT_SIGNATURE_ALGORITHMS, &[]).unwrap()),
            AlertDescription::IllegalParameter,
        ),
        (None, AlertDescription::DecodeError),
    ];
    for (extensions, expected) in cases {
        let (mut client, mut server, mut key, _) = before_encrypted_extensions();
        let mut flight = msgs::build_encrypted_extensions(&[]).unwrap();
        let mut entries = Vec::new();
        if let Some(ext) = extensions {
            codec::put_u24(&mut entries, 1);
            entries.push(1); // The extension block is validated before the certificate DER.
            codec::put_vec16(&mut entries, &ext).unwrap();
        }
        let mut body = vec![0];
        codec::put_u24(&mut body, entries.len());
        body.extend(entries);
        flight.extend(msgs::handshake_msg(HS_CERTIFICATE, &body).unwrap());
        assert!(inject(
            &mut client.core,
            &key.seal(CONTENT_HANDSHAKE, &flight).unwrap()
        )
        .is_err());
        assert_alert(&mut server.core, &mut client.core, expected);
    }
}

fn valid_ticket() -> Vec<u8> {
    // Lifetime 1, age add 0, empty nonce, a one-byte ticket, and no extensions.
    msgs::handshake_msg(
        HS_NEW_SESSION_TICKET,
        &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0],
    )
    .unwrap()
}

#[test]
fn only_clients_accept_well_formed_session_tickets() {
    let (mut client, mut server) = connected();
    let msg = valid_ticket();
    let (first, rest) = msg.split_at(3);
    for part in [first, rest] {
        let record = protected(&mut server.core, CONTENT_HANDSHAKE, part);
        inject(&mut client.core, &record).unwrap();
    }
    assert_eq!(client.tls13_tickets_received(), 1);

    let record = protected(&mut client.core, CONTENT_HANDSHAKE, &msg);
    assert!(matches!(
        inject(&mut server.core, &record),
        Err(Error::InappropriateMessage)
    ));
    assert_eq!(server.tls13_tickets_received(), 0);
    assert_alert(
        &mut client.core,
        &mut server.core,
        AlertDescription::UnexpectedMessage,
    );

    for malformed in [
        msgs::handshake_msg(HS_NEW_SESSION_TICKET, &[]).unwrap(),
        msgs::handshake_msg(HS_NEW_SESSION_TICKET, &[0; 13]).unwrap(),
        msgs::handshake_msg(
            HS_NEW_SESSION_TICKET,
            &[&msg[4..msg.len() - 2], &[0, 1, 1]].concat(),
        )
        .unwrap(),
    ] {
        let (mut client, mut server) = connected();
        let record = protected(&mut server.core, CONTENT_HANDSHAKE, &malformed);
        assert!(matches!(
            inject(&mut client.core, &record),
            Err(Error::Decode(_))
        ));
        assert_eq!(client.tls13_tickets_received(), 0);
        assert_alert(
            &mut server.core,
            &mut client.core,
            AlertDescription::DecodeError,
        );
    }
    let mut body = msg[4..msg.len() - 2].to_vec();
    let oversized = msgs::ext(0xff00, &vec![0; usize::from(u16::MAX) - 4]).unwrap();
    codec::put_vec16(&mut body, &oversized).unwrap();
    assert!(matches!(
        msgs::parse_new_session_ticket(&body),
        Err(Error::Decode(_))
    ));
}

fn client_hello_with_extensions(edit: impl FnOnce(&mut Vec<(u16, Vec<u8>)>)) -> Vec<u8> {
    let (mut client, _) = pair();
    let wire = outgoing(&mut client.core);
    let hello = msgs::parse_client_hello(&wire[RECORD_HEADER_LEN..]).unwrap();
    let mut exts = hello
        .extensions
        .iter()
        .map(|ext| (ext.typ, ext.data.to_vec()))
        .collect();
    edit(&mut exts);
    let exts = exts
        .iter()
        .map(|(typ, data)| msgs::ext(*typ, data).unwrap())
        .collect::<Vec<_>>();
    msgs::build_client_hello(&[0; 32], &hello.session_id, &hello.cipher_suites, &exts).unwrap()
}

fn assert_invalid_client_hello(hello: &[u8], alert: AlertDescription) {
    let (_, mut server) = pair();
    assert!(inject(
        &mut server.core,
        &plaintext_record(CONTENT_HANDSHAKE, hello)
    )
    .is_err());
    assert_plaintext_alert(&mut server.core, alert);
}

#[test]
fn client_hello_requires_consistent_groups_and_null_compression() {
    let no_groups =
        client_hello_with_extensions(|exts| exts.retain(|(typ, _)| *typ != EXT_SUPPORTED_GROUPS));
    assert_invalid_client_hello(&no_groups, AlertDescription::MissingExtension);

    for typ in [EXT_SUPPORTED_GROUPS, EXT_SIGNATURE_ALGORITHMS] {
        let empty = client_hello_with_extensions(|exts| {
            exts.iter_mut().find(|(id, _)| *id == typ).unwrap().1 = vec![0, 0];
        });
        assert_invalid_client_hello(&empty, AlertDescription::DecodeError);
    }

    let mut compression = client_hello_with_extensions(|_| {});
    let mut rd = codec::Rd::new(&compression[4..]);
    rd.take(34).unwrap();
    rd.vec8().unwrap();
    rd.vec16().unwrap();
    let offset = compression.len() - rd.rest().len();
    compression.splice(offset..offset + 2, [2, 0, 1]);
    let msg = msgs::handshake_msg(HS_CLIENT_HELLO, &compression[4..]).unwrap();
    assert_invalid_client_hello(&msg, AlertDescription::IllegalParameter);

    for (raw_shares, expected) in [
        (vec![0, 4, 0, 29, 0, 0], AlertDescription::DecodeError),
        (
            vec![0, 5, 0, 23, 0, 1, 0],
            AlertDescription::IllegalParameter,
        ),
        (
            vec![0, 10, 0, 29, 0, 1, 0, 0, 29, 0, 1, 1],
            AlertDescription::IllegalParameter,
        ),
    ] {
        let msg = client_hello_with_extensions(|exts| {
            exts.iter_mut()
                .find(|(id, _)| *id == EXT_KEY_SHARE)
                .unwrap()
                .1 = raw_shares;
        });
        assert_invalid_client_hello(&msg, expected);
    }
}

#[test]
fn psk_offers_are_checked_even_when_resumption_is_disabled() {
    // One one-byte identity with age 0 and a 32-byte binder.
    let mut psk = vec![0, 7, 0, 1, 1, 0, 0, 0, 0, 0, 33, 32];
    psk.extend([0; 32]);
    let before_last =
        client_hello_with_extensions(|exts| exts.insert(0, (EXT_PRE_SHARED_KEY, psk.clone())));
    assert_invalid_client_hello(&before_last, AlertDescription::IllegalParameter);
    let missing_modes =
        client_hello_with_extensions(|exts| exts.push((EXT_PRE_SHARED_KEY, psk.clone())));
    assert_invalid_client_hello(&missing_modes, AlertDescription::MissingExtension);

    let valid = client_hello_with_extensions(|exts| {
        exts.push((EXT_PSK_KEY_EXCHANGE_MODES, vec![1, 1]));
        exts.push((EXT_PRE_SHARED_KEY, psk.clone()));
    });
    let (_, mut server) = pair();
    inject(
        &mut server.core,
        &plaintext_record(CONTENT_HANDSHAKE, &valid),
    )
    .unwrap();
    assert_eq!(server.core.state, State::ServerWaitFinished);

    let truncated = client_hello_with_extensions(|exts| {
        psk.pop();
        exts.push((EXT_PSK_KEY_EXCHANGE_MODES, vec![1, 1]));
        exts.push((EXT_PRE_SHARED_KEY, psk));
    });
    assert_invalid_client_hello(&truncated, AlertDescription::DecodeError);
}

#[test]
fn large_extension_and_key_share_lists_preserve_order_and_detect_duplicates() {
    let mut body = Vec::new();
    for typ in 1000..17000 {
        codec::put_u16(&mut body, typ);
        codec::put_u16(&mut body, 0);
    }
    let mut block = Vec::new();
    codec::put_vec16(&mut block, &body).unwrap();
    assert_eq!(msgs::parse_extensions(&block).unwrap().len(), 16000);
    body.extend_from_within(..4);
    block.clear();
    codec::put_vec16(&mut block, &body).unwrap();
    assert!(matches!(
        msgs::parse_extensions(&block),
        Err(Error::PeerMisbehaved("duplicate extension"))
    ));

    let (_, mut server) = pair();
    let mut groups: Vec<_> = (1000..7000).collect();
    groups.extend([NamedGroup::X25519.0, NamedGroup::SECP384R1.0]);
    let mut entries = Vec::new();
    for group in &groups {
        codec::put_u16(&mut entries, *group);
        codec::put_vec16(&mut entries, &[1]).unwrap();
    }
    let mut wire = Vec::new();
    codec::put_vec16(&mut wire, &entries).unwrap();
    let shares = msgs::parse_key_shares(&wire, &groups).unwrap();
    server.core.groups = vec![NamedGroup::SECP384R1, NamedGroup::X25519];
    assert_eq!(
        server.core.select_group(&shares).unwrap().0,
        NamedGroup::X25519
    );
    server.core.ignore_client_order = true;
    assert_eq!(
        server.core.select_group(&shares).unwrap().0,
        NamedGroup::SECP384R1
    );
    groups.reverse();
    assert!(matches!(
        msgs::parse_key_shares(&wire, &groups),
        Err(Error::PeerMisbehaved(_))
    ));
}

fn sni_payload(names: &[&[u8]]) -> Vec<u8> {
    let mut list = Vec::new();
    for name in names {
        list.push(0);
        codec::put_vec16(&mut list, name).unwrap();
    }
    let mut payload = Vec::new();
    codec::put_vec16(&mut payload, &list).unwrap();
    payload
}

#[test]
fn sni_exposes_only_canonical_dns_names() {
    for names in [
        vec![],
        vec![b"".as_slice()],
        vec![b"bad\r\nname"],
        vec![b"bad/name"],
        vec![b"localhost."],
        vec![b"bad_name"],
        vec!["tést.example".as_bytes()],
        vec![b"localhost", b"localhost"],
        vec![b"127.0.0.1", b"localhost"],
    ] {
        assert!(msgs::parse_sni(&sni_payload(&names)).is_err(), "{names:?}");
    }
    for ip in [b"127.0.0.1".as_slice(), b"2001:db8::1"] {
        assert_eq!(msgs::parse_sni(&sni_payload(&[ip])).unwrap(), None);
        let msg = client_hello_with_extensions(|exts| {
            exts.iter_mut()
                .find(|(typ, _)| *typ == EXT_SERVER_NAME)
                .unwrap()
                .1 = sni_payload(&[ip]);
        });
        let (_, mut server) = pair();
        inject(&mut server.core, &plaintext_record(CONTENT_HANDSHAKE, &msg)).unwrap();
        assert_eq!(server.server_name(), None);
    }

    let (cfg, _) = configs();
    let (_, mut server) = pair();
    let mut client =
        ClientConnection::new(cfg.clone(), ServerName::try_from("LOCALHOST.").unwrap()).unwrap();
    transfer(&mut client.core, &mut server.core);
    assert_eq!(server.server_name(), Some("localhost"));
    let mut client =
        ClientConnection::new(cfg, ServerName::try_from("127.0.0.1").unwrap()).unwrap();
    let wire = outgoing(&mut client.core);
    let hello = msgs::parse_client_hello(&wire[RECORD_HEADER_LEN..]).unwrap();
    assert!(find_ext(&hello.extensions, EXT_SERVER_NAME).is_none());
    assert!(client
        .core
        .validate_server_extensions(
            &[msgs::Extension {
                typ: EXT_SERVER_NAME,
                data: &[]
            }],
            &[EXT_SERVER_NAME]
        )
        .is_err());
}

#[test]
fn certificate_signature_schemes_are_advertised_separately() {
    let (mut client, _) = pair();
    let hello = outgoing(&mut client.core);
    let hello = msgs::parse_client_hello(&hello[RECORD_HEADER_LEN..]).unwrap();
    let for_cert =
        msgs::parse_u16_list(find_ext(&hello.extensions, EXT_SIGNATURE_ALGORITHMS_CERT).unwrap())
            .unwrap();
    let for_cv =
        msgs::parse_u16_list(find_ext(&hello.extensions, EXT_SIGNATURE_ALGORITHMS).unwrap())
            .unwrap();
    assert_eq!(for_cv, CERT_VERIFY_SCHEMES);
    assert_eq!(for_cert, [for_cv, vec![0x0401, 0x0501, 0x0601]].concat());

    let (mut client, mut server, mut key, flight) = before_encrypted_extensions();
    let (ee, tail) = take_handshake(&flight);
    let (cert, _) = take_handshake(tail);
    let cv = msgs::build_cert_verify(0x0401, &[0]).unwrap();
    let record = key
        .seal(CONTENT_HANDSHAKE, &[ee, cert, &cv].concat())
        .unwrap();
    assert!(matches!(
        inject(&mut client.core, &record),
        Err(Error::PeerIncompatible(
            "CertificateVerify scheme was not offered"
        ))
    ));
    assert_alert(
        &mut server.core,
        &mut client.core,
        AlertDescription::IllegalParameter,
    );
}

#[test]
fn local_config_validation_and_fragment_size_accounting() {
    let client_config = || {
        ClientConfig::builder()
            .with_root_certificates(configs().0.roots.clone())
            .with_no_client_auth()
    };
    let name = ServerName::try_from("localhost").unwrap();
    let mut cfg = client_config();
    for groups in [vec![NamedGroup::X25519; 2], vec![NamedGroup(0xff01)]] {
        cfg.groups = groups;
        assert!(ClientConnection::new(Arc::new(cfg), name.clone()).is_err());
        cfg = client_config();
    }
    cfg.alpn_protocols = vec![vec![]];
    assert!(ClientConnection::new(Arc::new(cfg), name.clone()).is_err());
    for size in [0, 31, 16390] {
        let mut cfg = client_config();
        cfg.max_fragment_size = Some(size);
        assert!(ClientConnection::new(Arc::new(cfg), name.clone()).is_err());
    }

    let mut cfg = client_config();
    cfg.groups = vec![NamedGroup::X25519];
    cfg.max_fragment_size = Some(64);
    let mut client = ClientConnection::new(Arc::new(cfg), name).unwrap();
    let (_, mut server) = pair();
    let hello = outgoing(&mut client.core);
    assert_eq!(take_record(&hello).0.len(), 64);
    inject(&mut server.core, &hello).unwrap();
    transfer(&mut server.core, &mut client.core);
    transfer(&mut client.core, &mut server.core);
    client.writer().write_all(&[1; 64]).unwrap();
    let records = outgoing(&mut client.core);
    assert_eq!(take_record(&records).0.len(), 64 + 17);
    assert_eq!(
        inject(&mut server.core, &records)
            .unwrap()
            .plaintext_bytes_to_read(),
        64
    );
}
