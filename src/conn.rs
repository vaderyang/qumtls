use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::Arc;

use rustls_pki_types::{CertificateDer, ServerName};
use zeroize::{Zeroize, Zeroizing};

use crate::codec;
use crate::config::{ClientConfig, ServerConfig};
use crate::crypto::{
    self, cert_verify_message, ct_eq, ClientShare, KeySchedule, SupportedCipherSuite, TrafficKey,
};
use crate::error::{Error, Result};
use crate::msgs::{
    self, find_ext, AlertDescription, NamedGroup, ProtocolVersion, CONTENT_ALERT, CONTENT_APP,
    CONTENT_CCS, CONTENT_HANDSHAKE, EXT_ALPN, EXT_EARLY_DATA, EXT_KEY_SHARE, EXT_PRE_SHARED_KEY,
    EXT_PSK_KEY_EXCHANGE_MODES, EXT_RECORD_SIZE_LIMIT, EXT_SCT, EXT_SERVER_NAME,
    EXT_SIGNATURE_ALGORITHMS, EXT_SIGNATURE_ALGORITHMS_CERT, EXT_STATUS_REQUEST,
    EXT_SUPPORTED_GROUPS, EXT_SUPPORTED_VERSIONS, HS_CERTIFICATE, HS_CERT_REQUEST, HS_CERT_VERIFY,
    HS_CLIENT_HELLO, HS_ENCRYPTED_EXTENSIONS, HS_FINISHED, HS_KEY_UPDATE, HS_NEW_SESSION_TICKET,
    HS_SERVER_HELLO, MAX_CIPHERTEXT, MAX_PLAINTEXT, RECORD_HEADER_LEN, TLS13,
};
use crate::verify::{ADDITIONAL_CERT_SCHEMES, CERT_VERIFY_SCHEMES};

const MAX_BUFFERED_TLS: usize = 256 * 1024;
const MAX_HANDSHAKE_MESSAGE: usize = 128 * 1024;
const MAX_DUMMY_CCS: u8 = 2;

/// Which sort of handshake completed.
///
/// Resumption is not implemented, so the only value is [`HandshakeKind::Full`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HandshakeKind {
    Full,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Client,
    Server,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    ClientWaitServerHello,
    ClientWaitEe,
    ClientWaitCert,
    ClientWaitCv,
    ClientWaitFinished,
    ServerWaitClientHello,
    ServerWaitFinished,
    Connected,
    Closed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protection {
    Plaintext,
    Handshake,
    Application,
}

struct Core {
    role: Role,
    state: State,
    transcript: Vec<u8>,
    suite: Option<SupportedCipherSuite>,
    group: Option<NamedGroup>,
    ks: Option<KeySchedule>,
    exporter: Option<Zeroizing<Vec<u8>>>,
    read_key: Option<(Protection, TrafficKey)>,
    next_read_key: Option<TrafficKey>,
    write_key: Option<TrafficKey>,
    incoming: Vec<u8>,
    incoming_pos: usize,
    outgoing: VecDeque<u8>,
    plaintext: VecDeque<u8>,
    hs_buf: Vec<u8>,
    hs_protection: Option<Protection>,
    pending_app: Zeroizing<Vec<u8>>,
    pending_peer_certs: Option<Vec<CertificateDer<'static>>>,
    peer_certs: Option<Vec<CertificateDer<'static>>>,
    alpn: Option<Vec<u8>>,
    sni: Option<String>,
    read_closed: bool,
    write_closed: bool,
    transport_eof: bool,
    transport_needs_flush: bool,
    handshake_complete: bool,
    received_ccs: u8,
    failed: Option<Error>,
    buffer_limit: usize,
    max_fragment_cfg: Option<usize>,
    peer_record_limit: Option<u16>,
    tickets: u32,
    alpn_protocols: Vec<Vec<u8>>,
    cipher_suites: Vec<SupportedCipherSuite>,
    groups: Vec<NamedGroup>,
    ignore_client_order: bool,
    certs: Vec<CertificateDer<'static>>,
    signer: Option<Arc<crypto::SignerKind>>,
    roots: Option<crate::config::RootCertStore>,
    server_name: Option<ServerName<'static>>,
    enable_sni: bool,
    client_shares: Vec<ClientShare>,
    offered_extensions: Vec<u16>,
    session_id: Vec<u8>,
}

/// Bytes still queued for `write_tls`, plaintext waiting in `reader`, and
/// whether the peer sent `close_notify`.
#[derive(Debug, Clone, Copy)]
pub struct IoState {
    tls_bytes_to_write: usize,
    plaintext_bytes_to_read: usize,
    peer_has_closed: bool,
}

impl IoState {
    pub fn tls_bytes_to_write(self) -> usize {
        self.tls_bytes_to_write
    }

    pub fn plaintext_bytes_to_read(self) -> usize {
        self.plaintext_bytes_to_read
    }

    pub fn peer_has_closed(self) -> bool {
        self.peer_has_closed
    }
}

/// Reads plaintext produced by [`crate::ServerConnection::process_new_packets`]
/// or [`crate::ClientConnection::process_new_packets`].
///
/// For a nonempty destination, reads on an empty buffer return `WouldBlock`
/// while open, `UnexpectedEof` on transport EOF, or `Ok(0)` after an
/// authenticated `close_notify`.
pub struct Reader<'a> {
    plaintext: &'a mut VecDeque<u8>,
    read_closed: bool,
    transport_eof: bool,
}

impl Read for Reader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.plaintext.len());
        for (slot, byte) in buf.iter_mut().zip(self.plaintext.drain(..n)) {
            *slot = byte;
        }
        if n > 0 || buf.is_empty() || self.read_closed {
            return Ok(n);
        }
        if self.transport_eof {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "transport closed without TLS close_notify",
            ));
        }
        Err(io::ErrorKind::WouldBlock.into())
    }
}

/// Queues plaintext to be encrypted.
///
/// Before the handshake completes, bytes are buffered (up to the buffer
/// limit) and encrypted once the handshake finishes. This matches the rustls
/// `writer` behavior and is not 0.5-RTT application data.
pub struct Writer<'a> {
    conn: &'a mut Core,
}

impl Write for Writer<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.conn.write_app(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Core {
    fn io_state(&self) -> IoState {
        IoState {
            tls_bytes_to_write: self.outgoing.len(),
            plaintext_bytes_to_read: self.plaintext.len(),
            peer_has_closed: self.read_closed,
        }
    }

    fn max_plaintext_fragment(&self) -> usize {
        self.max_fragment_cfg
            .map_or(MAX_PLAINTEXT, |limit| limit - RECORD_HEADER_LEN)
    }

    fn max_protected_fragment(&self) -> usize {
        let max = self.max_plaintext_fragment();
        self.peer_record_limit
            .map_or(max, |limit| max.min(usize::from(limit) - 1))
    }

    fn hash_transcript(&self) -> Vec<u8> {
        self.suite
            .expect("cipher suite selected")
            .hash
            .hash(&self.transcript)
    }

    fn fail(&mut self, alert: AlertDescription, err: Error) -> Error {
        if self.failed.is_none() {
            let _ = self.send_alert(alert);
            return self.terminate(err);
        }
        self.failed.clone().unwrap_or(err)
    }

    fn fail_parse(&mut self, err: Error) -> Error {
        let alert = match err {
            Error::PeerMisbehaved(_) => AlertDescription::IllegalParameter,
            _ => AlertDescription::DecodeError,
        };
        self.fail(alert, err)
    }

    fn terminate(&mut self, err: Error) -> Error {
        self.state = State::Closed;
        self.failed = Some(err.clone());
        self.write_closed = true;
        self.read_key = None;
        self.write_key = None;
        self.next_read_key = None;
        self.ks = None;
        self.exporter = None;
        self.client_shares.clear();
        self.pending_app.zeroize();
        self.pending_peer_certs = None;
        if !self.handshake_complete {
            self.peer_certs = None;
        }
        self.incoming.clear();
        self.incoming_pos = 0;
        self.hs_buf.clear();
        self.hs_protection = None;
        err
    }

    fn send_alert(&mut self, desc: AlertDescription) -> Result<()> {
        if self.write_closed {
            return Ok(());
        }
        self.write_closed = true;
        let level = if desc == AlertDescription::CloseNotify {
            1
        } else {
            2
        };
        let payload = [level, desc.as_u8()];
        if let Some(mut key) = self.write_key.take() {
            self.outgoing.extend(key.seal(CONTENT_ALERT, &payload)?);
        } else {
            self.queue_plaintext(CONTENT_ALERT, &payload);
        }
        Ok(())
    }

    fn queue_plaintext(&mut self, content_type: u8, content: &[u8]) {
        for chunk in content.chunks(self.max_plaintext_fragment()) {
            let [hi, lo] = (chunk.len() as u16).to_be_bytes();
            self.outgoing.extend([content_type, 0x03, 0x03, hi, lo]);
            self.outgoing.extend(chunk);
        }
    }

    fn queue_ccs(&mut self) {
        self.outgoing
            .extend([CONTENT_CCS, 0x03, 0x03, 0x00, 0x01, 0x01]);
    }

    fn seal_records(&mut self, content_type: u8, content: &[u8]) -> Result<()> {
        let max = self.max_protected_fragment();
        if self.write_closed {
            return Err(Error::EncryptError);
        }
        if content.is_empty() {
            return Ok(());
        }
        let mut produced = Vec::new();
        let key = self.write_key.as_mut().ok_or(Error::EncryptError)?;
        let chunks = content.chunks(max);
        key.check_records(chunks.len())?;
        for chunk in chunks {
            produced.extend(key.seal(content_type, chunk)?);
        }
        self.outgoing.extend(produced);
        Ok(())
    }

    fn install_handshake_keys(&mut self, shared: &[u8]) -> Result<()> {
        let suite = self.suite.ok_or(Error::General("no suite".into()))?;
        let hash = suite.hash.hash(&self.transcript);
        let ks = KeySchedule::from_shared(suite.hash, shared, &hash)?;
        let (read_secret, write_secret) = match self.role {
            Role::Client => (&ks.server_hs, &ks.client_hs),
            Role::Server => (&ks.client_hs, &ks.server_hs),
        };
        let read = TrafficKey::from_secret(suite, read_secret)?;
        self.write_key = Some(TrafficKey::from_secret(suite, write_secret)?);
        self.read_key = Some((Protection::Handshake, read));
        self.ks = Some(ks);
        Ok(())
    }

    fn read_tls(&mut self, rd: &mut dyn Read) -> io::Result<usize> {
        if self.read_closed || self.transport_eof {
            return Ok(0);
        }
        if let Some(err) = &self.failed {
            return Err(io::Error::new(io::ErrorKind::InvalidData, err.clone()));
        }
        if self.plaintext.len() >= MAX_PLAINTEXT {
            return Err(io::Error::other("received plaintext buffer full"));
        }
        let limit = if self.is_handshaking() {
            MAX_BUFFERED_TLS
        } else {
            MAX_CIPHERTEXT + RECORD_HEADER_LEN
        };
        let pending = self.incoming.len() - self.incoming_pos;
        // Decrypted content never grows beyond the size of its wire records.
        let room = limit
            .saturating_sub(pending)
            .min(MAX_BUFFERED_TLS.saturating_sub(pending + self.plaintext.len()));
        if room == 0 {
            return Err(io::Error::other("incoming TLS buffer full"));
        }
        let mut buf = [0u8; 8192];
        let read_size = room.min(buf.len());
        let n = rd.read(&mut buf[..read_size])?;
        self.transport_eof = n == 0;
        self.incoming.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn write_tls(&mut self, wr: &mut dyn Write) -> io::Result<usize> {
        if self.outgoing.is_empty() {
            return Ok(0);
        }
        let n = {
            let (front, _) = self.outgoing.as_slices();
            wr.write(front)?
        };
        self.outgoing.drain(..n);
        Ok(n)
    }

    fn process_new_packets(&mut self) -> Result<IoState> {
        if let Some(err) = &self.failed {
            return Err(err.clone());
        }
        self.process_records()?;
        Ok(self.io_state())
    }

    fn process_records(&mut self) -> Result<()> {
        while !self.read_closed {
            let available = self.incoming.len() - self.incoming_pos;
            if available < RECORD_HEADER_LEN {
                break;
            }
            let start = self.incoming_pos;
            let body = start + RECORD_HEADER_LEN;
            let header: [u8; RECORD_HEADER_LEN] = self.incoming[start..body].try_into().unwrap();
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            let limit = if header[0] == CONTENT_APP {
                MAX_CIPHERTEXT
            } else {
                MAX_PLAINTEXT
            };
            if len > limit {
                return Err(self.fail(
                    AlertDescription::RecordOverflow,
                    Error::PeerMisbehaved("record too large"),
                ));
            }
            if available < RECORD_HEADER_LEN + len {
                break;
            }
            let payload = self.incoming[body..body + len].to_vec();
            self.incoming_pos = body + len;
            if self.incoming_pos > 8 * 1024 && self.incoming_pos * 2 > self.incoming.len() {
                self.incoming.drain(..self.incoming_pos);
                self.incoming_pos = 0;
            }
            self.handle_record(header, payload)?;
        }
        if self.read_closed || self.incoming_pos == self.incoming.len() {
            self.incoming.clear();
            self.incoming_pos = 0;
        }
        Ok(())
    }

    fn handle_record(
        &mut self,
        header: [u8; RECORD_HEADER_LEN],
        mut payload: Vec<u8>,
    ) -> Result<()> {
        let version = u16::from_be_bytes([header[1], header[2]]);
        if !(0x0301..=0x0303).contains(&version) {
            return Err(self.fail(
                AlertDescription::ProtocolVersion,
                Error::PeerIncompatible("unsupported record version"),
            ));
        }
        match header[0] {
            CONTENT_CCS => {
                if !self.is_handshaking()
                    || self.state == State::ServerWaitClientHello
                    || (self.state == State::ClientWaitServerHello && self.wants_write())
                    || self.hs_protection.is_some()
                    || self.received_ccs == MAX_DUMMY_CCS
                {
                    return Err(self.fail(
                        AlertDescription::UnexpectedMessage,
                        Error::InappropriateMessage,
                    ));
                }
                if payload.as_slice() != [0x01] {
                    return Err(self.fail(
                        AlertDescription::UnexpectedMessage,
                        Error::PeerMisbehaved("invalid change_cipher_spec"),
                    ));
                }
                self.received_ccs += 1;
                Ok(())
            }
            CONTENT_APP => {
                let Some((protection, key)) = self.read_key.as_mut() else {
                    return Err(self.fail(
                        AlertDescription::UnexpectedMessage,
                        Error::InappropriateMessage,
                    ));
                };
                let protection = *protection;
                let n = match key.open(&header, &mut payload) {
                    Ok(n) => n,
                    Err(err @ Error::RecordLimitReached) => {
                        return Err(self.fail(AlertDescription::InternalError, err));
                    }
                    Err(err) => {
                        return Err(self.fail(AlertDescription::BadRecordMac, err));
                    }
                };
                if n > MAX_PLAINTEXT + 1 {
                    return Err(self.fail(
                        AlertDescription::RecordOverflow,
                        Error::PeerMisbehaved("inner plaintext too large"),
                    ));
                }
                let (content, inner) = match crypto::unpad(&payload[..n]) {
                    Ok(v) => v,
                    Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
                };
                self.dispatch_content(protection, inner, content)
            }
            typ @ (CONTENT_HANDSHAKE | CONTENT_ALERT) if self.read_key.is_none() => {
                self.dispatch_content(Protection::Plaintext, typ, &payload)
            }
            _ => Err(self.fail(
                AlertDescription::UnexpectedMessage,
                Error::InappropriateMessage,
            )),
        }
    }

    fn dispatch_content(
        &mut self,
        protection: Protection,
        content_type: u8,
        content: &[u8],
    ) -> Result<()> {
        if self.hs_protection.is_some() && content_type != CONTENT_HANDSHAKE {
            return Err(self.fail(
                AlertDescription::UnexpectedMessage,
                Error::InappropriateMessage,
            ));
        }
        match content_type {
            CONTENT_HANDSHAKE => self.push_handshake(protection, content),
            CONTENT_APP => {
                if protection != Protection::Application {
                    return Err(self.fail(
                        AlertDescription::UnexpectedMessage,
                        Error::InappropriateMessage,
                    ));
                }
                self.plaintext.extend(content);
                Ok(())
            }
            CONTENT_ALERT => self.handle_alert(content),
            _ => Err(self.fail(
                AlertDescription::UnexpectedMessage,
                Error::PeerMisbehaved("unknown inner content type"),
            )),
        }
    }

    fn handle_alert(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() != 2 || !matches!(payload[0], 1 | 2) {
            return Err(self.fail(
                AlertDescription::DecodeError,
                Error::Decode("invalid alert"),
            ));
        }
        let desc = AlertDescription::from_u8(payload[1]);
        if desc == AlertDescription::CloseNotify && self.handshake_complete {
            self.read_closed = true;
            self.read_key = None;
            return Ok(());
        }
        Err(self.terminate(Error::AlertReceived(desc)))
    }

    fn push_handshake(&mut self, protection: Protection, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() || self.hs_protection.is_some_and(|level| level != protection) {
            return Err(self.fail(
                AlertDescription::UnexpectedMessage,
                Error::InappropriateMessage,
            ));
        }
        self.hs_protection = Some(protection);
        self.hs_buf.extend_from_slice(bytes);
        while self.hs_buf.len() >= 4 {
            let len = codec::u24_at(&self.hs_buf[1..4]);
            if len > MAX_HANDSHAKE_MESSAGE {
                return Err(self.fail(
                    AlertDescription::DecodeError,
                    Error::Decode("handshake message too large"),
                ));
            }
            if self.hs_buf.len() < 4 + len {
                break;
            }
            let changes_keys = matches!(
                (self.state, self.hs_buf[0]),
                (State::ServerWaitClientHello, HS_CLIENT_HELLO)
                    | (State::ClientWaitServerHello, HS_SERVER_HELLO)
                    | (
                        State::ClientWaitFinished | State::ServerWaitFinished,
                        HS_FINISHED
                    )
            );
            if changes_keys && self.hs_buf.len() != 4 + len {
                return Err(self.fail(
                    AlertDescription::UnexpectedMessage,
                    Error::InappropriateMessage,
                ));
            }
            let msg: Vec<u8> = self.hs_buf.drain(..4 + len).collect();
            self.on_handshake(&msg)?;
        }
        if self.hs_buf.is_empty() {
            self.hs_protection = None;
        }
        Ok(())
    }

    fn on_handshake(&mut self, msg: &[u8]) -> Result<()> {
        if self.state == State::Connected {
            return self.post_handshake(msg);
        }
        match msg[0] {
            HS_FINISHED => self.on_finished(msg),
            HS_CERT_VERIFY => self.on_cert_verify(msg),
            _ => {
                self.transcript.extend_from_slice(msg);
                self.dispatch_handshake(msg)
            }
        }
    }

    fn post_handshake(&mut self, msg: &[u8]) -> Result<()> {
        match msg[0] {
            HS_NEW_SESSION_TICKET if self.role == Role::Client => {
                let exts = msgs::parse_new_session_ticket(&msg[4..])
                    .map_err(|err| self.fail_parse(err))?;
                for ext in exts {
                    match ext.typ {
                        EXT_EARLY_DATA if ext.data.len() == 4 => (),
                        EXT_EARLY_DATA => {
                            return Err(self.fail_parse(Error::Decode("ticket early_data length")))
                        }
                        typ if msgs::is_known_tls13_extension(typ) => {
                            return Err(self.fail(
                                AlertDescription::IllegalParameter,
                                Error::PeerMisbehaved("extension forbidden in NewSessionTicket"),
                            ));
                        }
                        _ => (), // Unrecognized ticket extensions are ignored.
                    }
                }
                self.tickets = self.tickets.saturating_add(1);
                Ok(())
            }
            HS_KEY_UPDATE => Err(self.fail(
                AlertDescription::UnexpectedMessage,
                Error::PeerIncompatible("KeyUpdate is not supported"),
            )),
            _ => Err(self.fail(
                AlertDescription::UnexpectedMessage,
                Error::InappropriateMessage,
            )),
        }
    }

    fn dispatch_handshake(&mut self, msg: &[u8]) -> Result<()> {
        match (self.role, self.state, msg[0]) {
            (Role::Server, State::ServerWaitClientHello, HS_CLIENT_HELLO) => {
                self.server_client_hello(msg)
            }
            (Role::Client, State::ClientWaitServerHello, HS_SERVER_HELLO) => {
                self.client_server_hello(msg)
            }
            (Role::Client, State::ClientWaitEe, HS_ENCRYPTED_EXTENSIONS) => self.client_ee(msg),
            (Role::Client, State::ClientWaitCert, HS_CERTIFICATE) => self.client_certificate(msg),
            (Role::Client, State::ClientWaitCert, HS_CERT_REQUEST) => Err(self.fail(
                AlertDescription::HandshakeFailure,
                Error::PeerIncompatible("client authentication is not supported"),
            )),
            _ => Err(self.fail(
                AlertDescription::UnexpectedMessage,
                Error::InappropriateMessage,
            )),
        }
    }

    fn server_client_hello(&mut self, msg: &[u8]) -> Result<()> {
        let ch = match msgs::parse_client_hello(msg) {
            Ok(ch) => ch,
            Err(err) => {
                let alert = match err {
                    Error::PeerIncompatible(_) => AlertDescription::ProtocolVersion,
                    Error::PeerMisbehaved(_) => AlertDescription::IllegalParameter,
                    _ => AlertDescription::DecodeError,
                };
                return Err(self.fail(alert, err));
            }
        };
        let versions = match find_ext(&ch.extensions, EXT_SUPPORTED_VERSIONS) {
            Some(data) => match msgs::parse_versions(data) {
                Ok(v) => v,
                Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
            },
            None => {
                return Err(self.fail(
                    AlertDescription::ProtocolVersion,
                    Error::PeerIncompatible(
                        "ClientHello has no supported_versions; TLS 1.2 is not implemented",
                    ),
                ));
            }
        };
        if !versions.contains(&TLS13) {
            return Err(self.fail(
                AlertDescription::ProtocolVersion,
                Error::PeerIncompatible("peer did not offer TLS 1.3"),
            ));
        }
        let sigs = match find_ext(&ch.extensions, EXT_SIGNATURE_ALGORITHMS) {
            Some(data) => match msgs::parse_u16_list(data) {
                Ok(v) => v,
                Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
            },
            None => {
                return Err(self.fail(
                    AlertDescription::MissingExtension,
                    Error::PeerIncompatible("missing signature_algorithms"),
                ));
            }
        };
        let modes = find_ext(&ch.extensions, EXT_PSK_KEY_EXCHANGE_MODES);
        if let Some(data) = modes {
            msgs::validate_psk_modes(data).map_err(|err| self.fail_parse(err))?;
        }
        let psk = find_ext(&ch.extensions, EXT_PRE_SHARED_KEY);
        if let Some(data) = psk {
            if ch.extensions.last().map(|ext| ext.typ) != Some(EXT_PRE_SHARED_KEY) {
                return Err(self.fail_parse(Error::PeerMisbehaved(
                    "pre_shared_key must be the last extension",
                )));
            }
            if modes.is_none() {
                return Err(self.fail(
                    AlertDescription::MissingExtension,
                    Error::PeerMisbehaved("missing psk_key_exchange_modes"),
                ));
            }
            msgs::validate_psk_offer(data).map_err(|err| self.fail_parse(err))?;
        }
        if let Some(data) = find_ext(&ch.extensions, EXT_EARLY_DATA) {
            if psk.is_none() || !data.is_empty() {
                return Err(self.fail_parse(Error::PeerMisbehaved("invalid early_data offer")));
            }
        }
        let Some(shares) = find_ext(&ch.extensions, EXT_KEY_SHARE) else {
            return Err(self.fail(
                AlertDescription::MissingExtension,
                Error::PeerIncompatible("missing key_share"),
            ));
        };
        let Some(offered_groups) = find_ext(&ch.extensions, EXT_SUPPORTED_GROUPS) else {
            return Err(self.fail(
                AlertDescription::MissingExtension,
                Error::PeerMisbehaved("missing supported_groups"),
            ));
        };
        let offered_groups =
            msgs::parse_u16_list(offered_groups).map_err(|err| self.fail_parse(err))?;
        let shares =
            msgs::parse_key_shares(shares, &offered_groups).map_err(|err| self.fail_parse(err))?;
        if let Some(data) = find_ext(&ch.extensions, EXT_SERVER_NAME) {
            self.sni = msgs::parse_sni(data).map_err(|err| self.fail_parse(err))?;
        }
        if let Some(data) = find_ext(&ch.extensions, EXT_RECORD_SIZE_LIMIT) {
            self.note_record_limit(data)
                .map_err(|err| self.fail_parse(err))?;
        }
        let suite = match self.select_suite(&ch.cipher_suites) {
            Ok(suite) => suite,
            Err(err) => return Err(self.fail(AlertDescription::HandshakeFailure, err)),
        };
        let (group, share) = match self.select_group(&shares) {
            Ok(v) => v,
            Err(err) => return Err(self.fail(AlertDescription::HandshakeFailure, err)),
        };
        let (server_share, shared) = match crypto::respond(group, share) {
            Ok(v) => v,
            Err(err) => {
                let alert = match err {
                    Error::PeerMisbehaved(_) => AlertDescription::IllegalParameter,
                    _ => AlertDescription::InternalError,
                };
                return Err(self.fail(alert, err));
            }
        };
        let client_alpn = match find_ext(&ch.extensions, EXT_ALPN) {
            Some(data) => match msgs::parse_alpn(data) {
                Ok(v) => Some(v),
                Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
            },
            None => None,
        };
        let selected_alpn = if let Some(client_alpn) = client_alpn.as_ref() {
            if self.alpn_protocols.is_empty() {
                None
            } else {
                match self
                    .alpn_protocols
                    .iter()
                    .find(|p| client_alpn.iter().any(|c| c == *p))
                {
                    Some(proto) => Some(proto.clone()),
                    None => {
                        return Err(self.fail(
                            AlertDescription::NoApplicationProtocol,
                            Error::PeerIncompatible("no overlapping ALPN protocol"),
                        ));
                    }
                }
            }
        } else {
            None
        };
        let scheme = match select_scheme(self.signer.as_ref().unwrap(), &sigs) {
            Ok(s) => s,
            Err(err) => return Err(self.fail(AlertDescription::HandshakeFailure, err)),
        };

        self.suite = Some(suite);
        self.group = Some(group);
        let random = match server_random() {
            Ok(r) => r,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        let sh = match msgs::build_server_hello(
            &random,
            &ch.session_id,
            suite.suite().as_u16(),
            group.as_u16(),
            &server_share,
        ) {
            Ok(m) => m,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.transcript.extend_from_slice(&sh);
        self.queue_plaintext(CONTENT_HANDSHAKE, &sh);
        self.queue_ccs();
        if let Err(err) = self.install_handshake_keys(&shared) {
            return Err(self.fail(AlertDescription::InternalError, err));
        }
        drop(shared);

        let mut ee_parts = Vec::new();
        if self.sni.is_some() {
            match msgs::ext(EXT_SERVER_NAME, &[]) {
                Ok(e) => ee_parts.push(e),
                Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
            }
        }
        if let Some(proto) = &selected_alpn {
            let mut one = Vec::new();
            if let Err(err) = codec::put_vec8(&mut one, proto) {
                return Err(self.fail(AlertDescription::InternalError, err));
            }
            let mut body = Vec::new();
            if let Err(err) = codec::put_vec16(&mut body, &one) {
                return Err(self.fail(AlertDescription::InternalError, err));
            }
            match msgs::ext(EXT_ALPN, &body) {
                Ok(e) => ee_parts.push(e),
                Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
            }
        }
        let ee = match msgs::build_encrypted_extensions(&ee_parts) {
            Ok(m) => m,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.transcript.extend_from_slice(&ee);
        let ders: Vec<Vec<u8>> = self.certs.iter().map(|c| c.as_ref().to_vec()).collect();
        let cert_msg = match msgs::build_certificate(&ders) {
            Ok(m) => m,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.transcript.extend_from_slice(&cert_msg);
        let to_sign = cert_verify_message(suite.hash, &self.transcript, true);
        let signature = match self.signer.as_ref().unwrap().sign(scheme, &to_sign) {
            Ok(sig) => sig,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        let cv = match msgs::build_cert_verify(scheme, &signature) {
            Ok(m) => m,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.transcript.extend_from_slice(&cv);
        let finished_hash = self.hash_transcript();
        let ks = self.ks.as_ref().unwrap();
        let verify_data = match ks.finished_verify_data(&ks.server_hs, &finished_hash) {
            Ok(v) => v,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        let finished = match msgs::build_finished(&verify_data) {
            Ok(m) => m,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.transcript.extend_from_slice(&finished);
        let mut flight = Vec::new();
        flight.extend_from_slice(&ee);
        flight.extend_from_slice(&cert_msg);
        flight.extend_from_slice(&cv);
        flight.extend_from_slice(&finished);
        // The transcript hash for application secrets includes server Finished
        // and excludes client Finished. `finished` is already in `transcript`.
        let app_hash = self.hash_transcript();
        if let Err(err) = self.seal_records(CONTENT_HANDSHAKE, &flight) {
            return Err(self.fail(AlertDescription::InternalError, err));
        }
        let ks = self.ks.as_mut().unwrap();
        ks.server_hs.zeroize();
        let app = match ks.derive_application(&app_hash) {
            Ok(app) => app,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.write_key = match TrafficKey::from_secret(suite, &app.server) {
            Ok(key) => Some(key),
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.next_read_key = match TrafficKey::from_secret(suite, &app.client) {
            Ok(key) => Some(key),
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.exporter = Some(app.exporter);
        self.alpn = selected_alpn;
        self.state = State::ServerWaitFinished;
        Ok(())
    }

    fn client_server_hello(&mut self, msg: &[u8]) -> Result<()> {
        let sh = msgs::parse_server_hello(msg).map_err(|err| self.fail_parse(err))?;
        if sh.random == msgs::HRR_RANDOM {
            return Err(self.fail(
                AlertDescription::HandshakeFailure,
                Error::PeerIncompatible("HelloRetryRequest is not supported"),
            ));
        }
        if msgs::is_downgrade(&sh.random) {
            return Err(self.fail(
                AlertDescription::IllegalParameter,
                Error::PeerMisbehaved("downgrade sentinel in ServerHello"),
            ));
        }
        if sh.session_id != self.session_id {
            return Err(self.fail(
                AlertDescription::IllegalParameter,
                Error::PeerMisbehaved("legacy_session_id echo mismatch"),
            ));
        }
        self.validate_server_extensions(
            &sh.extensions,
            &[EXT_SUPPORTED_VERSIONS, EXT_KEY_SHARE, EXT_PRE_SHARED_KEY],
        )?;
        match find_ext(&sh.extensions, EXT_SUPPORTED_VERSIONS) {
            Some(data) if data == TLS13.to_be_bytes() => (),
            Some(_) => {
                return Err(self.fail(
                    AlertDescription::ProtocolVersion,
                    Error::PeerIncompatible("ServerHello did not select TLS 1.3"),
                ));
            }
            None => {
                return Err(self.fail(
                    AlertDescription::MissingExtension,
                    Error::PeerMisbehaved("ServerHello missing supported_versions"),
                ));
            }
        };
        let suite = match self
            .cipher_suites
            .iter()
            .copied()
            .find(|s| s.suite().as_u16() == sh.cipher_suite)
        {
            Some(suite) => suite,
            None => {
                return Err(self.fail(
                    AlertDescription::IllegalParameter,
                    Error::PeerMisbehaved("ServerHello cipher suite was not offered"),
                ));
            }
        };
        let (group_id, server_share) = match find_ext(&sh.extensions, EXT_KEY_SHARE) {
            Some(data) => match msgs::parse_server_share(data) {
                Ok(v) => v,
                Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
            },
            None => {
                return Err(self.fail(
                    AlertDescription::MissingExtension,
                    Error::PeerMisbehaved("ServerHello missing key_share"),
                ));
            }
        };
        let index = self
            .client_shares
            .iter()
            .position(|share| share.group.as_u16() == group_id);
        let Some(index) = index else {
            return Err(self.fail(
                AlertDescription::IllegalParameter,
                Error::PeerMisbehaved("server selected a group that was not offered"),
            ));
        };
        let chosen = self.client_shares.remove(index);
        self.client_shares.clear();
        let shared = match crypto::finish_share(chosen.secret, server_share) {
            Ok(s) => s,
            Err(err) => {
                let alert = match err {
                    Error::PeerMisbehaved(_) => AlertDescription::IllegalParameter,
                    _ => AlertDescription::InternalError,
                };
                return Err(self.fail(alert, err));
            }
        };
        self.suite = Some(suite);
        self.group = Some(chosen.group);
        if let Err(err) = self.install_handshake_keys(&shared) {
            return Err(self.fail(AlertDescription::InternalError, err));
        }
        drop(shared);
        self.state = State::ClientWaitEe;
        Ok(())
    }

    fn client_ee(&mut self, msg: &[u8]) -> Result<()> {
        let exts = msgs::parse_extensions(&msg[4..]).map_err(|err| self.fail_parse(err))?;
        self.validate_server_extensions(
            &exts,
            &[
                EXT_SERVER_NAME,
                EXT_SUPPORTED_GROUPS,
                EXT_ALPN,
                EXT_RECORD_SIZE_LIMIT,
                EXT_EARLY_DATA,
            ],
        )?;
        if let Some(data) = find_ext(&exts, EXT_SERVER_NAME) {
            if !data.is_empty() {
                return Err(self.fail_parse(Error::Decode("nonempty server_name acknowledgement")));
            }
        }
        if let Some(data) = find_ext(&exts, EXT_SUPPORTED_GROUPS) {
            msgs::parse_u16_list(data).map_err(|err| self.fail_parse(err))?;
        }
        if let Some(data) = find_ext(&exts, EXT_ALPN) {
            let protos = match msgs::parse_alpn(data) {
                Ok(v) => v,
                Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
            };
            if protos.len() != 1 || !self.alpn_protocols.iter().any(|p| p == &protos[0]) {
                return Err(self.fail(
                    AlertDescription::IllegalParameter,
                    Error::PeerMisbehaved("server selected an ALPN protocol that was not offered"),
                ));
            }
            self.alpn = Some(protos.into_iter().next().unwrap());
        }
        self.state = State::ClientWaitCert;
        Ok(())
    }

    fn validate_server_extensions(
        &mut self,
        exts: &[msgs::Extension<'_>],
        allowed: &[u16],
    ) -> Result<()> {
        for ext in exts {
            if !allowed.contains(&ext.typ) && msgs::is_known_tls13_extension(ext.typ) {
                return Err(self.fail(
                    AlertDescription::IllegalParameter,
                    Error::PeerMisbehaved("extension forbidden in this server message"),
                ));
            }
            if !allowed.contains(&ext.typ) || !self.offered_extensions.contains(&ext.typ) {
                return Err(self.fail(
                    AlertDescription::UnsupportedExtension,
                    Error::PeerMisbehaved("server extension was not offered"),
                ));
            }
        }
        Ok(())
    }

    fn client_certificate(&mut self, msg: &[u8]) -> Result<()> {
        let entries = msgs::parse_certificate(msg).map_err(|err| self.fail_parse(err))?;
        let mut certs = Vec::with_capacity(entries.len());
        for entry in entries {
            self.validate_server_extensions(&entry.extensions, &[EXT_STATUS_REQUEST, EXT_SCT])?;
            certs.push(CertificateDer::from(entry.der.to_vec()));
        }
        let name = self
            .server_name
            .clone()
            .ok_or_else(|| Error::General("missing server name".into()));
        let name = match name {
            Ok(name) => name,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        let roots = self.roots.as_ref().unwrap().roots.clone();
        if let Err(err) = crate::verify::verify_server_chain(&certs, &roots, &name) {
            let alert = match &err {
                Error::InvalidCertificate(cert) => crate::verify::alert_for(cert),
                _ => AlertDescription::BadCertificate,
            };
            return Err(self.fail(alert, err));
        }
        self.pending_peer_certs = Some(certs);
        self.state = State::ClientWaitCv;
        Ok(())
    }

    fn on_cert_verify(&mut self, msg: &[u8]) -> Result<()> {
        if self.role != Role::Client || self.state != State::ClientWaitCv {
            return Err(self.fail(
                AlertDescription::UnexpectedMessage,
                Error::InappropriateMessage,
            ));
        }
        let (scheme, sig) = match msgs::parse_cert_verify(msg) {
            Ok(v) => v,
            Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
        };
        if !CERT_VERIFY_SCHEMES.contains(&scheme) {
            return Err(self.fail(
                AlertDescription::IllegalParameter,
                Error::PeerIncompatible("CertificateVerify scheme was not offered"),
            ));
        }
        let suite = self.suite.unwrap();
        let signed = cert_verify_message(suite.hash, &self.transcript, true);
        let cert = &self.pending_peer_certs.as_ref().unwrap()[0];
        if let Err(err) = crate::verify::verify_cert_signature(cert, scheme, &signed, &sig) {
            return Err(self.fail(AlertDescription::DecryptError, err));
        }
        self.peer_certs = self.pending_peer_certs.take();
        self.transcript.extend_from_slice(msg);
        self.state = State::ClientWaitFinished;
        Ok(())
    }

    fn on_finished(&mut self, msg: &[u8]) -> Result<()> {
        let expected_state = match self.role {
            Role::Client => State::ClientWaitFinished,
            Role::Server => State::ServerWaitFinished,
        };
        if self.state != expected_state {
            return Err(self.fail(
                AlertDescription::UnexpectedMessage,
                Error::InappropriateMessage,
            ));
        }
        let vd = match msgs::parse_finished(msg) {
            Ok(v) => v,
            Err(err) => return Err(self.fail(AlertDescription::DecodeError, err)),
        };
        let suite = self.suite.unwrap();
        let transcript_hash = suite.hash.hash(&self.transcript);
        let ks = self.ks.as_ref().unwrap();
        let base = match self.role {
            Role::Client => &ks.server_hs,
            Role::Server => &ks.client_hs,
        };
        let expect = match ks.finished_verify_data(base, &transcript_hash) {
            Ok(v) => v,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        if !ct_eq(vd, &expect) {
            return Err(self.fail(AlertDescription::DecryptError, Error::DecryptError));
        }
        self.transcript.extend_from_slice(msg);
        if self.role == Role::Client {
            self.client_send_finished()
        } else {
            self.server_complete()
        }
    }

    fn client_send_finished(&mut self) -> Result<()> {
        let suite = self.suite.unwrap();
        // Transcript currently includes the server Finished and not ours.
        let transcript_hash = suite.hash.hash(&self.transcript);
        let vd = match self
            .ks
            .as_ref()
            .unwrap()
            .finished_verify_data(&self.ks.as_ref().unwrap().client_hs, &transcript_hash)
        {
            Ok(v) => v,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        let fin = match msgs::build_finished(&vd) {
            Ok(m) => m,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.queue_ccs();
        if let Err(err) = self.seal_records(CONTENT_HANDSHAKE, &fin) {
            return Err(self.fail(AlertDescription::InternalError, err));
        }
        self.transcript.extend_from_slice(&fin);
        let app = match self
            .ks
            .as_mut()
            .unwrap()
            .derive_application(&transcript_hash)
        {
            Ok(app) => app,
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.read_key = match TrafficKey::from_secret(suite, &app.server) {
            Ok(k) => Some((Protection::Application, k)),
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.write_key = match TrafficKey::from_secret(suite, &app.client) {
            Ok(k) => Some(k),
            Err(err) => return Err(self.fail(AlertDescription::InternalError, err)),
        };
        self.exporter = Some(app.exporter);
        self.finish_handshake()
    }

    fn server_complete(&mut self) -> Result<()> {
        let key = self
            .next_read_key
            .take()
            .expect("application read key derived");
        self.read_key = Some((Protection::Application, key));
        self.finish_handshake()
    }

    fn finish_handshake(&mut self) -> Result<()> {
        self.ks = None;
        if let Err(err) = self.flush_pending() {
            return Err(self.fail(AlertDescription::InternalError, err));
        }
        self.state = State::Connected;
        self.handshake_complete = true;
        Ok(())
    }

    fn note_record_limit(&mut self, data: &[u8]) -> Result<()> {
        if data.len() != 2 {
            return Err(Error::Decode("record_size_limit"));
        }
        let limit = u16::from_be_bytes([data[0], data[1]]);
        if limit < 64 {
            return Err(Error::PeerMisbehaved("record_size_limit below 64"));
        }
        self.peer_record_limit = Some(limit);
        Ok(())
    }

    fn select_suite(&self, offered: &[u16]) -> Result<SupportedCipherSuite> {
        let found = if self.ignore_client_order {
            self.cipher_suites
                .iter()
                .copied()
                .find(|suite| offered.contains(&suite.suite().as_u16()))
        } else {
            offered.iter().find_map(|id| {
                self.cipher_suites
                    .iter()
                    .copied()
                    .find(|suite| suite.suite().as_u16() == *id)
            })
        };
        found.ok_or(Error::PeerIncompatible("no cipher suite in common"))
    }

    fn select_group<'a>(&self, shares: &[(u16, &'a [u8])]) -> Result<(NamedGroup, &'a [u8])> {
        // The local list contains at most the four supported groups.
        if self.ignore_client_order {
            for group in &self.groups {
                if let Some((_, share)) = shares.iter().find(|(id, _)| *id == group.as_u16()) {
                    return Ok((*group, share));
                }
            }
        } else {
            for (id, share) in shares {
                if self.groups.contains(&NamedGroup(*id)) {
                    return Ok((NamedGroup(*id), share));
                }
            }
        }
        Err(Error::PeerIncompatible(
            "no compatible key share; HelloRetryRequest is not implemented",
        ))
    }

    fn flush_pending(&mut self) -> Result<()> {
        if self.pending_app.is_empty() {
            return Ok(());
        }
        let data = std::mem::take(&mut self.pending_app);
        self.seal_records(CONTENT_APP, &data)
    }

    fn write_app(&mut self, data: &[u8]) -> io::Result<usize> {
        if let Some(err) = &self.failed {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, err.clone()));
        }
        if self.write_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS write side has closed",
            ));
        }
        if data.is_empty() {
            return Ok(0);
        }
        if !self.handshake_complete {
            let room = self.buffer_limit.saturating_sub(self.pending_app.len());
            let n = data.len().min(room);
            self.pending_app.extend_from_slice(&data[..n]);
            return Ok(n);
        }
        // Apply the remaining TLS queue allowance to plaintext, as rustls does.
        // Record headers, inner content types, and tags add to the wire size.
        let n = data
            .len()
            .min(self.buffer_limit.saturating_sub(self.outgoing.len()));
        self.seal_records(CONTENT_APP, &data[..n])
            .map_err(|err| io::Error::from(self.fail(AlertDescription::InternalError, err)))?;
        Ok(n)
    }

    fn send_close_notify(&mut self) {
        if self.write_closed {
            return;
        }
        if let Err(err) = self.send_alert(AlertDescription::CloseNotify) {
            self.terminate(err);
        } else if !self.handshake_complete {
            self.terminate(Error::HandshakeNotComplete);
        }
    }

    fn complete_io<T: Read + Write>(&mut self, io: &mut T) -> io::Result<(usize, usize)> {
        let mut read = 0;
        let mut written = 0;
        if self.failed.is_some() || self.incoming_pos < self.incoming.len() {
            self.process_io_packets(io)?;
        }
        loop {
            let handshaking = self.is_handshaking();
            let mut blocked_write = None;
            while self.wants_write() {
                match self.write_tls(io) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write_tls wrote zero bytes",
                        ));
                    }
                    Ok(n) => {
                        written += n;
                        self.transport_needs_flush = true;
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        blocked_write = Some(err);
                        break;
                    }
                    Err(err) => return Err(err),
                }
            }
            let flushed_output = self.transport_needs_flush;
            if flushed_output {
                loop {
                    match io.flush() {
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        result => result?,
                    }
                    break;
                }
                self.transport_needs_flush = false;
            }
            if !handshaking && flushed_output {
                return Ok((read, written));
            }

            let mut blocked_read = None;
            let wants_read = self.wants_read();
            if wants_read {
                loop {
                    match self.read_tls(io) {
                        Ok(n) => read += n,
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            blocked_read = Some(err)
                        }
                        Err(err) => return Err(err),
                    }
                    break;
                }
                self.process_io_packets(io)?;
            }
            if self.is_handshaking() && self.transport_eof {
                self.terminate(Error::HandshakeNotComplete);
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "transport closed before TLS handshake completion",
                ));
            }
            if let Some(err) = blocked_write.take_if(|_| !wants_read) {
                return if written == 0 {
                    Err(err)
                } else {
                    Ok((read, written))
                };
            }
            if let Some(err) = blocked_read.take_if(|_| !self.wants_write()) {
                return if read == 0 {
                    Err(err)
                } else {
                    Ok((read, written))
                };
            }
            if handshaking && !self.is_handshaking() && self.wants_write() {
                continue;
            }
            if let (Some(err), Some(_)) = (blocked_write, blocked_read) {
                if read == 0 && written == 0 {
                    return Err(err);
                }
                return Ok((read, written));
            }
            if !handshaking || !self.is_handshaking() {
                return Ok((read, written));
            }
        }
    }

    fn process_io_packets<T: Write>(&mut self, io: &mut T) -> io::Result<()> {
        if let Err(err) = self.process_new_packets() {
            let _ = self.write_tls(io);
            let _ = io.flush();
            let kind = if self.transport_eof && matches!(err, Error::HandshakeNotComplete) {
                io::ErrorKind::UnexpectedEof
            } else {
                io::ErrorKind::InvalidData
            };
            return Err(io::Error::new(kind, err));
        }
        Ok(())
    }

    fn complete_prior_io<T: Read + Write>(&mut self, io: &mut T) -> io::Result<()> {
        while self.is_handshaking()
            || self.wants_write()
            || self.transport_needs_flush
            || self.failed.is_some()
        {
            let (read, written) = self.complete_io(io)?;
            if read == 0 && written == 0 && (self.is_handshaking() || self.wants_write()) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
        }
        Ok(())
    }

    fn is_handshaking(&self) -> bool {
        !matches!(self.state, State::Connected | State::Closed)
    }

    fn wants_read(&self) -> bool {
        self.failed.is_none()
            && !self.read_closed
            && !self.transport_eof
            && self.plaintext.is_empty()
            && (self.handshake_complete || (!self.wants_write() && !self.transport_needs_flush))
    }

    fn wants_write(&self) -> bool {
        !self.outgoing.is_empty()
    }

    fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<()> {
        if !self.handshake_complete {
            return Err(Error::HandshakeNotComplete);
        }
        let suite = self.suite.ok_or(Error::HandshakeNotComplete)?;
        let secret = self
            .exporter
            .as_ref()
            .ok_or(Error::HandshakeNotComplete)?
            .as_slice();
        crypto::export_keying_material(suite.hash, secret, label, context, out)
    }
}

fn select_scheme(signer: &crypto::SignerKind, peer: &[u16]) -> Result<u16> {
    for scheme in peer {
        if signer.schemes().contains(scheme) {
            return Ok(*scheme);
        }
    }
    Err(Error::PeerIncompatible("no signature scheme in common"))
}

fn server_random() -> Result<[u8; 32]> {
    for _ in 0..8 {
        let mut random = [0u8; 32];
        crypto::fill_random(&mut random)?;
        if random != msgs::HRR_RANDOM && !msgs::is_downgrade(&random) {
            return Ok(random);
        }
    }
    Err(Error::FailedToGetRandom)
}

fn trace(args: std::fmt::Arguments<'_>) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *ON.get_or_init(|| std::env::var_os("QUMTLS_TRACE").is_some()) {
        eprintln!("qumtls: {args}");
    }
}

/// A TLS 1.3 server connection.
pub struct ServerConnection {
    core: Core,
}

impl ServerConnection {
    pub fn new(config: Arc<ServerConfig>) -> Result<Self> {
        config.check()?;
        trace(format_args!(
            "server connection groups={} suites={}",
            config.groups.len(),
            config.cipher_suites.len()
        ));
        Ok(Self {
            core: Core {
                role: Role::Server,
                state: State::ServerWaitClientHello,
                transcript: Vec::new(),
                suite: None,
                group: None,
                ks: None,
                exporter: None,
                read_key: None,
                next_read_key: None,
                write_key: None,
                incoming: Vec::new(),
                incoming_pos: 0,
                outgoing: VecDeque::new(),
                plaintext: VecDeque::new(),
                hs_buf: Vec::new(),
                hs_protection: None,
                pending_app: Zeroizing::default(),
                pending_peer_certs: None,
                peer_certs: None,
                alpn: None,
                sni: None,
                read_closed: false,
                write_closed: false,
                transport_eof: false,
                transport_needs_flush: false,
                handshake_complete: false,
                received_ccs: 0,
                failed: None,
                buffer_limit: 64 * 1024,
                max_fragment_cfg: config.max_fragment_size,
                peer_record_limit: None,
                tickets: 0,
                alpn_protocols: config.alpn_protocols.clone(),
                cipher_suites: config.cipher_suites.clone(),
                groups: config.groups.clone(),
                ignore_client_order: config.ignore_client_order,
                certs: config.certs.clone(),
                signer: Some(Arc::clone(&config.signer)),
                roots: None,
                server_name: None,
                enable_sni: false,
                client_shares: Vec::new(),
                offered_extensions: Vec::new(),
                session_id: Vec::new(),
            },
        })
    }

    pub fn server_name(&self) -> Option<&str> {
        self.core.sni.as_deref()
    }
}

/// A TLS 1.3 client connection.
pub struct ClientConnection {
    core: Core,
}

impl ClientConnection {
    pub fn new(config: Arc<ClientConfig>, name: ServerName<'static>) -> Result<Self> {
        config.check()?;
        let mut core = Core {
            role: Role::Client,
            state: State::ClientWaitServerHello,
            transcript: Vec::new(),
            suite: None,
            group: None,
            ks: None,
            exporter: None,
            read_key: None,
            next_read_key: None,
            write_key: None,
            incoming: Vec::new(),
            incoming_pos: 0,
            outgoing: VecDeque::new(),
            plaintext: VecDeque::new(),
            hs_buf: Vec::new(),
            hs_protection: None,
            pending_app: Zeroizing::default(),
            pending_peer_certs: None,
            peer_certs: None,
            alpn: None,
            sni: None,
            read_closed: false,
            write_closed: false,
            transport_eof: false,
            transport_needs_flush: false,
            handshake_complete: false,
            received_ccs: 0,
            failed: None,
            buffer_limit: 64 * 1024,
            max_fragment_cfg: config.max_fragment_size,
            peer_record_limit: None,
            tickets: 0,
            alpn_protocols: config.alpn_protocols.clone(),
            cipher_suites: config.cipher_suites.clone(),
            groups: config.groups.clone(),
            ignore_client_order: false,
            certs: Vec::new(),
            signer: None,
            roots: Some(config.roots.clone()),
            server_name: Some(name),
            enable_sni: config.enable_sni,
            client_shares: Vec::new(),
            offered_extensions: Vec::new(),
            session_id: Vec::new(),
        };
        queue_client_hello(&mut core)?;
        trace(format_args!(
            "client hello queued, {} bytes",
            core.outgoing.len()
        ));
        Ok(Self { core })
    }
}

fn queue_client_hello(core: &mut Core) -> Result<()> {
    let mut random = [0u8; 32];
    crypto::fill_random(&mut random)?;
    let session_id = crypto::random_vec(32)?;
    core.session_id = session_id.clone();
    let mut shares = Vec::new();
    let mut share_entries = Vec::new();
    let mut group_entries = Vec::new();
    for group in core.groups.clone() {
        let share = crypto::offer_share(group)?;
        codec::put_u16(&mut group_entries, group.as_u16());
        codec::put_u16(&mut share_entries, group.as_u16());
        codec::put_vec16(&mut share_entries, &share.public)?;
        shares.push(share);
    }
    core.client_shares = shares;
    let mut extensions = Vec::new();
    let mut offer = |typ, data: &[u8]| -> Result<()> {
        extensions.push(msgs::ext(typ, data)?);
        core.offered_extensions.push(typ);
        Ok(())
    };
    if core.enable_sni {
        if let Some(ServerName::DnsName(dns)) = &core.server_name {
            let dns = dns.as_ref();
            let hostname = dns.strip_suffix('.').unwrap_or(dns);
            msgs::validate_sni_dns(hostname)?;
            let mut name = Vec::new();
            name.push(0);
            codec::put_vec16(&mut name, hostname.as_bytes())?;
            let mut list = Vec::new();
            codec::put_vec16(&mut list, &name)?;
            offer(EXT_SERVER_NAME, &list)?;
        }
    }
    let mut groups = Vec::new();
    codec::put_vec16(&mut groups, &group_entries)?;
    offer(EXT_SUPPORTED_GROUPS, &groups)?;
    let mut scheme_bytes = Vec::new();
    for scheme in CERT_VERIFY_SCHEMES {
        codec::put_u16(&mut scheme_bytes, scheme);
    }
    let mut sigs = Vec::new();
    codec::put_vec16(&mut sigs, &scheme_bytes)?;
    offer(EXT_SIGNATURE_ALGORITHMS, &sigs)?;
    for scheme in ADDITIONAL_CERT_SCHEMES {
        codec::put_u16(&mut scheme_bytes, scheme);
    }
    sigs.clear();
    codec::put_vec16(&mut sigs, &scheme_bytes)?;
    offer(EXT_SIGNATURE_ALGORITHMS_CERT, &sigs)?;
    if !core.alpn_protocols.is_empty() {
        let mut protos = Vec::new();
        for proto in &core.alpn_protocols {
            codec::put_vec8(&mut protos, proto)?;
        }
        let mut body = Vec::new();
        codec::put_vec16(&mut body, &protos)?;
        offer(EXT_ALPN, &body)?;
    }
    let mut versions = vec![2];
    versions.extend_from_slice(&TLS13.to_be_bytes());
    offer(EXT_SUPPORTED_VERSIONS, &versions)?;
    let mut key_share = Vec::new();
    codec::put_vec16(&mut key_share, &share_entries)?;
    offer(EXT_KEY_SHARE, &key_share)?;
    let suites: Vec<u16> = core
        .cipher_suites
        .iter()
        .map(|suite| suite.suite().as_u16())
        .collect();
    let hello = msgs::build_client_hello(&random, &session_id, &suites, &extensions)?;
    core.transcript.extend_from_slice(&hello);
    core.queue_plaintext(CONTENT_HANDSHAKE, &hello);
    core.state = State::ClientWaitServerHello;
    Ok(())
}

macro_rules! connection_impl {
    ($ty:ty) => {
        impl $ty {
            pub fn read_tls(&mut self, rd: &mut dyn Read) -> io::Result<usize> {
                self.core.read_tls(rd)
            }

            pub fn write_tls(&mut self, wr: &mut dyn Write) -> io::Result<usize> {
                self.core.write_tls(wr)
            }

            pub fn process_new_packets(&mut self) -> Result<IoState> {
                self.core.process_new_packets()
            }

            pub fn reader(&mut self) -> Reader<'_> {
                Reader {
                    plaintext: &mut self.core.plaintext,
                    read_closed: self.core.read_closed,
                    transport_eof: self.core.transport_eof,
                }
            }

            pub fn writer(&mut self) -> Writer<'_> {
                Writer {
                    conn: &mut self.core,
                }
            }

            pub fn wants_read(&self) -> bool {
                self.core.wants_read()
            }

            pub fn wants_write(&self) -> bool {
                self.core.wants_write()
            }

            pub fn is_handshaking(&self) -> bool {
                self.core.is_handshaking()
            }

            pub fn peer_certificates(&self) -> Option<&[CertificateDer<'static>]> {
                self.core.peer_certs.as_deref()
            }

            pub fn alpn_protocol(&self) -> Option<&[u8]> {
                self.core.alpn.as_deref()
            }

            pub fn negotiated_cipher_suite(&self) -> Option<SupportedCipherSuite> {
                self.core.suite
            }

            pub fn negotiated_key_exchange_group(&self) -> Option<NamedGroup> {
                self.core.group
            }

            pub fn protocol_version(&self) -> Option<ProtocolVersion> {
                self.core.suite.map(|_| ProtocolVersion::TLSv1_3)
            }

            pub fn handshake_kind(&self) -> Option<HandshakeKind> {
                self.core.handshake_complete.then_some(HandshakeKind::Full)
            }

            pub fn send_close_notify(&mut self) {
                self.core.send_close_notify();
            }

            pub fn complete_io<T: Read + Write>(
                &mut self,
                io: &mut T,
            ) -> io::Result<(usize, usize)> {
                self.core.complete_io(io)
            }

            /// Limits outbound application buffering. `None` removes this limit.
            /// Handshake and alert records and per-record encryption overhead
            /// can add to the queued wire size.
            pub fn set_buffer_limit(&mut self, limit: Option<usize>) {
                self.core.buffer_limit = limit.unwrap_or(usize::MAX);
            }

            pub fn tls13_tickets_received(&self) -> u32 {
                self.core.tickets
            }

            pub fn export_keying_material(
                &self,
                mut output: impl AsMut<[u8]>,
                label: &[u8],
                context: Option<&[u8]>,
            ) -> Result<impl AsMut<[u8]>> {
                self.core
                    .export_keying_material(output.as_mut(), label, context)?;
                Ok(output)
            }
        }
    };
}

connection_impl!(ServerConnection);
connection_impl!(ClientConnection);

pub(crate) trait ConnIo {
    fn complete_io<T: Read + Write>(&mut self, io: &mut T) -> io::Result<(usize, usize)>;
    fn complete_prior_io<T: Read + Write>(&mut self, io: &mut T) -> io::Result<()>;
    fn wants_read(&self) -> bool;
    fn plaintext_len(&self) -> usize;
    fn read_plaintext(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    fn write_plaintext(&mut self, buf: &[u8]) -> io::Result<usize>;
}

macro_rules! con_io {
    ($ty:ty) => {
        impl ConnIo for $ty {
            fn complete_io<T: Read + Write>(&mut self, io: &mut T) -> io::Result<(usize, usize)> {
                self.core.complete_io(io)
            }
            fn complete_prior_io<T: Read + Write>(&mut self, io: &mut T) -> io::Result<()> {
                self.core.complete_prior_io(io)
            }
            fn wants_read(&self) -> bool {
                self.core.wants_read()
            }
            fn plaintext_len(&self) -> usize {
                self.core.plaintext.len()
            }
            fn read_plaintext(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.reader().read(buf)
            }
            fn write_plaintext(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.writer().write(buf)
            }
        }
    };
}

con_io!(ServerConnection);
con_io!(ClientConnection);

#[cfg(fuzzing)]
impl Core {
    /// Process handshake content as `handle_record` does after removing
    /// record protection at the current read level.
    fn fuzz_handshake_fragment(&mut self, fragment: &[u8]) -> Result<IoState> {
        if let Some(err) = &self.failed {
            return Err(err.clone());
        }
        if self.read_closed {
            return Ok(self.io_state());
        }
        if fragment.len() > MAX_PLAINTEXT {
            return Err(self.fail(
                AlertDescription::RecordOverflow,
                Error::PeerMisbehaved("inner plaintext too large"),
            ));
        }
        let protection = self
            .read_key
            .as_ref()
            .map_or(Protection::Plaintext, |(level, _)| *level);
        self.dispatch_content(protection, CONTENT_HANDSHAKE, fragment)?;
        Ok(self.io_state())
    }
}

#[cfg(fuzzing)]
impl ClientConnection {
    pub(crate) fn fuzz_handshake_fragment(&mut self, fragment: &[u8]) -> Result<IoState> {
        self.core.fuzz_handshake_fragment(fragment)
    }
}

#[cfg(fuzzing)]
impl ServerConnection {
    pub(crate) fn fuzz_transcript(&self) -> &[u8] {
        &self.core.transcript
    }
}

#[cfg(test)]
mod tests;
