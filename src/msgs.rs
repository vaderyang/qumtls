use core::fmt;
use std::net::IpAddr;

use rustls_pki_types::DnsName;

use crate::codec::{self, Rd};
use crate::error::{Error, Result};

pub(crate) const CONTENT_CCS: u8 = 20;
pub(crate) const CONTENT_ALERT: u8 = 21;
pub(crate) const CONTENT_HANDSHAKE: u8 = 22;
pub(crate) const CONTENT_APP: u8 = 23;

pub(crate) const RECORD_HEADER_LEN: usize = 5;
pub(crate) const MAX_PLAINTEXT: usize = 1 << 14;
pub(crate) const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;

pub(crate) const HS_CLIENT_HELLO: u8 = 1;
pub(crate) const HS_SERVER_HELLO: u8 = 2;
pub(crate) const HS_NEW_SESSION_TICKET: u8 = 4;
pub(crate) const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
pub(crate) const HS_CERTIFICATE: u8 = 11;
pub(crate) const HS_CERT_REQUEST: u8 = 13;
pub(crate) const HS_CERT_VERIFY: u8 = 15;
pub(crate) const HS_FINISHED: u8 = 20;
pub(crate) const HS_KEY_UPDATE: u8 = 24;

pub(crate) const EXT_SERVER_NAME: u16 = 0;
pub(crate) const EXT_STATUS_REQUEST: u16 = 5;
pub(crate) const EXT_SUPPORTED_GROUPS: u16 = 10;
pub(crate) const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
pub(crate) const EXT_ALPN: u16 = 16;
pub(crate) const EXT_SCT: u16 = 18;
pub(crate) const EXT_RECORD_SIZE_LIMIT: u16 = 28;
pub(crate) const EXT_PRE_SHARED_KEY: u16 = 41;
pub(crate) const EXT_EARLY_DATA: u16 = 42;
pub(crate) const EXT_SUPPORTED_VERSIONS: u16 = 43;
pub(crate) const EXT_COOKIE: u16 = 44;
pub(crate) const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 45;
pub(crate) const EXT_CERTIFICATE_AUTHORITIES: u16 = 47;
pub(crate) const EXT_OID_FILTERS: u16 = 48;
pub(crate) const EXT_POST_HANDSHAKE_AUTH: u16 = 49;
pub(crate) const EXT_SIGNATURE_ALGORITHMS_CERT: u16 = 50;
pub(crate) const EXT_KEY_SHARE: u16 = 51;

pub(crate) fn is_known_tls13_extension(typ: u16) -> bool {
    matches!(
        typ,
        EXT_SERVER_NAME
            | EXT_STATUS_REQUEST
            | EXT_SUPPORTED_GROUPS
            | EXT_SIGNATURE_ALGORITHMS
            | EXT_ALPN
            | EXT_SCT
            | EXT_RECORD_SIZE_LIMIT
            | EXT_PRE_SHARED_KEY
            | EXT_EARLY_DATA
            | EXT_SUPPORTED_VERSIONS
            | EXT_COOKIE
            | EXT_PSK_KEY_EXCHANGE_MODES
            | EXT_CERTIFICATE_AUTHORITIES
            | EXT_OID_FILTERS
            | EXT_POST_HANDSHAKE_AUTH
            | EXT_SIGNATURE_ALGORITHMS_CERT
            | EXT_KEY_SHARE
    )
}

pub(crate) const SIG_ECDSA_P256_SHA256: u16 = 0x0403;
pub(crate) const SIG_ECDSA_P384_SHA384: u16 = 0x0503;
pub(crate) const SIG_RSA_PSS_SHA256: u16 = 0x0804;
pub(crate) const SIG_RSA_PSS_SHA384: u16 = 0x0805;
pub(crate) const SIG_RSA_PSS_SHA512: u16 = 0x0806;
pub(crate) const SIG_ED25519: u16 = 0x0807;
pub(crate) const SIG_RSA_PKCS1_SHA256: u16 = 0x0401;
pub(crate) const SIG_RSA_PKCS1_SHA384: u16 = 0x0501;
pub(crate) const SIG_RSA_PKCS1_SHA512: u16 = 0x0601;

pub(crate) const TLS12: u16 = 0x0303;
pub(crate) const TLS13: u16 = 0x0304;

/// TLS protocol version. Only TLS 1.3 is negotiated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProtocolVersion(pub u16);

impl ProtocolVersion {
    #[allow(non_upper_case_globals)]
    pub const TLSv1_2: Self = Self(TLS12);
    #[allow(non_upper_case_globals)]
    pub const TLSv1_3: Self = Self(TLS13);
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            TLS13 => write!(f, "TLSv1.3"),
            TLS12 => write!(f, "TLSv1.2"),
            other => write!(f, "ProtocolVersion({other:#06x})"),
        }
    }
}

/// Cipher suite identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CipherSuite(pub u16);

impl CipherSuite {
    pub const TLS13_AES_128_GCM_SHA256: Self = Self(0x1301);
    pub const TLS13_AES_256_GCM_SHA384: Self = Self(0x1302);
    pub const TLS13_CHACHA20_POLY1305_SHA256: Self = Self(0x1303);

    pub const fn as_u16(self) -> u16 {
        self.0
    }
}

impl fmt::Display for CipherSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match *self {
            Self::TLS13_AES_128_GCM_SHA256 => "TLS_AES_128_GCM_SHA256",
            Self::TLS13_AES_256_GCM_SHA384 => "TLS_AES_256_GCM_SHA384",
            Self::TLS13_CHACHA20_POLY1305_SHA256 => "TLS_CHACHA20_POLY1305_SHA256",
            _ => "CipherSuite(unknown)",
        })
    }
}

/// TLS 1.3 named group.
///
/// `X25519MLKEM768` is IANA value 4588 (`0x11EC`), from RFC 10024.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NamedGroup(pub u16);

impl NamedGroup {
    pub const SECP256R1: Self = Self(0x0017);
    pub const SECP384R1: Self = Self(0x0018);
    pub const X25519: Self = Self(0x001d);
    /// Hybrid X25519 + ML-KEM-768. Code point 4588 (`0x11EC`), RFC 10024.
    pub const X25519MLKEM768: Self = Self(0x11ec);

    pub const fn as_u16(self) -> u16 {
        self.0
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::SECP256R1 => "secp256r1",
            Self::SECP384R1 => "secp384r1",
            Self::X25519 => "x25519",
            Self::X25519MLKEM768 => "X25519MLKEM768",
            _ => "unknown",
        }
    }
}

impl fmt::Display for NamedGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({:#06x})", self.name(), self.0)
    }
}

/// TLS alert description.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AlertDescription {
    CloseNotify,
    UnexpectedMessage,
    BadRecordMac,
    RecordOverflow,
    HandshakeFailure,
    BadCertificate,
    CertificateExpired,
    CertificateUnknown,
    IllegalParameter,
    UnknownCa,
    DecodeError,
    DecryptError,
    ProtocolVersion,
    InternalError,
    MissingExtension,
    UnsupportedExtension,
    UnrecognizedName,
    NoApplicationProtocol,
    Unknown(u8),
}

impl AlertDescription {
    pub(crate) fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::CloseNotify,
            10 => Self::UnexpectedMessage,
            20 => Self::BadRecordMac,
            22 => Self::RecordOverflow,
            40 => Self::HandshakeFailure,
            42 => Self::BadCertificate,
            45 => Self::CertificateExpired,
            46 => Self::CertificateUnknown,
            47 => Self::IllegalParameter,
            48 => Self::UnknownCa,
            50 => Self::DecodeError,
            51 => Self::DecryptError,
            70 => Self::ProtocolVersion,
            80 => Self::InternalError,
            109 => Self::MissingExtension,
            110 => Self::UnsupportedExtension,
            112 => Self::UnrecognizedName,
            120 => Self::NoApplicationProtocol,
            other => Self::Unknown(other),
        }
    }

    pub(crate) fn as_u8(self) -> u8 {
        match self {
            Self::CloseNotify => 0,
            Self::UnexpectedMessage => 10,
            Self::BadRecordMac => 20,
            Self::RecordOverflow => 22,
            Self::HandshakeFailure => 40,
            Self::BadCertificate => 42,
            Self::CertificateExpired => 45,
            Self::CertificateUnknown => 46,
            Self::IllegalParameter => 47,
            Self::UnknownCa => 48,
            Self::DecodeError => 50,
            Self::DecryptError => 51,
            Self::ProtocolVersion => 70,
            Self::InternalError => 80,
            Self::MissingExtension => 109,
            Self::UnsupportedExtension => 110,
            Self::UnrecognizedName => 112,
            Self::NoApplicationProtocol => 120,
            Self::Unknown(v) => v,
        }
    }
}

impl fmt::Display for AlertDescription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(v) => write!(f, "alert({v})"),
            other => write!(f, "{other:?}"),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Extension<'a> {
    pub(crate) typ: u16,
    pub(crate) data: &'a [u8],
}

#[derive(Clone, Debug)]
pub(crate) struct ClientHello<'a> {
    pub(crate) session_id: Vec<u8>,
    pub(crate) cipher_suites: Vec<u16>,
    pub(crate) extensions: Vec<Extension<'a>>,
}

#[derive(Clone, Debug)]
pub(crate) struct ServerHello<'a> {
    pub(crate) random: [u8; 32],
    pub(crate) session_id: Vec<u8>,
    pub(crate) cipher_suite: u16,
    pub(crate) extensions: Vec<Extension<'a>>,
}

pub(crate) fn handshake_msg(typ: u8, body: &[u8]) -> Result<Vec<u8>> {
    if body.len() > 0x00ff_ffff {
        return Err(Error::General("handshake message too large".into()));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(typ);
    codec::put_u24(&mut out, body.len());
    out.extend_from_slice(body);
    Ok(out)
}

pub(crate) fn parse_extensions(data: &[u8]) -> Result<Vec<Extension<'_>>> {
    let mut rd = Rd::new(data);
    let body = rd.vec16()?;
    if !rd.is_empty() {
        return Err(Error::Decode("trailing data after extensions"));
    }
    parse_extension_entries(body)
}

fn parse_extension_entries(body: &[u8]) -> Result<Vec<Extension<'_>>> {
    let mut ext = Rd::new(body);
    let mut seen = [0u64; 1024];
    let mut out = Vec::new();
    while !ext.is_empty() {
        let typ = ext.u16()?;
        let data = ext.vec16()?;
        if !insert_id(&mut seen, typ) {
            return Err(Error::PeerMisbehaved("duplicate extension"));
        }
        out.push(Extension { typ, data });
    }
    Ok(out)
}

fn insert_id(seen: &mut [u64; 1024], id: u16) -> bool {
    let word = &mut seen[id as usize / 64];
    let bit = 1 << (id % 64);
    let absent = *word & bit == 0;
    *word |= bit;
    absent
}

pub(crate) fn find_ext<'a>(exts: &[Extension<'a>], typ: u16) -> Option<&'a [u8]> {
    exts.iter().find(|e| e.typ == typ).map(|e| e.data)
}

pub(crate) fn parse_client_hello(msg: &[u8]) -> Result<ClientHello<'_>> {
    if msg.len() < 4 || msg[0] != HS_CLIENT_HELLO {
        return Err(Error::Decode("not a ClientHello"));
    }
    let len = codec::u24_at(&msg[1..4]);
    if msg.len() != 4 + len {
        return Err(Error::Decode("ClientHello length mismatch"));
    }
    let mut rd = Rd::new(&msg[4..]);
    let legacy = rd.u16()?;
    if legacy != TLS12 {
        return Err(Error::PeerIncompatible(
            "ClientHello legacy_version must be 0x0303",
        ));
    }
    rd.take(32)?;
    let session_id = rd.vec8()?.to_vec();
    if session_id.len() > 32 {
        return Err(Error::PeerMisbehaved("legacy_session_id longer than 32"));
    }
    let suites_bytes = rd.vec16()?;
    if suites_bytes.is_empty() || suites_bytes.len() % 2 != 0 {
        return Err(Error::Decode("cipher_suites"));
    }
    let cipher_suites = suites_bytes
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    if rd.vec8()? != [0] {
        return Err(Error::PeerMisbehaved(
            "expected exactly one null compression method",
        ));
    }
    let extensions = if rd.is_empty() {
        Vec::new()
    } else {
        parse_extensions(rd.rest())?
    };
    Ok(ClientHello {
        session_id,
        cipher_suites,
        extensions,
    })
}

pub(crate) fn parse_server_hello(msg: &[u8]) -> Result<ServerHello<'_>> {
    if msg.len() < 4 || msg[0] != HS_SERVER_HELLO {
        return Err(Error::Decode("not a ServerHello"));
    }
    let len = codec::u24_at(&msg[1..4]);
    if msg.len() != 4 + len {
        return Err(Error::Decode("ServerHello length mismatch"));
    }
    let mut rd = Rd::new(&msg[4..]);
    let legacy = rd.u16()?;
    if legacy != TLS12 {
        return Err(Error::PeerMisbehaved("ServerHello legacy_version"));
    }
    let random_bytes = rd.take(32)?;
    let mut random = [0u8; 32];
    random.copy_from_slice(random_bytes);
    let session_id = rd.vec8()?.to_vec();
    let cipher_suite = rd.u16()?;
    let compression = rd.u8()?;
    if compression != 0 {
        return Err(Error::PeerMisbehaved("ServerHello compression"));
    }
    let extensions = parse_extensions(rd.rest())?;
    Ok(ServerHello {
        random,
        session_id,
        cipher_suite,
        extensions,
    })
}

pub(crate) fn parse_u16_list(data: &[u8]) -> Result<Vec<u16>> {
    let mut rd = Rd::new(data);
    let list = rd.vec16()?;
    if !rd.is_empty() || list.is_empty() || list.len() % 2 != 0 {
        return Err(Error::Decode("u16 list"));
    }
    Ok(list
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect())
}

pub(crate) fn parse_versions(data: &[u8]) -> Result<Vec<u16>> {
    let mut rd = Rd::new(data);
    let list = rd.vec8()?;
    if !rd.is_empty() || list.is_empty() || list.len() % 2 != 0 {
        return Err(Error::Decode("supported_versions"));
    }
    Ok(list
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect())
}

pub(crate) fn parse_key_shares<'a>(data: &'a [u8], groups: &[u16]) -> Result<Vec<(u16, &'a [u8])>> {
    let mut rd = Rd::new(data);
    let list = rd.vec16()?;
    if !rd.is_empty() {
        return Err(Error::Decode("key_share"));
    }
    let mut body = Rd::new(list);
    let mut groups = groups.iter();
    let mut seen = [0u64; 1024];
    let mut out = Vec::new();
    while !body.is_empty() {
        let group = body.u16()?;
        let share = body.vec16()?;
        if share.is_empty() {
            return Err(Error::Decode("empty key exchange"));
        }
        if !insert_id(&mut seen, group) {
            return Err(Error::PeerMisbehaved("duplicate key share"));
        }
        // Key shares must be a subsequence of supported_groups in the same order.
        if !groups.any(|id| *id == group) {
            return Err(Error::PeerMisbehaved(
                "key shares do not match supported_groups",
            ));
        }
        out.push((group, share));
    }
    Ok(out)
}

pub(crate) fn parse_server_share(data: &[u8]) -> Result<(u16, &[u8])> {
    let mut rd = Rd::new(data);
    let group = rd.u16()?;
    let share = rd.vec16()?;
    if !rd.is_empty() || share.is_empty() {
        return Err(Error::Decode("server key_share"));
    }
    Ok((group, share))
}

pub(crate) fn parse_alpn(data: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut rd = Rd::new(data);
    let list = rd.vec16()?;
    if !rd.is_empty() || list.is_empty() {
        return Err(Error::Decode("alpn"));
    }
    let mut body = Rd::new(list);
    let mut out = Vec::new();
    while !body.is_empty() {
        let proto = body.vec8()?.to_vec();
        if proto.is_empty() {
            return Err(Error::Decode("empty alpn protocol"));
        }
        out.push(proto);
    }
    if out.is_empty() {
        return Err(Error::Decode("alpn"));
    }
    Ok(out)
}

pub(crate) fn parse_sni(data: &[u8]) -> Result<Option<String>> {
    let mut rd = Rd::new(data);
    let list = rd.vec16()?;
    if !rd.is_empty() || list.is_empty() {
        return Err(Error::Decode("server_name"));
    }
    let mut body = Rd::new(list);
    // Only host_name has a defined encoding. A second entry is either a
    // duplicate host_name or a name whose framing we cannot validate.
    let typ = body.u8()?;
    if typ != 0 {
        return Err(Error::PeerMisbehaved("unsupported SNI name type"));
    }
    let name = body.vec16()?;
    if !body.is_empty() {
        return Err(Error::PeerMisbehaved("extra name in SNI list"));
    }
    let text = std::str::from_utf8(name).map_err(|_| Error::Decode("SNI is not UTF-8"))?;
    // Ignore IP literals for compatibility. They are never names to acknowledge.
    if text.parse::<IpAddr>().is_ok() {
        return Ok(None);
    }
    validate_sni_dns(text)?;
    Ok(Some(text.to_ascii_lowercase()))
}

pub(crate) fn validate_sni_dns(text: &str) -> Result<()> {
    if text.ends_with('.') || text.contains('_') || DnsName::try_from(text).is_err() {
        return Err(Error::PeerMisbehaved("invalid SNI host name"));
    }
    Ok(())
}

pub(crate) struct CertificateEntry<'a> {
    pub(crate) der: &'a [u8],
    pub(crate) extensions: Vec<Extension<'a>>,
}

pub(crate) fn parse_certificate(msg: &[u8]) -> Result<Vec<CertificateEntry<'_>>> {
    if msg.len() < 4 || msg[0] != HS_CERTIFICATE {
        return Err(Error::Decode("not a Certificate"));
    }
    let len = codec::u24_at(&msg[1..4]);
    if msg.len() != 4 + len {
        return Err(Error::Decode("Certificate length"));
    }
    let mut rd = Rd::new(&msg[4..]);
    let context = rd.vec8()?;
    if !context.is_empty() {
        return Err(Error::PeerMisbehaved(
            "certificate_request_context is not supported",
        ));
    }
    let list_len = rd.u24()?;
    let list = rd.take(list_len)?;
    if !rd.is_empty() {
        return Err(Error::Decode("trailing certificate data"));
    }
    let mut body = Rd::new(list);
    let mut certs = Vec::new();
    while !body.is_empty() {
        let len = body.u24()?;
        let der = body.take(len)?;
        if der.is_empty() {
            return Err(Error::Decode("empty certificate"));
        }
        let extensions = parse_extension_entries(body.vec16()?)?;
        certs.push(CertificateEntry { der, extensions });
        if certs.len() > 16 {
            return Err(Error::PeerMisbehaved("too many certificates"));
        }
    }
    if certs.is_empty() {
        return Err(Error::NoCertificatesPresented);
    }
    Ok(certs)
}

pub(crate) fn validate_psk_modes(data: &[u8]) -> Result<()> {
    let mut rd = Rd::new(data);
    if rd.vec8()?.is_empty() || !rd.is_empty() {
        return Err(Error::Decode("invalid psk_key_exchange_modes"));
    }
    Ok(())
}

pub(crate) fn validate_psk_offer(data: &[u8]) -> Result<()> {
    let mut rd = Rd::new(data);
    let mut identities = Rd::new(rd.vec16()?);
    let mut binders = Rd::new(rd.vec16()?);
    if identities.is_empty() || binders.is_empty() || !rd.is_empty() {
        return Err(Error::Decode("invalid pre_shared_key lists"));
    }
    while !identities.is_empty() {
        if identities.vec16()?.is_empty() {
            return Err(Error::Decode("empty PSK identity"));
        }
        identities.take(4)?; // obfuscated_ticket_age
        if binders.is_empty() {
            return Err(Error::PeerMisbehaved("too few PSK binders"));
        }
        if binders.vec8()?.len() < 32 {
            return Err(Error::Decode("short PSK binder"));
        }
    }
    if !binders.is_empty() {
        return Err(Error::PeerMisbehaved("too many PSK binders"));
    }
    Ok(())
}

pub(crate) fn parse_new_session_ticket(body: &[u8]) -> Result<Vec<Extension<'_>>> {
    let mut rd = Rd::new(body);
    rd.take(8)?; // ticket_lifetime and ticket_age_add
    rd.vec8()?; // ticket_nonce
    if rd.vec16()?.is_empty() {
        return Err(Error::Decode("empty session ticket"));
    }
    let extensions = rd.vec16()?;
    if !rd.is_empty() || extensions.len() == u16::MAX as usize {
        return Err(Error::Decode("invalid ticket extensions length"));
    }
    parse_extension_entries(extensions)
}

pub(crate) fn parse_cert_verify(msg: &[u8]) -> Result<(u16, Vec<u8>)> {
    if msg.len() < 4 || msg[0] != HS_CERT_VERIFY {
        return Err(Error::Decode("not a CertificateVerify"));
    }
    let len = codec::u24_at(&msg[1..4]);
    if msg.len() != 4 + len {
        return Err(Error::Decode("CertificateVerify length"));
    }
    let mut rd = Rd::new(&msg[4..]);
    let scheme = rd.u16()?;
    let sig = rd.vec16()?.to_vec();
    if !rd.is_empty() {
        return Err(Error::Decode("trailing CertificateVerify"));
    }
    Ok((scheme, sig))
}

pub(crate) fn parse_finished(msg: &[u8]) -> Result<&[u8]> {
    if msg.len() < 4 || msg[0] != HS_FINISHED {
        return Err(Error::Decode("not a Finished"));
    }
    let len = codec::u24_at(&msg[1..4]);
    if msg.len() != 4 + len {
        return Err(Error::Decode("Finished length"));
    }
    Ok(&msg[4..])
}

pub(crate) fn ext(typ: u16, data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    codec::put_u16(&mut out, typ);
    codec::put_vec16(&mut out, data)?;
    Ok(out)
}

pub(crate) fn ext_block(parts: &[Vec<u8>]) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    for part in parts {
        body.extend_from_slice(part);
    }
    let mut out = Vec::new();
    codec::put_vec16(&mut out, &body)?;
    Ok(out)
}

pub(crate) fn build_client_hello(
    random: &[u8; 32],
    session_id: &[u8],
    cipher_suites: &[u16],
    extensions: &[Vec<u8>],
) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    codec::put_u16(&mut body, TLS12);
    body.extend_from_slice(random);
    codec::put_vec8(&mut body, session_id)?;
    let mut suites = Vec::new();
    for suite in cipher_suites {
        codec::put_u16(&mut suites, *suite);
    }
    codec::put_vec16(&mut body, &suites)?;
    codec::put_vec8(&mut body, &[0])?;
    body.extend_from_slice(&ext_block(extensions)?);
    handshake_msg(HS_CLIENT_HELLO, &body)
}

pub(crate) fn build_server_hello(
    random: &[u8; 32],
    session_id: &[u8],
    cipher_suite: u16,
    share_group: u16,
    share: &[u8],
) -> Result<Vec<u8>> {
    let mut share_body = Vec::new();
    codec::put_u16(&mut share_body, share_group);
    codec::put_vec16(&mut share_body, share)?;
    let key_share = ext(EXT_KEY_SHARE, &share_body)?;
    let versions = ext(EXT_SUPPORTED_VERSIONS, &TLS13.to_be_bytes())?;
    let mut body = Vec::new();
    codec::put_u16(&mut body, TLS12);
    body.extend_from_slice(random);
    codec::put_vec8(&mut body, session_id)?;
    codec::put_u16(&mut body, cipher_suite);
    body.push(0);
    body.extend_from_slice(&ext_block(&[key_share, versions])?);
    handshake_msg(HS_SERVER_HELLO, &body)
}

pub(crate) fn build_encrypted_extensions(extensions: &[Vec<u8>]) -> Result<Vec<u8>> {
    let block = ext_block(extensions)?;
    handshake_msg(HS_ENCRYPTED_EXTENSIONS, &block)
}

pub(crate) fn build_certificate(ders: &[Vec<u8>]) -> Result<Vec<u8>> {
    let mut list = Vec::new();
    for der in ders {
        codec::put_u24(&mut list, der.len());
        list.extend_from_slice(der);
        codec::put_u16(&mut list, 0); // empty extensions
    }
    let mut body = Vec::new();
    body.push(0); // empty context
    codec::put_u24(&mut body, list.len());
    body.extend_from_slice(&list);
    handshake_msg(HS_CERTIFICATE, &body)
}

pub(crate) fn build_cert_verify(scheme: u16, signature: &[u8]) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    codec::put_u16(&mut body, scheme);
    codec::put_vec16(&mut body, signature)?;
    handshake_msg(HS_CERT_VERIFY, &body)
}

pub(crate) fn build_finished(verify_data: &[u8]) -> Result<Vec<u8>> {
    handshake_msg(HS_FINISHED, verify_data)
}

/// HelloRetryRequest special random from RFC 8446 section 4.1.3.
pub(crate) const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

pub(crate) const DOWNGRADE_TLS12: [u8; 8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01];
pub(crate) const DOWNGRADE_TLS11: [u8; 8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00];

pub(crate) fn is_downgrade(random: &[u8; 32]) -> bool {
    random[24..] == DOWNGRADE_TLS12 || random[24..] == DOWNGRADE_TLS11
}
