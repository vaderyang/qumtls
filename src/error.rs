use core::fmt;
use std::error::Error as StdError;

use crate::msgs::AlertDescription;

/// Certificate path or handshake-signature failure.
///
/// The variants overlap the common `rustls::CertificateError` cases. Matching
/// on every rustls variant will not compile against this enum.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertificateError {
    BadEncoding,
    Expired,
    NotValidYet,
    UnknownIssuer,
    BadSignature,
    NotValidForName,
    Other(String),
}

impl fmt::Display for CertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadEncoding => write!(f, "invalid certificate encoding"),
            Self::Expired => write!(f, "certificate expired"),
            Self::NotValidYet => write!(f, "certificate not valid yet"),
            Self::UnknownIssuer => write!(f, "unknown certificate issuer"),
            Self::BadSignature => write!(f, "bad certificate or handshake signature"),
            Self::NotValidForName => write!(f, "certificate not valid for the server name"),
            Self::Other(msg) => write!(f, "certificate error: {msg}"),
        }
    }
}

impl StdError for CertificateError {}

/// TLS protocol error returned by [`crate::ClientConnection::process_new_packets`]
/// and [`crate::ServerConnection::process_new_packets`].
///
/// This is intentionally smaller than `rustls::Error` and is `#[non_exhaustive]`.
/// `read_tls` / `write_tls` return [`std::io::Error`], matching rustls.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Error {
    Decode(&'static str),
    PeerMisbehaved(&'static str),
    PeerIncompatible(&'static str),
    DecryptError,
    EncryptError,
    RecordLimitReached,
    AlertReceived(AlertDescription),
    InvalidCertificate(CertificateError),
    FailedToGetRandom,
    HandshakeNotComplete,
    NoCertificatesPresented,
    InappropriateMessage,
    General(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(msg) => write!(f, "decode error: {msg}"),
            Self::PeerMisbehaved(msg) => write!(f, "peer misbehaved: {msg}"),
            Self::PeerIncompatible(msg) => write!(f, "peer incompatible: {msg}"),
            Self::DecryptError => write!(f, "decryption failed"),
            Self::EncryptError => write!(f, "encryption failed"),
            Self::RecordLimitReached => write!(f, "TLS traffic key record limit reached"),
            Self::AlertReceived(alert) => write!(f, "received alert {alert}"),
            Self::InvalidCertificate(err) => write!(f, "{err}"),
            Self::FailedToGetRandom => write!(f, "system random number generator failed"),
            Self::HandshakeNotComplete => write!(f, "handshake not complete"),
            Self::NoCertificatesPresented => write!(f, "peer presented no certificate"),
            Self::InappropriateMessage => write!(f, "unexpected TLS message"),
            Self::General(msg) => write!(f, "{msg}"),
        }
    }
}

impl StdError for Error {}

impl From<Error> for std::io::Error {
    fn from(err: Error) -> Self {
        let kind = match &err {
            Error::DecryptError | Error::InvalidCertificate(_) => std::io::ErrorKind::InvalidData,
            Error::HandshakeNotComplete => std::io::ErrorKind::WouldBlock,
            _ => std::io::ErrorKind::InvalidData,
        };
        std::io::Error::new(kind, err)
    }
}

pub(crate) type Result<T> = core::result::Result<T, Error>;
