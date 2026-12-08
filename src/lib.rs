//! `qum_rustls` is a TLS 1.3 implementation with a rustls-shaped API.
//!
//! The wire protocol is IETF TLS 1.3 (RFC 8446, carried forward by RFC 9846):
//! record types, handshake messages, cipher suites, and the HKDF-SHA256 /
//! HKDF-SHA384 key schedule. It is not QUMTLS and it does not wrap rustls.
//! X25519MLKEM768, when negotiated, is the RFC 10024 hybrid: ML-KEM-768 from
//! the `qum` crate's FIPS 203 API, combined by concatenation inside this
//! crate. QUM X-Wing and QUMTLS certificates are not used.
//!
//! See `DESIGN.md` for the architecture and `MIGRATION.md` for the rustls
//! API map. This crate is not a complete rustls replacement.
#![forbid(unsafe_code)]

mod codec;
mod config;
mod conn;
mod crypto;
mod der;
mod error;
mod msgs;
mod stream;
mod verify;

pub use config::{
    ClientConfig, ConfigBuilder, RootCertStore, ServerConfig, WantsClientCert, WantsServerCert,
    WantsVerifier,
};
pub use conn::{ClientConnection, HandshakeKind, IoState, Reader, ServerConnection, Writer};
pub use crypto::SupportedCipherSuite;
pub use error::{CertificateError, Error};
pub use msgs::{AlertDescription, CipherSuite, NamedGroup, ProtocolVersion};
pub use stream::{Stream, StreamOwned};

/// Re-export of the certificate, key, and server-name types rustls uses.
pub mod pki_types {
    pub use rustls_pki_types::*;
}

pub use pki_types::{CertificateDer, PrivateKeyDer, ServerName};
