//! `qumtls` is a TLS 1.3 implementation with a rustls-shaped API.
//!
//! The wire protocol follows IETF TLS 1.3 (RFC 8446, carried forward by RFC
//! 9846), including record types, handshake messages, cipher suites, and the
//! HKDF-SHA256 or HKDF-SHA384 key schedule. The crate implements its own TLS
//! engine independently of rustls. For the RFC 10024 X25519MLKEM768 group,
//! the crate concatenates the ML-KEM-768 shared secret from `qum`'s FIPS 203
//! API and the X25519 shared secret. Server authentication uses WebPKI X.509
//! certificates.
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
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing;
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
