use std::sync::Arc;

use rustls_pki_types::{CertificateDer, PrivateKeyDer, TrustAnchor};
use zeroize::Zeroizing;

use crate::crypto::{self, SignerKind, SupportedCipherSuite};
use crate::error::{Error, Result};
use crate::msgs::{NamedGroup, MAX_PLAINTEXT, RECORD_HEADER_LEN};
use crate::verify::{self, anchor_from_der};

/// Trust anchors used by [`ClientConfig`].
///
/// `roots` is public, as in rustls, so callers can extend it with
/// `webpki_roots::TLS_SERVER_ROOTS`. [`RootCertStore::add`] parses a DER
/// certificate into an owned trust anchor. This crate does not fetch or
/// update the Mozilla root program itself.
#[derive(Clone, Debug, Default)]
pub struct RootCertStore {
    pub roots: Vec<TrustAnchor<'static>>,
}

impl RootCertStore {
    pub fn empty() -> Self {
        Self { roots: Vec::new() }
    }

    /// Add one DER-encoded trust anchor.
    ///
    /// Returns [`Error`], not `webpki::Error`. That is a deliberate deviation
    /// from rustls 0.23, whose `add` returns the webpki error directly.
    pub fn add(&mut self, der: CertificateDer<'_>) -> Result<()> {
        self.roots.push(anchor_from_der(&der)?);
        Ok(())
    }

    /// Add every certificate that parses. Returns `(added, ignored)`.
    pub fn add_parsable_certificates<'a>(
        &mut self,
        ders: impl IntoIterator<Item = CertificateDer<'a>>,
    ) -> (usize, usize) {
        let mut added = 0;
        let mut ignored = 0;
        for der in ders {
            match self.add(der) {
                Ok(()) => added += 1,
                Err(_) => ignored += 1,
            }
        }
        (added, ignored)
    }
}

impl Extend<TrustAnchor<'static>> for RootCertStore {
    fn extend<T: IntoIterator<Item = TrustAnchor<'static>>>(&mut self, iter: T) {
        self.roots.extend(iter);
    }
}

/// Marker for [`ConfigBuilder`] before a verifier is chosen.
pub struct WantsVerifier {
    _private: (),
}

/// Marker for [`ConfigBuilder`] after the server declines client authentication.
pub struct WantsServerCert {
    _private: (),
}

/// Marker for [`ConfigBuilder`] after the client has root certificates.
pub struct WantsClientCert {
    roots: RootCertStore,
}

/// Typestate builder shared by client and server configuration.
///
/// The call sequence matches rustls 0.23:
/// `ServerConfig::builder().with_no_client_auth().with_single_cert(...)` and
/// `ClientConfig::builder().with_root_certificates(...).with_no_client_auth()`.
pub struct ConfigBuilder<Side, State> {
    _side: std::marker::PhantomData<Side>,
    state: State,
}

impl ServerConfig {
    pub fn builder() -> ConfigBuilder<ServerConfig, WantsVerifier> {
        ConfigBuilder {
            _side: std::marker::PhantomData,
            state: WantsVerifier { _private: () },
        }
    }
}

impl ClientConfig {
    pub fn builder() -> ConfigBuilder<ClientConfig, WantsVerifier> {
        ConfigBuilder {
            _side: std::marker::PhantomData,
            state: WantsVerifier { _private: () },
        }
    }
}

impl ConfigBuilder<ServerConfig, WantsVerifier> {
    /// Do not request or require a client certificate.
    ///
    /// Client authentication is not implemented. There is no
    /// `with_client_cert_verifier` yet.
    pub fn with_no_client_auth(self) -> ConfigBuilder<ServerConfig, WantsServerCert> {
        ConfigBuilder {
            _side: std::marker::PhantomData,
            state: WantsServerCert { _private: () },
        }
    }
}

impl ConfigBuilder<ServerConfig, WantsServerCert> {
    /// Use one certificate chain for every connection.
    ///
    /// `cert_chain` is DER certificates, end-entity first. `key_der` is PKCS#8,
    /// PKCS#1, or SEC1. The private key must match the end-entity certificate.
    /// OCSP stapling is not accepted here; rustls's `with_single_cert_with_ocsp`
    /// is not implemented.
    pub fn with_single_cert(
        self,
        cert_chain: Vec<CertificateDer<'static>>,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<ServerConfig> {
        let key_der = Zeroizing::new(key_der);
        if cert_chain.is_empty() {
            return Err(Error::General("empty certificate chain".into()));
        }
        let signer = crypto::load_signer(&key_der, &cert_chain[0])?;
        verify::signer_matches_cert(&signer, &cert_chain[0])?;
        verify::verify_signing_leaf(&cert_chain[0])?;
        Ok(ServerConfig {
            alpn_protocols: Vec::new(),
            max_fragment_size: None,
            ignore_client_order: false,
            cipher_suites: crypto::default_suites(),
            groups: crypto::DEFAULT_GROUPS.to_vec(),
            certs: cert_chain,
            signer: Arc::new(signer),
        })
    }
}

impl ConfigBuilder<ClientConfig, WantsVerifier> {
    pub fn with_root_certificates(
        self,
        root_store: RootCertStore,
    ) -> ConfigBuilder<ClientConfig, WantsClientCert> {
        ConfigBuilder {
            _side: std::marker::PhantomData,
            state: WantsClientCert { roots: root_store },
        }
    }
}

impl ConfigBuilder<ClientConfig, WantsClientCert> {
    /// Do not send a client certificate.
    ///
    /// rustls 0.23 returns `ClientConfig` here, not `Result`. This method does
    /// the same. `with_client_auth_cert` is not implemented.
    pub fn with_no_client_auth(self) -> ClientConfig {
        ClientConfig {
            alpn_protocols: Vec::new(),
            max_fragment_size: None,
            enable_sni: true,
            cipher_suites: crypto::default_suites(),
            groups: crypto::DEFAULT_GROUPS.to_vec(),
            roots: self.state.roots,
        }
    }
}

/// Server configuration.
///
/// Fields that rustls keeps on `CryptoProvider` (`cipher_suites`, `groups`)
/// are ordinary public fields here. Set them before the config is wrapped in
/// `Arc` and shared. An empty list is rejected when a connection starts.
pub struct ServerConfig {
    /// Offered ALPN protocols, in server preference order.
    ///
    /// The server selects the first entry the client also offers. An empty
    /// list disables ALPN. If the client offers ALPN and nothing overlaps, the
    /// server sends `no_application_protocol`.
    pub alpn_protocols: Vec<Vec<u8>>,
    /// Outgoing fragment size (`32..=16389`), including the record header. TLS 1.3
    /// encryption adds 17 bytes. `None` allows 16 KiB of plaintext per record.
    pub max_fragment_size: Option<usize>,
    /// When `false` (the default, matching rustls), cipher suites and key
    /// shares follow the client's order. When `true`, `cipher_suites` and
    /// `groups` are the server's preference order.
    pub ignore_client_order: bool,
    /// Cipher suites this server is willing to negotiate, most preferred first
    /// when `ignore_client_order` is set.
    pub cipher_suites: Vec<SupportedCipherSuite>,
    /// Named groups this server is willing to negotiate.
    pub groups: Vec<NamedGroup>,
    pub(crate) certs: Vec<CertificateDer<'static>>,
    pub(crate) signer: Arc<SignerKind>,
}

impl ServerConfig {
    pub(crate) fn check(&self) -> Result<()> {
        if self.cipher_suites.is_empty() {
            return Err(Error::General("no cipher suites configured".into()));
        }
        if self.certs.is_empty() {
            return Err(Error::General("no server certificate configured".into()));
        }
        check_parameters(&self.groups, &self.alpn_protocols, self.max_fragment_size)
    }
}

/// Client configuration.
pub struct ClientConfig {
    /// ALPN protocols offered to the server, in client preference order.
    pub alpn_protocols: Vec<Vec<u8>>,
    /// Outgoing fragment size (`32..=16389`), including the record header. TLS 1.3
    /// encryption adds 17 bytes. `None` allows 16 KiB of plaintext per record.
    pub max_fragment_size: Option<usize>,
    /// Send the SNI extension for DNS names. Defaults to `true`.
    /// IP addresses never produce SNI, matching rustls.
    pub enable_sni: bool,
    /// Cipher suites offered to the server, in client preference order.
    pub cipher_suites: Vec<SupportedCipherSuite>,
    /// Key-exchange groups offered, and for which a key share is sent, in
    /// client preference order. The default starts with `X25519MLKEM768`.
    pub groups: Vec<NamedGroup>,
    pub(crate) roots: RootCertStore,
}

impl ClientConfig {
    pub(crate) fn check(&self) -> Result<()> {
        if self.cipher_suites.is_empty() {
            return Err(Error::General("no cipher suites configured".into()));
        }
        check_parameters(&self.groups, &self.alpn_protocols, self.max_fragment_size)
    }
}

fn check_parameters(
    groups: &[NamedGroup],
    alpn_protocols: &[Vec<u8>],
    max_fragment_size: Option<usize>,
) -> Result<()> {
    if groups.is_empty() {
        return Err(Error::General("no key-exchange groups configured".into()));
    }
    for (index, group) in groups.iter().enumerate() {
        if !crypto::DEFAULT_GROUPS.contains(group) || groups[..index].contains(group) {
            return Err(Error::General(format!(
                "unsupported or duplicate key-exchange group {group}"
            )));
        }
    }
    if alpn_protocols.iter().any(|p| p.is_empty() || p.len() > 255) {
        return Err(Error::General(
            "ALPN protocols must be 1 to 255 bytes".into(),
        ));
    }
    if max_fragment_size
        .is_some_and(|size| !(32..=MAX_PLAINTEXT + RECORD_HEADER_LEN).contains(&size))
    {
        return Err(Error::General(
            "max_fragment_size must be 32 to 16389 bytes".into(),
        ));
    }
    Ok(())
}
