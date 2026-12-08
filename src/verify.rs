use rustls_pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use webpki::{self, EndEntityCert};

use crate::codec::Rd;
use crate::crypto::SignerKind;
use crate::der;
use crate::error::{CertificateError, Error, Result};
use crate::msgs::{
    SIG_ECDSA_P256_SHA256, SIG_ECDSA_P384_SHA384, SIG_ED25519, SIG_RSA_PKCS1_SHA256,
    SIG_RSA_PKCS1_SHA384, SIG_RSA_PKCS1_SHA512, SIG_RSA_PSS_SHA256, SIG_RSA_PSS_SHA384,
    SIG_RSA_PSS_SHA512,
};

pub(crate) const CERT_VERIFY_SCHEMES: [u16; 6] = [
    SIG_ECDSA_P256_SHA256,
    SIG_ECDSA_P384_SHA384,
    SIG_RSA_PSS_SHA256,
    SIG_RSA_PSS_SHA384,
    SIG_RSA_PSS_SHA512,
    SIG_ED25519,
];

// The other ring-backed WebPKI algorithms share these scheme identifiers.
pub(crate) const ADDITIONAL_CERT_SCHEMES: [u16; 3] = [
    SIG_RSA_PKCS1_SHA256,
    SIG_RSA_PKCS1_SHA384,
    SIG_RSA_PKCS1_SHA512,
];

fn alg(scheme: u16) -> Option<&'static dyn rustls_pki_types::SignatureVerificationAlgorithm> {
    match scheme {
        SIG_ECDSA_P256_SHA256 => Some(webpki::ring::ECDSA_P256_SHA256),
        SIG_ECDSA_P384_SHA384 => Some(webpki::ring::ECDSA_P384_SHA384),
        SIG_RSA_PSS_SHA256 => Some(webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY),
        SIG_RSA_PSS_SHA384 => Some(webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY),
        SIG_RSA_PSS_SHA512 => Some(webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY),
        SIG_ED25519 => Some(webpki::ring::ED25519),
        _ => None,
    }
}

pub(crate) fn map_webpki(err: webpki::Error) -> CertificateError {
    match err {
        webpki::Error::CertExpired { .. } => CertificateError::Expired,
        webpki::Error::CertNotValidYet { .. } => CertificateError::NotValidYet,
        webpki::Error::UnknownIssuer => CertificateError::UnknownIssuer,
        webpki::Error::CertNotValidForName(_) => CertificateError::NotValidForName,
        webpki::Error::InvalidSignatureForPublicKey => CertificateError::BadSignature,
        webpki::Error::BadDer | webpki::Error::BadDerTime | webpki::Error::TrailingData(_) => {
            CertificateError::BadEncoding
        }
        other => CertificateError::Other(other.to_string()),
    }
}

pub(crate) fn alert_for(err: &CertificateError) -> crate::msgs::AlertDescription {
    use crate::msgs::AlertDescription::*;
    match err {
        CertificateError::Expired | CertificateError::NotValidYet => CertificateExpired,
        CertificateError::UnknownIssuer => UnknownCa,
        CertificateError::NotValidForName => CertificateUnknown,
        CertificateError::BadSignature => DecryptError,
        CertificateError::BadEncoding | CertificateError::Other(_) => BadCertificate,
    }
}

pub(crate) fn verify_server_chain(
    certs: &[CertificateDer<'static>],
    roots: &[TrustAnchor<'static>],
    name: &ServerName<'_>,
) -> Result<()> {
    if certs.is_empty() {
        return Err(Error::NoCertificatesPresented);
    }
    if roots.is_empty() {
        return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
    }
    let ee = EndEntityCert::try_from(&certs[0])
        .map_err(|err| Error::InvalidCertificate(map_webpki(err)))?;
    verify_signing_leaf(&certs[0])?;
    let now = UnixTime::now();
    ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        roots,
        &certs[1..],
        now,
        webpki::KeyUsage::server_auth(),
        None,
        Some(&verify_intermediate_key_usage),
    )
    .map_err(|err| Error::InvalidCertificate(map_webpki(err)))?;
    ee.verify_is_valid_for_subject_name(name)
        .map_err(|err| Error::InvalidCertificate(map_webpki(err)))?;
    Ok(())
}

pub(crate) fn verify_signing_leaf(cert: &CertificateDer<'_>) -> Result<()> {
    if !permits_key_usage(cert.as_ref(), 0x80)? {
        return Err(Error::InvalidCertificate(CertificateError::Other(
            "server certificate KeyUsage does not allow digitalSignature".into(),
        )));
    }
    Ok(())
}

fn verify_intermediate_key_usage(
    path: &webpki::VerifiedPath<'_>,
) -> std::result::Result<(), webpki::Error> {
    for cert in path.intermediate_certificates() {
        if !permits_key_usage(cert.der().as_ref(), 0x04).unwrap_or(false) {
            return Err(webpki::Error::ExtensionValueInvalid);
        }
    }
    Ok(())
}

fn permits_key_usage(cert: &[u8], mask: u8) -> Result<bool> {
    fn key_usage(cert: &[u8]) -> Result<Option<u8>> {
        let mut cert = der::sequence(cert)?;
        let mut tbs = Rd::new(der::take(&mut cert, 0x30)?);
        der::take(&mut tbs, 0xa0)?; // version (WebPKI requires v3)
        der::take(&mut tbs, 0x02)?; // serialNumber
        for _ in 0..5 {
            der::take(&mut tbs, 0x30)?; // signature, issuer, validity, subject, SPKI
        }
        if tbs.is_empty() {
            return Ok(None);
        }
        let mut extensions = der::sequence(der::take(&mut tbs, 0xa3)?)?;
        while !extensions.is_empty() {
            let mut ext = Rd::new(der::take(&mut extensions, 0x30)?);
            if der::take(&mut ext, 0x06)? != [0x55, 0x1d, 0x0f] {
                continue; // id-ce-keyUsage is 2.5.29.15.
            }
            if ext.rest().first() == Some(&0x01) {
                der::take(&mut ext, 0x01)?; // critical
            }
            let mut value = Rd::new(der::take(&mut ext, 0x04)?);
            let bits = der::take(&mut value, 0x03)?;
            let Some((&unused, data)) = bits.split_first() else {
                return Err(Error::Decode("empty KeyUsage"));
            };
            let Some(&last) = data.last() else {
                return Err(Error::Decode("empty KeyUsage"));
            };
            if !ext.is_empty()
                || !value.is_empty()
                || unused > 7
                || last.trailing_zeros() != u32::from(unused)
            {
                return Err(Error::Decode("invalid KeyUsage bit string"));
            }
            return Ok(Some(data[0]));
        }
        Ok(None)
    }

    let usage =
        key_usage(cert).map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    Ok(usage.is_none_or(|bits| bits & mask != 0))
}

pub(crate) fn verify_cert_signature(
    cert: &CertificateDer<'static>,
    scheme: u16,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let alg = alg(scheme).ok_or(Error::PeerIncompatible("unsupported signature scheme"))?;
    let ee =
        EndEntityCert::try_from(cert).map_err(|err| Error::InvalidCertificate(map_webpki(err)))?;
    ee.verify_signature(alg, message, signature)
        .map_err(|err| Error::InvalidCertificate(map_webpki(err)))
}

pub(crate) fn signer_matches_cert(
    signer: &SignerKind,
    cert: &CertificateDer<'static>,
) -> Result<()> {
    let scheme = signer.schemes()[0];
    let message = b"qum_rustls certificate key consistency check";
    let signature = signer.sign(scheme, message)?;
    verify_cert_signature(cert, scheme, message, &signature)
        .map_err(|_| Error::General("private key does not match the end-entity certificate".into()))
}

pub(crate) fn anchor_from_der(der: &CertificateDer<'_>) -> Result<TrustAnchor<'static>> {
    let anchor = webpki::anchor_from_trusted_cert(der)
        .map_err(|err| Error::InvalidCertificate(map_webpki(err)))?;
    Ok(anchor.to_owned())
}
