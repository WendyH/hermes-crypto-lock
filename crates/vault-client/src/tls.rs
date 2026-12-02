//! TLS client configuration with mandatory SPKI pinning.
//!
//! The verifier delegates chain, name and signature validation to the inner
//! verifier and only then compares the end-entity SPKI digest with the pins.

use std::sync::Arc;

use hcl_config::ClientTlsConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tracing::warn;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("no SPKI pins configured; pinning cannot be disabled")]
    NoPins,
    #[error("cannot build the root store: {0}")]
    Roots(String),
    #[error("cannot build the TLS client: {0}")]
    Build(String),
}

/// SPKI digest used by pins for an end-entity certificate.
pub fn spki_pin(certificate: &CertificateDer<'_>) -> Result<[u8; 32], TlsError> {
    let spki = subject_public_key_info(certificate.as_ref())
        .ok_or_else(|| TlsError::Build("cannot parse the certificate SPKI".into()))?;
    Ok(Sha256::digest(spki).into())
}

pub fn build(config: &ClientTlsConfig) -> Result<ClientConfig, TlsError> {
    let roots = load_ca_file(config)?;
    build_with_extra_roots(config, &roots)
}

/// Parses extra PEM trust anchors (`tls.ca_file`) for a private CA.
fn load_ca_file(config: &ClientTlsConfig) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    use base64::Engine as _;

    let Some(path) = config.ca_file.as_ref() else {
        return Ok(Vec::new());
    };
    let text = std::fs::read_to_string(path)
        .map_err(|err| TlsError::Roots(format!("cannot read `{}`: {err}", path.display())))?;
    let mut certificates = Vec::new();
    let mut body = String::new();
    let mut inside = false;
    for line in text.lines() {
        let line = line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            inside = true;
            body.clear();
        } else if line == "-----END CERTIFICATE-----" {
            if inside {
                let der = base64::engine::general_purpose::STANDARD
                    .decode(&body)
                    .map_err(|err| {
                        TlsError::Roots(format!(
                            "`{}` has an invalid certificate: {err}",
                            path.display()
                        ))
                    })?;
                certificates.push(CertificateDer::from(der));
            }
            inside = false;
        } else if inside {
            body.push_str(line);
        }
    }
    if certificates.is_empty() {
        return Err(TlsError::Roots(format!(
            "`{}` contains no PEM certificates",
            path.display()
        )));
    }
    Ok(certificates)
}

/// Same as [`build`], with additional test roots. Pinning is still enforced.
#[doc(hidden)]
pub fn build_with_extra_roots(
    config: &ClientTlsConfig,
    extra_roots: &[CertificateDer<'static>],
) -> Result<ClientConfig, TlsError> {
    if config.pin_sha256.is_empty() {
        return Err(TlsError::NoPins);
    }
    let pins: Vec<[u8; 32]> = config
        .pin_sha256
        .iter()
        .map(|pin| *pin.as_bytes())
        .collect();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let inner = build_inner(config.verify_platform_roots, provider.clone(), extra_roots)?;
    let verifier = Arc::new(PinnedVerifier { inner, pins });
    let client = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| TlsError::Build(err.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(client)
}

fn build_inner(
    platform_roots: bool,
    provider: Arc<CryptoProvider>,
    extra_roots: &[CertificateDer<'static>],
) -> Result<Arc<dyn ServerCertVerifier>, TlsError> {
    if platform_roots {
        match rustls_platform_verifier::Verifier::new(provider.clone()) {
            Ok(verifier) => return Ok(Arc::new(verifier)),
            Err(err) => warn!(
                %err,
                "platform trust store is unavailable; falling back to webpki-roots"
            ),
        }
    }
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for root in extra_roots {
        roots
            .add(root.clone())
            .map_err(|err| TlsError::Roots(err.to_string()))?;
    }
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .map(|verifier| verifier as Arc<dyn ServerCertVerifier>)
        .map_err(|err| TlsError::Roots(err.to_string()))
}

#[derive(Debug)]
struct PinnedVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    pins: Vec<[u8; 32]>,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let spki = subject_public_key_info(end_entity.as_ref()).ok_or(
            Error::InvalidCertificate(rustls::CertificateError::BadEncoding),
        )?;
        let digest: [u8; 32] = Sha256::digest(spki).into();
        let mut matched = None;
        for (index, pin) in self.pins.iter().enumerate() {
            if bool::from(digest.ct_eq(pin)) && matched.is_none() {
                matched = Some(index);
            }
        }
        let Some(index) = matched else {
            return Err(Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        };
        if index > 0 {
            warn!(pin_index = index, "connected with a non-primary SPKI pin");
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

struct Tlv<'a> {
    tag: u8,
    value: &'a [u8],
    full: &'a [u8],
    rest: &'a [u8],
}

fn read_tlv(input: &[u8]) -> Option<Tlv<'_>> {
    let tag = *input.first()?;
    let length_byte = *input.get(1)?;
    let (length, header) = if length_byte & 0x80 == 0 {
        (length_byte as usize, 2usize)
    } else {
        let count = (length_byte & 0x7f) as usize;
        if count == 0 || count > 4 {
            return None;
        }
        let bytes = input.get(2..2 + count)?;
        let mut length = 0usize;
        for byte in bytes {
            length = length.checked_mul(256)?.checked_add(*byte as usize)?;
        }
        (length, 2 + count)
    };
    let end = header.checked_add(length)?;
    if end > input.len() {
        return None;
    }
    Some(Tlv {
        tag,
        value: &input[header..end],
        full: &input[..end],
        rest: &input[end..],
    })
}

/// Returns the DER-encoded SubjectPublicKeyInfo of a certificate.
fn subject_public_key_info(cert_der: &[u8]) -> Option<&[u8]> {
    let certificate = read_tlv(cert_der)?;
    if certificate.tag != 0x30 {
        return None;
    }
    let tbs = read_tlv(certificate.value)?;
    if tbs.tag != 0x30 {
        return None;
    }
    let mut body = tbs.value;
    // Optional [0] EXPLICIT version.
    let first = read_tlv(body)?;
    if first.tag == 0xa0 {
        body = first.rest;
    }
    // serialNumber, signature, issuer, validity, subject.
    for _ in 0..5 {
        body = read_tlv(body)?.rest;
    }
    let spki = read_tlv(body)?;
    if spki.tag != 0x30 {
        return None;
    }
    Some(spki.full)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::generate_simple_self_signed;

    #[test]
    fn extracts_spki_from_a_real_certificate() {
        let cert = generate_simple_self_signed(vec!["vault.example.com".into()]).unwrap();
        let der = cert.cert.der();
        let spki = subject_public_key_info(der.as_ref()).expect("SPKI is present");
        let digest: [u8; 32] = Sha256::digest(spki).into();
        let expected = cert.key_pair.public_key_der();
        assert!(spki.ends_with(expected.as_slice()));
        assert_ne!(digest, [0u8; 32]);
    }

    #[test]
    fn rejects_truncated_der() {
        assert!(subject_public_key_info(&[0x30, 0x05, 0x30]).is_none());
        assert!(subject_public_key_info(&[]).is_none());
    }
}

#[cfg(test)]
mod verifier_tests {
    use super::*;
    use rcgen::generate_simple_self_signed;

    #[derive(Debug)]
    struct AcceptAll;

    impl ServerCertVerifier for AcceptAll {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            Vec::new()
        }
    }

    fn verifier(pins: Vec<[u8; 32]>) -> PinnedVerifier {
        PinnedVerifier {
            inner: Arc::new(AcceptAll),
            pins,
        }
    }

    fn call(
        verifier: &PinnedVerifier,
        cert: &CertificateDer<'_>,
    ) -> Result<ServerCertVerified, Error> {
        let name = ServerName::try_from("vault.example.com").unwrap();
        verifier.verify_server_cert(cert, &[], &name, &[], UnixTime::now())
    }

    #[test]
    fn accepts_a_matching_pin() {
        let cert = generate_simple_self_signed(vec!["vault.example.com".into()]).unwrap();
        let der = cert.cert.der();
        let spki = subject_public_key_info(der.as_ref()).unwrap();
        let pin: [u8; 32] = Sha256::digest(spki).into();
        assert!(call(&verifier(vec![pin]), der).is_ok());
    }

    #[test]
    fn rejects_a_mismatched_pin() {
        let cert = generate_simple_self_signed(vec!["vault.example.com".into()]).unwrap();
        let der = cert.cert.der();
        let err = call(&verifier(vec![[0u8; 32]]), der).unwrap_err();
        assert!(matches!(
            err,
            Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure)
        ));
    }

    #[test]
    fn rejects_an_untrusted_chain_even_with_a_matching_pin() {
        let cert = generate_simple_self_signed(vec!["vault.example.com".into()]).unwrap();
        let der = cert.cert.der();
        let spki = subject_public_key_info(der.as_ref()).unwrap();
        let pin: [u8; 32] = Sha256::digest(spki).into();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = PinnedVerifier {
            inner: build_inner(false, provider, &[]).unwrap(),
            pins: vec![pin],
        };
        let err = call(&verifier, der).unwrap_err();
        assert!(matches!(
            err,
            Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
        ));
    }

    #[test]
    fn accepts_the_second_pin_during_rotation() {
        let cert = generate_simple_self_signed(vec!["vault.example.com".into()]).unwrap();
        let der = cert.cert.der();
        let spki = subject_public_key_info(der.as_ref()).unwrap();
        let pin: [u8; 32] = Sha256::digest(spki).into();
        assert!(call(&verifier(vec![[1u8; 32], pin]), der).is_ok());
    }
}
