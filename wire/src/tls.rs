//! Trust for the client protocol: a connection string carries the
//! fingerprint of the cluster's root certificate (`?pin=`, see
//! [`split_pin`]), and a client trusts a node whose certificate chain carries
//! that root and whose own certificate the root signed, for the name
//! [`SERVER_NAME`] (nodes move between addresses, so certificates name the
//! cluster, not a host).
//!
//! TLS 1.3 only, AES-256-GCM, and X25519MLKEM768 (hybrid post-quantum key
//! exchange) only.

use std::sync::{Arc, OnceLock};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs as provider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};

/// The name in every node certificate, and the one every client checks.
pub const SERVER_NAME: &str = "cluster.ldp";

/// The only algorithms ldp speaks.
pub fn crypto() -> Arc<CryptoProvider> {
    static P: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    P.get_or_init(|| {
        Arc::new(CryptoProvider {
            cipher_suites: vec![provider::cipher_suite::TLS13_AES_256_GCM_SHA384],
            kx_groups: vec![provider::kx_group::X25519MLKEM768],
            ..provider::default_provider()
        })
    })
    .clone()
}

/// The fingerprint of a certificate: base64url (no padding) of its SHA-256.
pub fn fingerprint(der: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(der))
}

pub fn server_name() -> ServerName<'static> {
    ServerName::try_from(SERVER_NAME).expect("a valid DNS name")
}

/// Split a connection string's `?pin=…` off its last address:
/// `"a:7423,b:7423?pin=XYZ"` split on commas gives `["a:7423",
/// "b:7423?pin=XYZ"]`, from which this returns `(["a:7423", "b:7423"],
/// Some("XYZ"))`.
pub fn split_pin(seeds: &[String]) -> Result<(Vec<String>, Option<String>), String> {
    let mut out = Vec::with_capacity(seeds.len());
    let mut pin: Option<String> = None;
    for seed in seeds {
        let (addr, query) = match seed.split_once('?') {
            Some((a, q)) => (a, Some(q)),
            None => (seed.as_str(), None),
        };
        for param in query.into_iter().flat_map(|q| q.split('&')).filter(|p| !p.is_empty()) {
            match param.split_once('=') {
                Some(("pin", "")) => return Err("connection string option 'pin=' is empty".into()),
                Some(("pin", v)) => {
                    if let Some(prev) = &pin
                        && prev != v
                    {
                        return Err("connection string carries different pin= values".into());
                    }
                    pin = Some(v.to_string());
                }
                _ => return Err(format!("unknown connection string option '{param}' (known: pin=)")),
            }
        }
        let addr = addr.trim();
        if !addr.is_empty() {
            out.push(addr.to_string());
        }
    }
    Ok((out, pin))
}

/// Client settings that trust a server whose chain carries the root with
/// fingerprint `pin`, and a node certificate that root signed. Not cached:
/// `ldp_client::tls::pinned_client` keeps the ones a process reuses.
pub fn pinned_config(pin: &str) -> rustls::ClientConfig {
    let mut config = rustls::ClientConfig::builder_with_provider(crypto())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 with this provider")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned { pin: pin.to_string() }))
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    config
}

#[derive(Debug)]
struct Pinned {
    pin: String,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let root = intermediates.iter().find(|c| fingerprint(c) == self.pin).ok_or_else(|| {
            rustls::Error::General(
                "the server's certificate is not from the cluster the connection string or join token names (its pin= differs)"
                    .into(),
            )
        })?;
        let mut roots = RootCertStore::empty();
        roots.add(root.clone().into_owned())?;
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), crypto())
            .build()
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        verifier.verify_server_cert(end_entity, &[], server_name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &crypto().signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crypto().signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pin_comes_off_the_last_address() {
        let seeds = |s: &str| s.split(',').map(str::to_string).collect::<Vec<_>>();
        assert_eq!(
            split_pin(&seeds("a:1,b:2?pin=XYZ")).unwrap(),
            (vec!["a:1".to_string(), "b:2".to_string()], Some("XYZ".to_string()))
        );
        assert_eq!(
            split_pin(&seeds("a:1?pin=XYZ,b:2?pin=XYZ")).unwrap(),
            (vec!["a:1".to_string(), "b:2".to_string()], Some("XYZ".to_string()))
        );
        assert_eq!(split_pin(&seeds("a:1")).unwrap(), (vec!["a:1".to_string()], None));
        assert!(split_pin(&seeds("a:1?tls=off")).is_err());
        let empty = split_pin(&seeds("a:1?pin=")).unwrap_err();
        assert!(empty.contains("empty"), "{empty}");
        let conflict = split_pin(&seeds("a:1?pin=AAA,b:2?pin=BBB")).unwrap_err();
        assert!(conflict.contains("different"), "{conflict}");
    }
}
