//! Mesh links of a service member: TCP and mutual TLS 1.3 with the certificates pinned by the network config, as the
//! ircd's (`crates/host/src/tls.rs`): TLS 1.3 only, `TLS13_CHACHA20_POLY1305_SHA256`, no resumption. A hub's
//! certificate must match one of the member's pins (`cert_sha256`: the certificate's SHA-256; `key_sha256`: the
//! SHA-256 of its SubjectPublicKeyInfo DER) and carry the member's name as a SAN DNS name; this member presents its
//! own certificate, which the hub checks the same way.

use std::io;
use std::path::Path;
use std::sync::{Arc, RwLock};

use ircu3_node::config::{Member, NetworkConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;

use crate::runner::{BoxFuture, BoxStream, Connector};

/// The only protocol version mesh links negotiate.
const MESH_VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
/// The only cipher suite mesh links negotiate.
const MESH_SUITE: rustls::CipherSuite = rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256;

/// Pinned members: one `(name, is a key pin, hash)` per pin of each member (`cert_sha256`, then `key_sha256`).
#[derive(Debug, Default)]
struct Pins(RwLock<Vec<(String, bool, [u8; 32])>>);

impl Pins {
    fn set(&self, network: &NetworkConfig) {
        let pins = network
            .members
            .iter()
            .flat_map(|m| {
                let certs = m.cert_sha256.iter().map(|p| (false, p));
                let keys = m.key_sha256.iter().map(|p| (true, p));
                certs.chain(keys).filter_map(|(is_key, p)| {
                    let mut pin = [0u8; 32];
                    hex::decode_to_slice(p, &mut pin).ok()?;
                    Some((m.name.clone(), is_key, pin))
                })
            })
            .collect();
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = pins;
    }

    /// The member `cert` proves to be: it matches one of the member's pins (its SHA-256 a certificate pin, or its
    /// public key's a key pin) and its SAN carries the member's name.
    fn identify(&self, cert: &CertificateDer<'_>) -> Result<String, Error> {
        let parsed = ParsedCertificate::try_from(cert)?;
        let cert_hash: [u8; 32] = Sha256::digest(cert.as_ref()).into();
        let key_hash: [u8; 32] = Sha256::digest(parsed.subject_public_key_info().as_ref()).into();
        let pins = self.0.read().unwrap_or_else(|e| e.into_inner());
        let mut pinned = false;
        let matches = |(_, is_key, p): &&(String, bool, [u8; 32])| {
            *p == if *is_key { key_hash } else { cert_hash }
        };
        for (name, _, _) in pins.iter().filter(matches) {
            pinned = true;
            if let Ok(server_name) = ServerName::try_from(name.as_str())
                && rustls::client::verify_server_name(&parsed, &server_name).is_ok()
            {
                return Ok(name.clone());
            }
        }
        Err(Error::InvalidCertificate(if pinned {
            CertificateError::NotValidForName
        } else {
            CertificateError::ApplicationVerificationFailure
        }))
    }
}

#[derive(Debug)]
struct PinnedVerifier {
    pins: Arc<Pins>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let member = self.pins.identify(end_entity)?;
        match server_name {
            ServerName::DnsName(dialled) if dialled.as_ref() == member => {
                Ok(ServerCertVerified::assertion())
            }
            _ => Err(Error::InvalidCertificate(CertificateError::NotValidForName)),
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Why the TLS identity could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("{path}: {what}")]
    Load { path: String, what: String },
    #[error("certificate and key: {0}")]
    Key(String),
}

/// This member's identity from PEM files: `cert`, the chain (leaf first), and `key`, its private key.
pub(crate) fn load_identity(
    cert: &Path,
    key: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TlsError> {
    let load = |path: &Path, what: String| TlsError::Load {
        path: path.display().to_string(),
        what,
    };
    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(|c| c.collect::<Result<Vec<_>, _>>())
        .map_err(|e| load(cert, e.to_string()))?;
    if chain.is_empty() {
        return Err(load(cert, "no certificate".into()));
    }
    let key_der = PrivateKeyDer::from_pem_file(key).map_err(|e| load(key, e.to_string()))?;
    Ok((chain, key_der))
}

/// The production [`Connector`]: TCP to the member's address, then mutual TLS 1.3 against the pins.
pub struct TlsConnector {
    pins: Arc<Pins>,
    connector: tokio_rustls::TlsConnector,
}

impl TlsConnector {
    /// This member's identity from PEM files (`cert`: the chain, leaf first; `key`: its private key) and the pins of
    /// `network`.
    pub fn load(
        network: &NetworkConfig,
        cert: &Path,
        key: &Path,
    ) -> Result<TlsConnector, TlsError> {
        let (chain, key_der) = load_identity(cert, key)?;
        TlsConnector::new(network, chain, key_der)
    }

    pub fn new(
        network: &NetworkConfig,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<TlsConnector, TlsError> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.cipher_suites.retain(|s| s.suite() == MESH_SUITE);
        let provider: Arc<CryptoProvider> = Arc::new(provider);
        let certified = CertifiedKey::from_der(chain, key, &provider)
            .map_err(|e| TlsError::Key(e.to_string()))?;
        let pins = Arc::new(Pins::default());
        pins.set(network);
        let verifier = Arc::new(PinnedVerifier {
            pins: pins.clone(),
            algorithms: provider.signature_verification_algorithms,
        });
        let mut client = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(MESH_VERSIONS)
            .map_err(|e| TlsError::Key(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
        client.resumption = rustls::client::Resumption::disabled();
        Ok(TlsConnector {
            pins,
            connector: tokio_rustls::TlsConnector::from(Arc::new(client)),
        })
    }
}

impl Connector for TlsConnector {
    fn connect(&self, peer: &Member, address: &str) -> BoxFuture<io::Result<BoxStream>> {
        let connector = self.connector.clone();
        let name = peer.name.clone();
        let address = address.to_string();
        Box::pin(async move {
            let tcp = TcpStream::connect(address.as_str()).await?;
            tcp.set_nodelay(true)?;
            let server_name = ServerName::try_from(name)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let tls = connector.connect(server_name, tcp).await?;
            Ok(Box::new(tls) as BoxStream)
        })
    }

    fn network_changed(&self, network: &NetworkConfig) {
        self.pins.set(network);
    }
}

#[cfg(test)]
mod tests {
    use ircu3_core::ids::ServerId;
    use ircu3_node::config::Role;
    use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};

    use super::*;

    /// A self-signed certificate for `key` with SAN `san`; `cn` tells renewals of one key apart.
    fn cert(san: &str, key: &KeyPair, cn: &str) -> CertificateDer<'static> {
        let mut params = CertificateParams::new(vec![san.to_string()]).expect("params");
        params.distinguished_name.push(DnType::CommonName, cn);
        CertificateDer::from(params.self_signed(key).expect("sign").der().to_vec())
    }

    fn key() -> KeyPair {
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("keygen")
    }

    fn pin(key: &KeyPair) -> String {
        hex::encode(Sha256::digest(
            rcgen::PublicKeyData::subject_public_key_info(key),
        ))
    }

    fn pins(hub_keys: &[&KeyPair]) -> Pins {
        pins_of(&[], &hub_keys.iter().map(|k| pin(k)).collect::<Vec<_>>())
    }

    /// hub1 pinned by `certs` (certificate pins) and `keys` (key pins).
    fn pins_of(certs: &[String], keys: &[String]) -> Pins {
        let p = Pins::default();
        p.set(&NetworkConfig {
            name: "testnet".into(),
            casemapping: "rfc1459".into(),
            members: vec![Member {
                name: "hub1".into(),
                id: ServerId(1),
                role: Role::Hub,
                address: None,
                cert_sha256: certs.to_vec(),
                key_sha256: keys.to_vec(),
                votes: None,
                client_address: None,
            }],
            links: vec![],
        });
        p
    }

    #[test]
    fn a_renewed_certificate_with_the_same_key_is_accepted() {
        let k = key();
        let p = pins(&[&k]);
        assert_eq!(
            p.identify(&cert("hub1", &k, "first")).as_deref(),
            Ok("hub1")
        );
        assert_eq!(
            p.identify(&cert("hub1", &k, "renewed")).as_deref(),
            Ok("hub1")
        );
    }

    #[test]
    fn either_of_two_pins_is_accepted_and_a_new_key_only_once_pinned() {
        let (old, new) = (key(), key());
        let refused = Err(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ));
        assert_eq!(pins(&[&old]).identify(&cert("hub1", &new, "new")), refused);
        let both = pins(&[&old, &new]);
        assert_eq!(
            both.identify(&cert("hub1", &old, "old")).as_deref(),
            Ok("hub1")
        );
        assert_eq!(
            both.identify(&cert("hub1", &new, "new")).as_deref(),
            Ok("hub1")
        );
    }

    /// A certificate pin (as configs always had) names one certificate; with pins of both kinds either matches.
    #[test]
    fn certificate_pins_alone_or_with_key_pins() {
        let (a, b) = (key(), key());
        let (ca, cb) = (cert("hub1", &a, "a"), cert("hub1", &b, "b"));
        let cert_pin = hex::encode(Sha256::digest(ca.as_ref()));
        let by_cert = pins_of(std::slice::from_ref(&cert_pin), &[]);
        assert_eq!(by_cert.identify(&ca).as_deref(), Ok("hub1"));
        assert!(by_cert.identify(&cert("hub1", &a, "renewed")).is_err());
        let both = pins_of(&[cert_pin], &[pin(&b)]);
        assert_eq!(both.identify(&ca).as_deref(), Ok("hub1"));
        assert_eq!(both.identify(&cb).as_deref(), Ok("hub1"));
    }

    #[test]
    fn a_pinned_key_with_another_san_is_refused() {
        let k = key();
        assert_eq!(
            pins(&[&k]).identify(&cert("hub2", &k, "wrong name")),
            Err(Error::InvalidCertificate(CertificateError::NotValidForName))
        );
    }
}
