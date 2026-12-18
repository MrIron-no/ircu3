//! TLS of the border's P10 links (`[[p10_link]] tls`, p10-border.md §7): the peer's leaf certificate is pinned, both
//! when we dial (the server's certificate) and when it connects (its client certificate, required), by its SHA-256
//! (`cert_sha256`, as ircu2's `Connect { tls fingerprint }` does) or by the SHA-256 of its public key (`key_sha256`,
//! which a renewal that keeps the key does not change); any pin of either kind admits it. There is no CA and no name
//! check: trust comes from the pin alone, and the handshake signature proves the peer holds the pinned key.
//!
//! We present this node's mesh certificate (`cert`/`key`), so the ircu2 side pins that. TLS 1.2 and 1.3 are offered
//! (ircu2 links over OpenSSL); session resumption is off, so every connection verifies the pin. With kTLS
//! (`[upgrade] enabled`) the kernel takes the connection over at the end of the handshake and a hot reload hands it
//! over as a descriptor, like a mesh link.

use std::io;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, bail};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::NoServerSessionStorage;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig,
    SignatureScheme,
};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;

use super::{CLIENT_VERSIONS, cert_key_sha256, load_pem, peer_cert_sha256};
use crate::runtime::ConnStream;

/// Our identity on P10 links and how connections run.
pub struct P10Tls {
    provider: Arc<CryptoProvider>,
    identity: Arc<CertifiedKey>,
    /// Hand each connection to the kernel at the end of its handshake.
    ktls: bool,
}

impl std::fmt::Debug for P10Tls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P10Tls")
            .field("ktls", &self.ktls)
            .finish_non_exhaustive()
    }
}

/// A connection that passed the handshake, with the pin it matched.
pub struct Pinned {
    pub stream: ConnStream,
    /// Lowercase hex SHA-256 of the peer's leaf certificate.
    pub cert_sha256: String,
}

impl P10Tls {
    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> anyhow::Result<P10Tls> {
        if chain.is_empty() {
            bail!("no certificate given");
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let identity =
            CertifiedKey::from_der(chain, key, &provider).context("certificate and private key")?;
        Ok(P10Tls {
            provider,
            identity: Arc::new(identity),
            ktls: false,
        })
    }

    /// This node's mesh certificate and key (the key file must be owner-only, as for the mesh).
    pub fn load(cert: &Path, key: &Path) -> anyhow::Result<P10Tls> {
        super::check_key_mode(key)?;
        let (chain, key_der) = load_pem(cert, key)?;
        P10Tls::new(chain, key_der)
            .with_context(|| format!("{} / {}", cert.display(), key.display()))
    }

    /// With `on`, every P10 connection is handed to the kernel at the end of its handshake (kTLS).
    pub fn with_ktls(mut self, on: bool) -> P10Tls {
        self.ktls = on;
        self
    }

    fn verifier(&self, pins: &LinkPins) -> io::Result<Arc<PinVerifier>> {
        let decode = |list: &[String], field: &str| {
            list.iter()
                .map(|pin| {
                    let mut want = [0u8; 32];
                    hex::decode_to_slice(pin, &mut want)
                        .map(|()| want)
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!("{field} is not 64 hex digits"),
                            )
                        })
                })
                .collect::<io::Result<Vec<_>>>()
        };
        let verifier = PinVerifier {
            certs: decode(pins.cert_sha256, "cert_sha256")?,
            keys: decode(pins.key_sha256, "key_sha256")?,
            algorithms: self.provider.signature_verification_algorithms,
        };
        if verifier.certs.is_empty() && verifier.keys.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "no pin"));
        }
        Ok(Arc::new(verifier))
    }

    /// The client side of a dial to a peer whose certificate must match one of `pins`; `name` is sent as SNI.
    pub async fn connect(
        &self,
        name: &str,
        pins: &LinkPins<'_>,
        tcp: TcpStream,
    ) -> io::Result<Pinned> {
        let verifier = self.verifier(pins)?;
        let mut config = ClientConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(CLIENT_VERSIONS)
            .map_err(io::Error::other)?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(self.identity.clone())));
        config.resumption = rustls::client::Resumption::disabled();
        let config = Arc::new(config);
        let server_name = ServerName::try_from(name.to_string())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        tcp.set_nodelay(true)?;
        if self.ktls {
            let hs = ircu3_platform::connect_ktls(&config, server_name, tcp)
                .await
                .map_err(ktls_failed)?;
            let cert_sha256 = pinned(hs.peer_certificates.as_deref())?;
            return Ok(Pinned {
                stream: ConnStream::Ktls(hs.stream),
                cert_sha256,
            });
        }
        let tls = tokio_rustls::TlsConnector::from(config)
            .connect(server_name, tcp)
            .await?;
        let cert_sha256 = pinned(tls.get_ref().1.peer_certificates())?;
        Ok(Pinned {
            stream: tokio_rustls::TlsStream::from(tls).into(),
            cert_sha256,
        })
    }

    /// The server side of a connection from a peer whose client certificate must match one of `pins`.
    pub async fn accept(&self, pins: &LinkPins<'_>, tcp: TcpStream) -> io::Result<Pinned> {
        let verifier = self.verifier(pins)?;
        let mut config = ServerConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(CLIENT_VERSIONS)
            .map_err(io::Error::other)?
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(self.identity.clone())));
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        let config = Arc::new(config);
        tcp.set_nodelay(true)?;
        if self.ktls {
            let hs = ircu3_platform::accept_ktls(&config, tcp)
                .await
                .map_err(ktls_failed)?;
            let cert_sha256 = pinned(hs.peer_certificates.as_deref())?;
            return Ok(Pinned {
                stream: ConnStream::Ktls(hs.stream),
                cert_sha256,
            });
        }
        let tls = tokio_rustls::TlsAcceptor::from(config).accept(tcp).await?;
        let cert_sha256 = pinned(tls.get_ref().1.peer_certificates())?;
        Ok(Pinned {
            stream: tokio_rustls::TlsStream::from(tls).into(),
            cert_sha256,
        })
    }
}

/// The fingerprint of the certificate the verifier already checked.
fn pinned(certs: Option<&[CertificateDer<'_>]>) -> io::Result<String> {
    peer_cert_sha256(certs)
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "no peer certificate"))
}

fn ktls_failed(e: ircu3_platform::KtlsError) -> io::Error {
    if matches!(e, ircu3_platform::KtlsError::Install(_)) {
        tracing::warn!(error = %e, "kTLS install failed; P10 connection dropped");
    }
    e.into()
}

/// The pins of a P10 link (hex, 64 digits each): the peer's certificate must match one of either kind.
#[derive(Debug, Clone, Copy)]
pub struct LinkPins<'a> {
    /// SHA-256s of the certificate's DER.
    pub cert_sha256: &'a [String],
    /// SHA-256s of its SubjectPublicKeyInfo DER.
    pub key_sha256: &'a [String],
}

/// Accepts exactly a leaf certificate whose SHA-256 is one of `certs` or whose public key's is one of `keys`, either
/// side of the handshake.
#[derive(Debug)]
struct PinVerifier {
    certs: Vec<[u8; 32]>,
    keys: Vec<[u8; 32]>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl PinVerifier {
    fn check(&self, cert: &CertificateDer<'_>) -> Result<(), Error> {
        let by_cert = || self.certs.contains(&Sha256::digest(cert.as_ref()).into());
        let by_key = || cert_key_sha256(cert).is_ok_and(|k| self.keys.contains(&k));
        if by_cert() || by_key() {
            Ok(())
        } else {
            Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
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

impl ClientCertVerifier for PinVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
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

/// A P10 identity on a fresh self-signed certificate (SAN `san`) and that certificate's SHA-256, for tests.
#[cfg(test)]
pub(crate) fn test_identity(san: &str) -> (P10Tls, String) {
    use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("keygen");
    test_identity_with_key(san, &key).0
}

/// A P10 identity on a self-signed certificate (SAN `san`) for `key`: the identity, the certificate's SHA-256 and the
/// key's, for tests.
#[cfg(test)]
pub(crate) fn test_identity_with_key(
    san: &str,
    key: &rcgen::KeyPair,
) -> ((P10Tls, String), String) {
    use rcgen::{CertificateParams, PublicKeyData};
    let key_sha = hex::encode(Sha256::digest(key.subject_public_key_info()));
    let cert = CertificateParams::new(vec![san.to_string()])
        .expect("params")
        .self_signed(key)
        .expect("self-sign");
    let der = CertificateDer::from(cert.der().to_vec());
    let sha = hex::encode(Sha256::digest(der.as_ref()));
    let key = PrivateKeyDer::try_from(key.serialize_der()).expect("pkcs8");
    (
        (P10Tls::new(vec![der], key).expect("identity"), sha),
        key_sha,
    )
}

#[cfg(test)]
mod tests;
