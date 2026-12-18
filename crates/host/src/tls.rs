//! Mutual TLS 1.3 mesh links with pinned certificates or public keys.
//!
//! There is no CA: every member's certificate is self-signed and trusted only because
//! `network.toml` pins it. A member lists certificate pins (`cert_sha256`: the SHA-256 of the certificate's
//! DER, as ircu2's `tls fingerprint`), key pins (`key_sha256`: the SHA-256 of its SubjectPublicKeyInfo DER,
//! [`cert_key_sha256`], which a renewal that keeps the key does not change), or both. A peer is accepted iff
//! its leaf certificate matches any pin of either kind of some member **and** the certificate's SAN DNS name
//! equals that member's name. Both directions use the same check ([`Pins::identify`]); the dialler
//! additionally requires the identified member to be the one it dialled.
//!
//! Handshake signatures are verified with the crypto provider's algorithms
//! ([`rustls::crypto::verify_tls13_signature`]), proving the peer holds the pinned key.
//! TLS 1.2 is not offered and not accepted. Session resumption is disabled so that every
//! connection performs a full handshake with certificate verification.
//! Certificate validity dates are not checked: trust comes from the pin alone. The handshake signature
//! proves the peer holds the pinned key, so the rest of the certificate only carries the SAN.
//!
//! The pins follow the node's effective network ([`TlsTransport::set_network`]): a
//! signed network config that adds a member pins its certificate for new handshakes, one that
//! removes a member drops its pin. Links already up are not re-checked (the node closes links to
//! removed members). Pins from `network.toml` are checked strictly at start-up
//! ([`Pins::new`]); a later config with a malformed pin, or one pin listed by two members, pins
//! every other pin and leaves those out ([`Pins::lenient`]), as it cannot be refused any more.
//!
//! IRC clients connect through a separate acceptor ([`client_acceptor`]) that speaks TLS 1.2 and
//! 1.3, so rustls is built with `tls12`. The mesh configs therefore pin [`MESH_VERSIONS`]
//! explicitly instead of relying on the crate's feature set. Mesh links also pin one cipher suite,
//! [`MESH_SUITE`] (ChaCha20-Poly1305: no AES-GCM confidentiality limit, so no KeyUpdate is ever due).
//!
//! With kTLS ([`TlsTransport::with_ktls`], `[upgrade] enabled`) every handshake ends with the
//! kernel taking the connection over (`ircu3_platform::connect_ktls` / `accept_ktls`): the stream is
//! then a [`ConnStream::Ktls`] that a handover can pass to the next process.

use std::io;
use std::path::Path;
use std::sync::{Arc, RwLock};

use anyhow::{Context, anyhow, bail};
use ircu3_node::config::{Member, NetworkConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{NoServerSessionStorage, ParsedCertificate};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig,
    SignatureScheme,
};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::warn;

use crate::runtime::{Authenticated, BoxFuture, ConnStream, TlsInfo, Transport};

pub mod p10;

/// The only protocol version mesh links negotiate. Pinned explicitly because rustls is built with
/// `tls12` for the client listener; a mesh config must never inherit the provider's defaults.
pub const MESH_VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// The only cipher suite mesh links negotiate.
pub const MESH_SUITE: rustls::CipherSuite = rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256;

/// Protocol versions offered to IRC clients.
const CLIENT_VERSIONS: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS12, &rustls::version::TLS13];

/// Like ssh with private keys, refuses a key file with any group or other permission bit (`mode & 0o077`).
pub(crate) fn check_key_mode(key: &Path) -> anyhow::Result<()> {
    match crate::config::loose_mode(key) {
        Ok(Some(mode)) => bail!(
            "{}: private key file is accessible by group or others (mode {mode:o}); chmod 600 it",
            key.display()
        ),
        Ok(None) => Ok(()),
        Err(e) => bail!("{}: cannot load private key: {e}", key.display()),
    }
}

/// Reads a PEM certificate chain and private key; errors name the offending file.
pub(crate) fn load_pem(
    cert: &Path,
    key: &Path,
) -> anyhow::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(|certs| certs.collect::<Result<Vec<_>, _>>())
        .map_err(|e| anyhow!("{}: cannot load certificate: {e}", cert.display()))?;
    if chain.is_empty() {
        bail!("{}: no certificate found", cert.display());
    }
    let key_der = PrivateKeyDer::from_pem_file(key)
        .map_err(|e| anyhow!("{}: cannot load private key: {e}", key.display()))?;
    Ok((chain, key_der))
}

/// Builds the IRC client acceptor: TLS 1.2 and 1.3, serving `chain`/`key`. A client may present
/// any certificate (for SASL EXTERNAL); its handshake signature is verified, proving it holds the
/// key, but nothing else about it is trusted. Read its fingerprint with [`peer_cert_sha256`].
pub fn client_acceptor(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> anyhow::Result<TlsAcceptor> {
    if chain.is_empty() {
        bail!("no certificate given");
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let certified =
        CertifiedKey::from_der(chain, key, &provider).context("certificate and private key")?;
    let verifier = Arc::new(AnyClientCert {
        algorithms: provider.signature_verification_algorithms,
    });
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(CLIENT_VERSIONS)?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    // A resumed session skips client certificate verification; always do the full handshake.
    server.session_storage = Arc::new(NoServerSessionStorage {});
    server.send_tls13_tickets = 0;
    Ok(TlsAcceptor::from(Arc::new(server)))
}

/// [`client_acceptor`] from PEM files; errors name the offending file. The key file must be owner-only, as the mesh
/// key ([`check_key_mode`]).
pub fn load_client_acceptor(cert: &Path, key: &Path) -> anyhow::Result<TlsAcceptor> {
    check_key_mode(key)?;
    let (chain, key_der) = load_pem(cert, key)?;
    client_acceptor(chain, key_der)
        .with_context(|| format!("{} / {}", cert.display(), key.display()))
}

/// Lowercase hex SHA-256 of the peer's leaf certificate, if it presented one.
pub fn peer_cert_sha256(certs: Option<&[CertificateDer<'_>]>) -> Option<String> {
    let leaf = certs?.first()?;
    Some(hex::encode(Sha256::digest(leaf.as_ref())))
}

/// The key pin of `cert`: SHA-256 of its SubjectPublicKeyInfo, DER-encoded with its outer `SEQUENCE`. The same as
/// `openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der | sha256sum`. An error if `cert`
/// is not a certificate.
pub fn cert_key_sha256(cert: &CertificateDer<'_>) -> Result<[u8; 32], Error> {
    let parsed = ParsedCertificate::try_from(cert)?;
    Ok(Sha256::digest(parsed.subject_public_key_info().as_ref()).into())
}

/// The pins of the first certificate of the PEM file `path` (`ircd pin`), lowercase hex: `(cert_sha256,
/// key_sha256)`, as a network config lists them.
pub fn pem_pins(path: &Path) -> anyhow::Result<(String, String)> {
    let cert = CertificateDer::pem_file_iter(path)
        .map_err(|e| anyhow!("{}: cannot read certificate: {e}", path.display()))?
        .next()
        .ok_or_else(|| anyhow!("{}: no certificate found", path.display()))?
        .map_err(|e| anyhow!("{}: cannot read certificate: {e}", path.display()))?;
    let key = cert_key_sha256(&cert)
        .map_err(|e| anyhow!("{}: not a certificate: {e}", path.display()))?;
    Ok((hex::encode(Sha256::digest(cert.as_ref())), hex::encode(key)))
}

/// Lowercase hex [`cert_key_sha256`] of the peer's leaf certificate, if it presented one that parses.
pub fn peer_key_sha256(certs: Option<&[CertificateDer<'_>]>) -> Option<String> {
    let leaf = certs?.first()?;
    cert_key_sha256(leaf).ok().map(hex::encode)
}

/// Client certificate verifier for the IRC listener: a certificate is optional and any one is
/// accepted, but the handshake signature must verify against it.
#[derive(Debug)]
struct AnyClientCert {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for AnyClientCert {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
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

/// What a pin is a hash of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinKind {
    /// `cert_sha256`: the certificate's DER.
    Cert,
    /// `key_sha256`: the certificate's SubjectPublicKeyInfo DER.
    Key,
}

impl PinKind {
    fn field(self) -> &'static str {
        match self {
            PinKind::Cert => "cert_sha256",
            PinKind::Key => "key_sha256",
        }
    }
}

/// One pin of a member.
type Pin = (String, PinKind, [u8; 32]);

/// Pinned member identities: one `(member name, kind, hash)` per pin of each member.
#[derive(Debug)]
pub struct Pins {
    members: Vec<Pin>,
}

/// Every pin of `network`, decoded; a pin that is not 64 hex digits is an error naming its member and field.
fn decode_pins(network: &NetworkConfig) -> Vec<Result<Pin, (String, PinKind)>> {
    network
        .members
        .iter()
        .flat_map(|m| {
            let certs = m.cert_sha256.iter().map(|p| (PinKind::Cert, p));
            let keys = m.key_sha256.iter().map(|p| (PinKind::Key, p));
            certs.chain(keys).map(|(kind, p)| {
                let mut pin = [0u8; 32];
                hex::decode_to_slice(p, &mut pin)
                    .map(|()| (m.name.clone(), kind, pin))
                    .map_err(|_| (m.name.clone(), kind))
            })
        })
        .collect()
}

/// Another member than `pin`'s lists the same pin.
fn shared(all: &[Pin], (name, kind, pin): &Pin) -> Option<String> {
    all.iter()
        .find(|(n, k, p)| p == pin && k == kind && n != name)
        .map(|(n, _, _)| n.clone())
}

impl Pins {
    /// Decodes every member's `cert_sha256` and `key_sha256` pins (64 hex digits, either case). Every member has at
    /// least one, and no two members share a pin.
    pub fn new(network: &NetworkConfig) -> anyhow::Result<Pins> {
        if let Some(m) = network
            .members
            .iter()
            .find(|m| m.cert_sha256.is_empty() && m.key_sha256.is_empty())
        {
            bail!("member {}: no cert_sha256 or key_sha256 pin", m.name);
        }
        let members: Vec<Pin> = decode_pins(network)
            .into_iter()
            .map(|r| {
                r.map_err(|(name, kind)| {
                    anyhow!("member {name}: {} is not 64 hex digits", kind.field())
                })
            })
            .collect::<anyhow::Result<_>>()?;
        for (i, pin) in members.iter().enumerate() {
            if let Some(other) = shared(&members[..i], pin) {
                bail!(
                    "members {other} and {} have the same {} pin",
                    pin.0,
                    pin.1.field()
                );
            }
        }
        Ok(Pins { members })
    }

    /// Like [`Pins::new`], but a pin that is not 64 hex digits, and every pin two members list, is left out
    /// (logged) instead of failing; the members' other pins stay.
    pub fn lenient(network: &NetworkConfig) -> Pins {
        let mut decoded: Vec<Pin> = Vec::new();
        for r in decode_pins(network) {
            match r {
                Ok(pin) => decoded.push(pin),
                Err((name, kind)) => {
                    warn!(member = %name, field = kind.field(), "pin is not 64 hex digits; not pinned");
                }
            }
        }
        let members = decoded
            .iter()
            .filter(|pin| {
                let other = shared(&decoded, pin);
                if other.is_some() {
                    warn!(member = %pin.0, field = pin.1.field(), "pin shared with another member; not pinned");
                }
                other.is_none()
            })
            .cloned()
            .collect();
        Pins { members }
    }

    /// The member name `cert` authenticates as: its SHA-256 is one of the member's certificate pins or the SHA-256
    /// of its public key ([`cert_key_sha256`]) one of its key pins, and its SAN carries the member's name as a DNS
    /// name.
    pub fn identify(&self, cert: &CertificateDer<'_>) -> Result<&str, Error> {
        let parsed = ParsedCertificate::try_from(cert)?;
        let cert_hash: [u8; 32] = Sha256::digest(cert.as_ref()).into();
        let key_hash: [u8; 32] = Sha256::digest(parsed.subject_public_key_info().as_ref()).into();
        let mut pinned = self
            .members
            .iter()
            .filter(|(_, kind, pin)| match kind {
                PinKind::Cert => *pin == cert_hash,
                PinKind::Key => *pin == key_hash,
            })
            .peekable();
        if pinned.peek().is_none() {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        for (name, _, _) in pinned {
            let Ok(server_name) = ServerName::try_from(name.as_str()) else {
                continue;
            };
            if rustls::client::verify_server_name(&parsed, &server_name).is_ok() {
                return Ok(name);
            }
        }
        Err(Error::InvalidCertificate(CertificateError::NotValidForName))
    }
}

/// The current [`Pins`], replaced as a whole when the network changes.
#[derive(Debug)]
struct PinSet(RwLock<Arc<Pins>>);

impl PinSet {
    fn current(&self) -> Arc<Pins> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn replace(&self, pins: Pins) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(pins);
    }

    /// [`Pins::identify`] against the current pins.
    fn identify(&self, cert: &CertificateDer<'_>) -> Result<String, Error> {
        self.current().identify(cert).map(str::to_string)
    }
}

/// Verifies both sides of a mesh handshake against the current [`Pins`].
#[derive(Debug)]
struct PinnedVerifier {
    pins: Arc<PinSet>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl PinnedVerifier {
    fn tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }
}

/// TLS 1.2 is never negotiated (configs are TLS 1.3 only); refuse rather than skip the check.
fn tls12_refused() -> Result<HandshakeSignatureValid, Error> {
    Err(Error::General("TLS 1.2 is not supported".into()))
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
        tls12_refused()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

impl ClientCertVerifier for PinnedVerifier {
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
        self.pins.identify(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        tls12_refused()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Mesh transport: TCP + mutual TLS 1.3 with pinned certificates.
pub struct TlsTransport {
    pins: Arc<PinSet>,
    connector: TlsConnector,
    acceptor: TlsAcceptor,
    /// Hand each connection to the kernel at the end of its handshake.
    ktls: bool,
}

impl TlsTransport {
    /// Builds the transport from this node's certificate chain and private key.
    pub fn new(
        network: &NetworkConfig,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> anyhow::Result<TlsTransport> {
        if chain.is_empty() {
            bail!("no certificate given");
        }
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.cipher_suites.retain(|s| s.suite() == MESH_SUITE);
        let provider = Arc::new(provider);
        // Refuses a key that does not match the leaf certificate.
        let certified =
            CertifiedKey::from_der(chain, key, &provider).context("certificate and private key")?;
        TlsTransport::with_certified_key(network, provider, Arc::new(certified))
    }

    /// Builds the transport around an already-loaded certificate chain and signing key.
    fn with_certified_key(
        network: &NetworkConfig,
        provider: Arc<CryptoProvider>,
        certified: Arc<CertifiedKey>,
    ) -> anyhow::Result<TlsTransport> {
        let pins = Arc::new(PinSet(RwLock::new(Arc::new(Pins::new(network)?))));
        let verifier = Arc::new(PinnedVerifier {
            pins: pins.clone(),
            algorithms: provider.signature_verification_algorithms,
        });
        let identity = Arc::new(SingleCertAndKey::from(certified));

        let mut client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(MESH_VERSIONS)?
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_client_cert_resolver(identity.clone());
        client.resumption = rustls::client::Resumption::disabled();

        let mut server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(MESH_VERSIONS)?
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(identity);
        server.session_storage = Arc::new(NoServerSessionStorage {});
        server.send_tls13_tickets = 0;
        // A joiner without a network config asks for the signed chain this way (`crate::bootstrap`); mesh dialers
        // offer no ALPN, so their links negotiate none.
        server.alpn_protocols = vec![crate::bootstrap::ALPN.as_bytes().to_vec()];

        Ok(TlsTransport {
            pins,
            connector: TlsConnector::from(Arc::new(client)),
            acceptor: TlsAcceptor::from(Arc::new(server)),
            ktls: false,
        })
    }

    /// With `on`, every mesh connection is handed to the kernel at the end of its handshake (kTLS).
    pub fn with_ktls(mut self, on: bool) -> TlsTransport {
        self.ktls = on;
        self
    }

    /// Loads the PEM certificate chain and private key from `cert` and `key`. Like ssh with
    /// private keys, refuses a key file with any group or other permission bit (`mode & 0o077`):
    /// the key is the server's mesh identity.
    pub fn load(network: &NetworkConfig, cert: &Path, key: &Path) -> anyhow::Result<TlsTransport> {
        check_key_mode(key)?;
        let (chain, key_der) = load_pem(cert, key)?;
        TlsTransport::new(network, chain, key_der)
            .with_context(|| format!("{} / {}", cert.display(), key.display()))
    }

    /// The member name proven by the peer's leaf certificate.
    fn peer_name(&self, certs: Option<&[CertificateDer<'_>]>) -> io::Result<String> {
        let leaf = certs.and_then(|c| c.first()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::PermissionDenied, "no peer certificate")
        })?;
        self.pins
            .identify(leaf)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))
    }
}

/// What a completed handshake negotiated, for traces.
fn tls_info(state: &rustls::CommonState) -> TlsInfo {
    TlsInfo {
        version: state
            .protocol_version()
            .map_or_else(|| "unknown".into(), |v| format!("{v:?}")),
        cipher_suite: state
            .negotiated_cipher_suite()
            .map_or_else(|| "unknown".into(), |s| format!("{:?}", s.suite())),
        alpn: state
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned()),
        peer_cert_sha256: peer_cert_sha256(state.peer_certificates()).unwrap_or_default(),
        peer_key_sha256: peer_key_sha256(state.peer_certificates()).unwrap_or_default(),
    }
}

/// How TLS connections run, decided at start-up ([`ktls_policy`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KtlsPolicy {
    /// Upgrades are off: TLS stays in userspace (rustls).
    Off,
    /// Every TLS connection goes to the kernel at the end of its handshake.
    On,
    /// As `On`, on a kernel that cannot rekey (`upgrade.allow_old_kernel`): log this warning loudly.
    OnWithoutRekey(String),
}

impl KtlsPolicy {
    pub fn ktls(&self) -> bool {
        *self != KtlsPolicy::Off
    }
}

/// Whether TLS connections go to the kernel (kTLS), given `[upgrade]` and what the kernel can do. An error
/// refuses to start.
pub fn ktls_policy(
    upgrade: &crate::config::UpgradeConfig,
    caps: &ircu3_platform::Caps,
) -> anyhow::Result<KtlsPolicy> {
    if !upgrade.enabled {
        return Ok(KtlsPolicy::Off);
    }
    if !caps.ktls {
        bail!(
            "kernel TLS is not available ({}): modprobe tls or set upgrade.enabled=false",
            caps.summary()
        );
    }
    if caps.rekey {
        return Ok(KtlsPolicy::On);
    }
    let need = format!(
        "hot reload needs Linux ≥ {} (kTLS rekey)",
        ircu3_platform::REKEY_MIN_KERNEL
    );
    if !upgrade.allow_old_kernel {
        bail!(
            "{need} or set upgrade.enabled=false ({}; upgrade.allow_old_kernel=true runs anyway for development)",
            caps.summary()
        );
    }
    Ok(KtlsPolicy::OnWithoutRekey(format!(
        "{need}; running anyway (upgrade.allow_old_kernel=true): a TLS 1.3 KeyUpdate from a peer closes that \
         connection instead of rekeying it ({})",
        caps.summary()
    )))
}

/// [`TlsInfo`] of a handshake that ended in kTLS.
fn ktls_info(hs: &ircu3_platform::Handshaken) -> TlsInfo {
    TlsInfo {
        version: format!("{:?}", hs.version),
        cipher_suite: format!("{:?}", hs.suite),
        alpn: hs
            .alpn
            .as_ref()
            .map(|p| String::from_utf8_lossy(p).into_owned()),
        peer_cert_sha256: peer_cert_sha256(hs.peer_certificates.as_deref()).unwrap_or_default(),
        peer_key_sha256: peer_key_sha256(hs.peer_certificates.as_deref()).unwrap_or_default(),
    }
}

/// Logs a kTLS install failure (the handshake itself succeeded); the connection is dropped.
fn ktls_failed(e: ircu3_platform::KtlsError) -> io::Error {
    if matches!(e, ircu3_platform::KtlsError::Install(_)) {
        warn!(error = %e, "kTLS install failed; mesh connection dropped");
    }
    e.into()
}

impl Transport for TlsTransport {
    fn connect<'a>(
        &'a self,
        peer: &'a Member,
        tcp: TcpStream,
    ) -> BoxFuture<'a, io::Result<Authenticated>> {
        Box::pin(async move {
            let name = ServerName::try_from(peer.name.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            tcp.set_nodelay(true)?;
            if self.ktls {
                let hs = ircu3_platform::connect_ktls(self.connector.config(), name, tcp)
                    .await
                    .map_err(ktls_failed)?;
                let peer = self.peer_name(hs.peer_certificates.as_deref())?;
                let info = ktls_info(&hs);
                return Ok(Authenticated {
                    stream: ConnStream::Ktls(hs.stream),
                    peer,
                    tls: Some(info),
                });
            }
            let tls = self.connector.connect(name, tcp).await?;
            let state = tls.get_ref().1;
            let peer = self.peer_name(state.peer_certificates())?;
            let info = tls_info(state);
            Ok(Authenticated {
                stream: tokio_rustls::TlsStream::from(tls).into(),
                peer,
                tls: Some(info),
            })
        })
    }

    fn accept(&self, tcp: TcpStream) -> BoxFuture<'_, io::Result<Authenticated>> {
        Box::pin(async move {
            tcp.set_nodelay(true)?;
            if self.ktls {
                let hs = ircu3_platform::accept_ktls(self.acceptor.config(), tcp)
                    .await
                    .map_err(ktls_failed)?;
                let peer = self.peer_name(hs.peer_certificates.as_deref())?;
                let info = ktls_info(&hs);
                return Ok(Authenticated {
                    stream: ConnStream::Ktls(hs.stream),
                    peer,
                    tls: Some(info),
                });
            }
            let tls = self.acceptor.accept(tcp).await?;
            let state = tls.get_ref().1;
            let peer = self.peer_name(state.peer_certificates())?;
            let info = tls_info(state);
            Ok(Authenticated {
                stream: tokio_rustls::TlsStream::from(tls).into(),
                peer,
                tls: Some(info),
            })
        })
    }

    fn set_network(&self, network: &NetworkConfig) {
        self.pins.replace(Pins::lenient(network));
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use ircu3_core::ids::ServerId;
    use ircu3_node::config::{LinkSpec, NodeConfig, Role};
    use ircu3_node::io::InjectOp;
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::handover::state::TransportKind;
    use crate::runtime::{InjectOutcome, Runtime};

    /// A self-signed certificate with SAN DNS name `san`, as the harness generates them.
    struct TestCert {
        der: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
        cert_pem: String,
        key_pem: String,
        /// SHA-256 of the certificate DER (a client certificate fingerprint).
        sha256: String,
        /// SHA-256 of the public key (a member's key pin).
        key_sha256: String,
    }

    fn cert(san: &str) -> TestCert {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("keygen");
        cert_with_key(san, &key, "")
    }

    /// A certificate with SAN `san` for `key`; certificates differing in `cn` but sharing a key are a renewal.
    fn cert_with_key(san: &str, key: &KeyPair, cn: &str) -> TestCert {
        let mut params = CertificateParams::new(vec![san.to_string()]).expect("params");
        if !cn.is_empty() {
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, cn);
        }
        let cert = params.self_signed(key).expect("self-sign");
        let der = CertificateDer::from(cert.der().to_vec());
        TestCert {
            sha256: hex::encode(Sha256::digest(der.as_ref())),
            key_sha256: hex::encode(Sha256::digest(
                rcgen::PublicKeyData::subject_public_key_info(key),
            )),
            der,
            key: PrivateKeyDer::try_from(key.serialize_der()).expect("pkcs8"),
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        }
    }

    /// A hub pinned by its certificate (`cert_sha256`), as configs always could.
    fn member(name: &str, id: u32, address: &str, cert_sha256: &str) -> Member {
        Member {
            name: name.into(),
            id: ServerId(id),
            role: Role::Hub,
            address: Some(address.into()),
            cert_sha256: vec![cert_sha256.into()],
            key_sha256: Vec::new(),
            votes: None,
            client_address: None,
        }
    }

    /// A hub pinned by its public keys only (`key_sha256`).
    fn key_member(name: &str, id: u32, address: &str, keys: &[&str]) -> Member {
        Member {
            cert_sha256: Vec::new(),
            key_sha256: keys.iter().map(|k| k.to_string()).collect(),
            ..member(name, id, address, "")
        }
    }

    fn network(members: Vec<Member>) -> NetworkConfig {
        NetworkConfig {
            name: "testnet".into(),
            casemapping: "rfc1459".into(),
            members,
            links: vec![],
        }
    }

    fn transport(net: &NetworkConfig, c: &TestCert) -> TlsTransport {
        TlsTransport::new(net, vec![c.der.clone()], c.key.clone_key()).expect("transport")
    }

    const WAIT: Duration = Duration::from_secs(5);

    /// Runs one handshake: `dialer` connects to `target` on a fresh listener served by
    /// `acceptor`. Returns (dialler's result, acceptor's result).
    async fn handshake(
        dialer: &TlsTransport,
        acceptor: &TlsTransport,
        target: &Member,
        addr_holder: &TcpListener,
    ) -> (io::Result<Authenticated>, io::Result<Authenticated>) {
        let both = async {
            let tcp = TcpStream::connect(target.address.as_deref().expect("address"))
                .await
                .expect("tcp connect");
            tokio::join!(dialer.connect(target, tcp), async {
                let (tcp, _) = addr_holder.accept().await.expect("accept");
                acceptor.accept(tcp).await
            })
        };
        tokio::time::timeout(WAIT, both)
            .await
            .expect("handshake hung")
    }

    async fn listener() -> (TcpListener, SocketAddr) {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let a = l.local_addr().expect("addr");
        (l, a)
    }

    #[tokio::test]
    async fn pinned_fingerprint_accepted() {
        let (c1, c2) = (cert("hub1"), cert("hub2"));
        let (l, addr) = listener().await;
        let net = network(vec![
            member("hub1", 1, "unused:1", &c1.sha256),
            member("hub2", 2, &addr.to_string(), &c2.sha256.to_uppercase()),
        ]);
        let (t1, t2) = (transport(&net, &c1), transport(&net, &c2));
        let hub2 = net.members[1].clone();
        let (dialled, accepted) = handshake(&t1, &t2, &hub2, &l).await;
        let mut dialled = dialled.expect("dialler accepted the server");
        let mut accepted = accepted.expect("acceptor accepted the client");
        assert_eq!(dialled.peer, "hub2");
        assert_eq!(accepted.peer, "hub1");
        dialled.stream.write_all(b"ping").await.expect("write");
        dialled.stream.flush().await.expect("flush");
        let mut buf = [0u8; 4];
        accepted.stream.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"ping");
    }

    #[tokio::test]
    async fn unknown_fingerprint_rejected() {
        let (c1, c2, stranger) = (cert("hub1"), cert("hub2"), cert("hub1"));
        let (l, addr) = listener().await;
        let net = network(vec![
            member("hub1", 1, "unused:1", &c1.sha256),
            member("hub2", 2, &addr.to_string(), &c2.sha256),
        ]);
        let hub2 = net.members[1].clone();
        // A client whose certificate (SAN hub1) is not pinned.
        let (dialled, accepted) = handshake(
            &transport(&net, &stranger),
            &transport(&net, &c2),
            &hub2,
            &l,
        )
        .await;
        assert!(accepted.is_err(), "acceptor must refuse an unpinned client");
        // TLS 1.3: the client may finish before the server's alert arrives; it must not
        // be able to use the link.
        if let Ok(mut d) = dialled {
            let mut buf = [0u8; 1];
            let r = tokio::time::timeout(WAIT, d.stream.read(&mut buf)).await;
            assert!(matches!(r, Ok(Err(_)) | Ok(Ok(0))), "link usable: {r:?}");
        }

        // A server whose certificate is not pinned.
        let (l, addr) = listener().await;
        let net = network(vec![
            member("hub1", 1, "unused:1", &c1.sha256),
            member("hub2", 2, &addr.to_string(), &c2.sha256),
        ]);
        let impostor = cert("hub2");
        let hub2 = net.members[1].clone();
        let (dialled, _) = handshake(
            &transport(&net, &c1),
            &transport(&net, &impostor),
            &hub2,
            &l,
        )
        .await;
        let err = dialled
            .err()
            .expect("dialler must refuse an unpinned server");
        assert!(err.to_string().contains("certificate"), "{err}");
    }

    #[tokio::test]
    async fn san_mismatch_rejected() {
        // hub2's pin is right, but the certificate's SAN names someone else.
        let (c1, wrong_san) = (cert("hub1"), cert("leaf9"));
        let (l, addr) = listener().await;
        let net = network(vec![
            member("hub1", 1, "unused:1", &c1.sha256),
            member("hub2", 2, &addr.to_string(), &wrong_san.sha256),
        ]);
        let pins = Pins::new(&net).expect("pins");
        assert_eq!(
            pins.identify(&wrong_san.der),
            Err(Error::InvalidCertificate(CertificateError::NotValidForName))
        );
        assert_eq!(pins.identify(&c1.der), Ok("hub1"));
        let hub2 = net.members[1].clone();
        let (dialled, _) = handshake(
            &transport(&net, &c1),
            &transport(&net, &wrong_san),
            &hub2,
            &l,
        )
        .await;
        assert!(dialled.is_err(), "dialler must refuse a SAN mismatch");

        // The same certificate pinned for hub1, presented by hub1 as a client.
        let (l, addr) = listener().await;
        let c2 = cert("hub2");
        let net = network(vec![
            member("hub1", 1, "unused:1", &wrong_san.sha256),
            member("hub2", 2, &addr.to_string(), &c2.sha256),
        ]);
        let hub2 = net.members[1].clone();
        let (_, accepted) = handshake(
            &transport(&net, &wrong_san),
            &transport(&net, &c2),
            &hub2,
            &l,
        )
        .await;
        assert!(accepted.is_err(), "acceptor must refuse a SAN mismatch");
    }

    /// Members named by their full DNS names: the SAN matches the member name as DNS does, without case, in both
    /// directions; a SAN of another full name, or of the member's short first label, does not.
    #[tokio::test]
    async fn full_dns_member_names_match_their_san() {
        const OSLO: &str = "Oslo.NO.EU.UnderNet.org";
        const BERGEN: &str = "Bergen.NO.EU.UnderNet.org";
        let (c1, c2) = (cert("oslo.no.eu.undernet.org"), cert(BERGEN));
        let (l, addr) = listener().await;
        let net = network(vec![
            member(OSLO, 1, "unused:1", &c1.sha256),
            member(BERGEN, 2, &addr.to_string(), &c2.sha256),
        ]);
        let pins = Pins::new(&net).expect("pins");
        assert_eq!(pins.identify(&c1.der), Ok(OSLO));
        assert_eq!(pins.identify(&c2.der), Ok(BERGEN));
        let bergen = net.members[1].clone();
        let (dialled, accepted) =
            handshake(&transport(&net, &c1), &transport(&net, &c2), &bergen, &l).await;
        assert_eq!(dialled.expect("dialler accepted the server").peer, BERGEN);
        assert_eq!(accepted.expect("acceptor accepted the client").peer, OSLO);

        for wrong in ["Oslo.NO.EU.UnderNet.net", "Oslo"] {
            let bad = cert(wrong);
            let (l, addr) = listener().await;
            let net = network(vec![
                member(OSLO, 1, "unused:1", &c1.sha256),
                member(BERGEN, 2, &addr.to_string(), &bad.sha256),
            ]);
            assert_eq!(
                Pins::new(&net).expect("pins").identify(&bad.der),
                Err(Error::InvalidCertificate(CertificateError::NotValidForName)),
                "{wrong}"
            );
            let bergen = net.members[1].clone();
            let (dialled, _) =
                handshake(&transport(&net, &c1), &transport(&net, &bad), &bergen, &l).await;
            assert!(dialled.is_err(), "dialler must refuse SAN {wrong}");
        }
    }

    /// A transport presenting `presented`'s (pinned) certificate but signing handshakes with
    /// `signer`'s private key: an attacker who has copied a member's certificate, not its key.
    fn impersonator(net: &NetworkConfig, presented: &TestCert, signer: &TestCert) -> TlsTransport {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = provider
            .key_provider
            .load_private_key(signer.key.clone_key())
            .expect("signing key");
        let certified = Arc::new(CertifiedKey::new(vec![presented.der.clone()], key));
        assert!(
            certified.keys_match().is_err(),
            "test needs a mismatched key"
        );
        TlsTransport::with_certified_key(net, provider, certified).expect("transport")
    }

    #[tokio::test]
    async fn pinned_certificate_with_wrong_signing_key_rejected() {
        let (c1, c2, attacker) = (cert("hub1"), cert("hub2"), cert("attacker"));

        // Server impersonation: hub1 dials hub2 and gets hub2's certificate, signed by another key.
        let (l, addr) = listener().await;
        let net = network(vec![
            member("hub1", 1, "unused:1", &c1.sha256),
            member("hub2", 2, &addr.to_string(), &c2.sha256),
        ]);
        let hub2 = net.members[1].clone();
        let (dialled, _) = handshake(
            &transport(&net, &c1),
            &impersonator(&net, &c2, &attacker),
            &hub2,
            &l,
        )
        .await;
        let err = dialled
            .err()
            .expect("dialler must refuse a server that cannot sign for its certificate");
        assert!(err.to_string().contains("BadSignature"), "{err}");

        // Client impersonation: a client presents hub1's certificate, signed by another key.
        let (l, addr) = listener().await;
        let net = network(vec![
            member("hub1", 1, "unused:1", &c1.sha256),
            member("hub2", 2, &addr.to_string(), &c2.sha256),
        ]);
        let hub2 = net.members[1].clone();
        let (dialled, accepted) = handshake(
            &impersonator(&net, &c1, &attacker),
            &transport(&net, &c2),
            &hub2,
            &l,
        )
        .await;
        let err = accepted
            .err()
            .expect("acceptor must refuse a client that cannot sign for its certificate");
        assert!(err.to_string().contains("BadSignature"), "{err}");
        if let Ok(mut d) = dialled {
            let mut buf = [0u8; 1];
            let r = tokio::time::timeout(WAIT, d.stream.read(&mut buf)).await;
            assert!(matches!(r, Ok(Err(_)) | Ok(Ok(0))), "link usable: {r:?}");
        }
    }

    #[tokio::test]
    async fn valid_fingerprint_of_another_member_rejected_by_dialler() {
        // The server presents hub3's (pinned, valid) certificate when hub1 dials hub2.
        let (c1, c2, c3) = (cert("hub1"), cert("hub2"), cert("hub3"));
        let (l, addr) = listener().await;
        let net = network(vec![
            member("hub1", 1, "unused:1", &c1.sha256),
            member("hub2", 2, &addr.to_string(), &c2.sha256),
            member("hub3", 3, "unused:3", &c3.sha256),
        ]);
        let hub2 = net.members[1].clone();
        let (dialled, _) = handshake(&transport(&net, &c1), &transport(&net, &c3), &hub2, &l).await;
        assert!(dialled.is_err(), "dialled hub2 but got hub3");
    }

    #[tokio::test]
    async fn pin_for_one_member_with_san_of_another_rejected() {
        // A certificate pinned for hub2 whose SAN says hub3 (also a member) proves neither.
        let (c1, c3) = (cert("hub1"), cert("hub3"));
        let hub3_cert_for_hub2_slot = cert("hub3");
        let net = network(vec![
            member("hub1", 1, "unused:1", &c1.sha256),
            member("hub2", 2, "unused:2", &hub3_cert_for_hub2_slot.sha256),
            member("hub3", 3, "unused:3", &c3.sha256),
        ]);
        let pins = Pins::new(&net).expect("pins");
        assert!(pins.identify(&hub3_cert_for_hub2_slot.der).is_err());
        assert_eq!(pins.identify(&c3.der), Ok("hub3"));
    }

    #[tokio::test]
    async fn client_without_certificate_rejected() {
        let c2 = cert("hub2");
        let (l, addr) = listener().await;
        let net = network(vec![member("hub2", 2, &addr.to_string(), &c2.sha256)]);
        let acceptor = transport(&net, &c2);
        // A client that trusts the server but presents no certificate.
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = Arc::new(PinnedVerifier {
            pins: Arc::new(PinSet(RwLock::new(Arc::new(
                Pins::new(&net).expect("pins"),
            )))),
            algorithms: provider.signature_verification_algorithms,
        });
        let client = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client));
        let (client, server) = tokio::join!(
            async {
                let tcp = TcpStream::connect(addr).await.expect("connect");
                let mut tls = connector
                    .connect(ServerName::try_from("hub2").expect("name"), tcp)
                    .await?;
                // The server's refusal arrives as an alert on first read.
                let mut buf = [0u8; 1];
                tls.read(&mut buf).await
            },
            async {
                let (tcp, _) = l.accept().await.expect("accept");
                acceptor.accept(tcp).await
            }
        );
        let err = server
            .err()
            .expect("server must require a client certificate");
        assert!(
            err.to_string().to_lowercase().contains("certificate"),
            "{err}"
        );
        assert!(!matches!(client, Ok(n) if n > 0));
    }

    #[tokio::test]
    async fn tls12_rejected() {
        let (c1, c2) = (cert("hub1"), cert("hub2"));
        let (l, addr) = listener().await;
        let net = network(vec![
            member("hub1", 1, "unused:1", &c1.sha256),
            member("hub2", 2, &addr.to_string(), &c2.sha256),
        ]);
        let acceptor = transport(&net, &c2);
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = Arc::new(PinnedVerifier {
            pins: Arc::new(PinSet(RwLock::new(Arc::new(
                Pins::new(&net).expect("pins"),
            )))),
            algorithms: provider.signature_verification_algorithms,
        });
        // A TLS 1.2-only client with a valid pinned certificate.
        let client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS12])
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_client_auth_cert(vec![c1.der.clone()], c1.key.clone_key())
            .expect("client");
        let connector = TlsConnector::from(Arc::new(client));
        let (client, server) = tokio::join!(
            async {
                let tcp = TcpStream::connect(addr).await.expect("connect");
                connector
                    .connect(ServerName::try_from("hub2").expect("name"), tcp)
                    .await
            },
            async {
                let (tcp, _) = l.accept().await.expect("accept");
                acceptor.accept(tcp).await
            }
        );
        assert!(client.is_err(), "TLS 1.2 client must fail");
        assert!(server.is_err(), "server must refuse TLS 1.2");

        // A TLS 1.2-only server: our dialler must refuse it.
        let (l, addr) = listener().await;
        let net = network(vec![
            member("hub1", 1, "unused:1", &c1.sha256),
            member("hub2", 2, &addr.to_string(), &c2.sha256),
        ]);
        let server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .expect("versions")
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![c2.der.clone()], c2.key.clone_key())
            .expect("server");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let dialer = transport(&net, &c1);
        let hub2 = net.members[1].clone();
        let tcp = TcpStream::connect(addr).await.expect("tcp connect");
        let (dialled, accepted) = tokio::join!(dialer.connect(&hub2, tcp), async {
            let (tcp, _) = l.accept().await.expect("accept");
            acceptor.accept(tcp).await
        });
        assert!(dialled.is_err(), "dialler must refuse TLS 1.2");
        assert!(accepted.is_err());
    }

    /// An IRC client's view of the server certificate: trusts any, but checks signatures.
    #[derive(Debug)]
    struct TrustAnyServer(WebPkiSupportedAlgorithms);

    impl ServerCertVerifier for TrustAnyServer {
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
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.supported_schemes()
        }
    }

    /// An IRC client connector speaking only `version`, presenting `identity` if given.
    fn irc_client(
        version: &'static rustls::SupportedProtocolVersion,
        identity: Option<&TestCert>,
    ) -> TlsConnector {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[version])
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TrustAnyServer(
                provider.signature_verification_algorithms,
            )));
        let config = match identity {
            Some(c) => builder
                .with_client_auth_cert(vec![c.der.clone()], c.key.clone_key())
                .expect("client cert"),
            None => builder.with_no_client_auth(),
        };
        TlsConnector::from(Arc::new(config))
    }

    type ServerTls = tokio_rustls::server::TlsStream<TcpStream>;
    type ClientTls = tokio_rustls::client::TlsStream<TcpStream>;

    /// One handshake of `connector` against `acceptor`; returns (client, server) results.
    async fn client_handshake(
        connector: &TlsConnector,
        acceptor: &TlsAcceptor,
    ) -> (io::Result<ClientTls>, io::Result<ServerTls>) {
        let (l, addr) = listener().await;
        let both = async {
            tokio::join!(
                async {
                    let tcp = TcpStream::connect(addr).await.expect("connect");
                    connector
                        .connect(ServerName::try_from("irc.testnet").expect("name"), tcp)
                        .await
                },
                async {
                    let (tcp, _) = l.accept().await.expect("accept");
                    acceptor.accept(tcp).await
                }
            )
        };
        tokio::time::timeout(WAIT, both)
            .await
            .expect("handshake hung")
    }

    fn irc_acceptor(c: &TestCert) -> TlsAcceptor {
        client_acceptor(vec![c.der.clone()], c.key.clone_key()).expect("acceptor")
    }

    #[tokio::test]
    async fn client_acceptor_speaks_tls12_and_tls13_without_client_cert() {
        let server_cert = cert("irc.testnet");
        let acceptor = irc_acceptor(&server_cert);
        for (version, expected) in [
            (&rustls::version::TLS12, rustls::ProtocolVersion::TLSv1_2),
            (&rustls::version::TLS13, rustls::ProtocolVersion::TLSv1_3),
        ] {
            let (client, server) = client_handshake(&irc_client(version, None), &acceptor).await;
            let mut client = client.expect("client handshake");
            let mut server = server.expect("server handshake");
            let conn = server.get_ref().1;
            assert_eq!(conn.protocol_version(), Some(expected));
            assert_eq!(peer_cert_sha256(conn.peer_certificates()), None);
            client.write_all(b"NICK a\r\n").await.expect("write");
            client.flush().await.expect("flush");
            let mut buf = [0u8; 8];
            server.read_exact(&mut buf).await.expect("read");
            assert_eq!(&buf, b"NICK a\r\n");
        }
    }

    #[tokio::test]
    async fn client_acceptor_exposes_client_cert_fingerprint() {
        let server_cert = cert("irc.testnet");
        let user = cert("alice");
        let acceptor = irc_acceptor(&server_cert);
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let (client, server) =
                client_handshake(&irc_client(version, Some(&user)), &acceptor).await;
            client.expect("client handshake");
            let server = server.expect("server handshake");
            let fp = peer_cert_sha256(server.get_ref().1.peer_certificates());
            assert_eq!(fp.as_deref(), Some(user.sha256.as_str()), "{version:?}");
        }
    }

    #[tokio::test]
    async fn client_cert_without_its_key_is_rejected() {
        let server_cert = cert("irc.testnet");
        let (victim, attacker) = (cert("alice"), cert("mallory"));
        let acceptor = irc_acceptor(&server_cert);
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let signer = provider
            .key_provider
            .load_private_key(attacker.key.clone_key())
            .expect("signer");
        // Presents alice's certificate but signs with mallory's key.
        let forged = Arc::new(SingleCertAndKey::from(CertifiedKey::new(
            vec![victim.der.clone()],
            signer,
        )));
        let config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TrustAnyServer(
                provider.signature_verification_algorithms,
            )))
            .with_client_cert_resolver(forged);
        let connector = TlsConnector::from(Arc::new(config));
        let (_, server) = client_handshake(&connector, &acceptor).await;
        assert!(server.is_err(), "forged client certificate accepted");
    }

    #[tokio::test]
    async fn tls12_client_reaches_client_acceptor_but_not_mesh() {
        let (c1, c2) = (cert("hub1"), cert("hub2"));
        let net = network(vec![
            member("hub1", 1, "unused:1", &c1.sha256),
            member("hub2", 2, "unused:2", &c2.sha256),
        ]);
        // The same TLS 1.2 client, presenting a pinned member certificate, against both
        // acceptors built from the same server certificate.
        let connector = irc_client(&rustls::version::TLS12, Some(&c1));
        let (client, server) = client_handshake(&connector, &irc_acceptor(&c2)).await;
        client.expect("client acceptor takes TLS 1.2");
        server.expect("client acceptor takes TLS 1.2");

        let mesh = transport(&net, &c2);
        let (client, server) = client_handshake(&connector, &mesh.acceptor).await;
        assert!(client.is_err(), "mesh acceptor negotiated TLS 1.2");
        assert!(server.is_err(), "mesh acceptor negotiated TLS 1.2");
    }

    #[test]
    fn mesh_versions_are_tls13_only() {
        assert_eq!(MESH_VERSIONS.len(), 1);
        assert_eq!(MESH_VERSIONS[0].version, rustls::ProtocolVersion::TLSv1_3);
    }

    /// Mesh links negotiate ChaCha20-Poly1305 only, in userspace and with kTLS alike.
    #[tokio::test]
    async fn mesh_pins_chacha20_poly1305() {
        let mut modes = vec![false];
        if ktls_available("mesh_pins_chacha20_poly1305 (kTLS part)") {
            modes.push(true);
        }
        for ktls in modes {
            let (c1, c2) = (cert("hub1"), cert("hub2"));
            let (l, addr) = listener().await;
            let net = network(vec![
                member("hub1", 1, "unused:1", &c1.sha256),
                member("hub2", 2, &addr.to_string(), &c2.sha256),
            ]);
            let t1 = transport(&net, &c1).with_ktls(ktls);
            let t2 = transport(&net, &c2).with_ktls(ktls);
            let hub2 = net.members[1].clone();
            let (dialled, accepted) = handshake(&t1, &t2, &hub2, &l).await;
            let (mut dialled, mut accepted) = (dialled.expect("dial"), accepted.expect("accept"));
            for side in [&dialled, &accepted] {
                let info = side.tls.as_ref().expect("tls info");
                assert_eq!(info.cipher_suite, "TLS13_CHACHA20_POLY1305_SHA256");
                assert_eq!(info.version, "TLSv1_3");
                let kind = side.stream.transport_kind();
                let want = if ktls {
                    TransportKind::KtlsTls13
                } else {
                    TransportKind::Rustls
                };
                assert_eq!(kind, want);
                assert_eq!(side.stream.ktls_secrets().is_some(), ktls);
            }
            assert_eq!(dialled.peer, "hub2");
            assert_eq!(accepted.peer, "hub1");
            for turn in 0..2 {
                let (from, to) = if turn == 0 {
                    (&mut dialled, &mut accepted)
                } else {
                    (&mut accepted, &mut dialled)
                };
                from.stream.write_all(b"ping").await.expect("write");
                from.stream.flush().await.expect("flush");
                let mut buf = [0u8; 4];
                to.stream.read_exact(&mut buf).await.expect("read");
                assert_eq!(&buf, b"ping");
            }
        }
    }

    fn caps(ktls: bool, rekey: bool) -> ircu3_platform::Caps {
        ircu3_platform::Caps {
            ktls,
            rekey,
            kernel: ircu3_platform::KernelVersion::parse(if rekey { "6.14.0" } else { "6.8.0" }),
            tls_module: ktls,
            detail: None,
        }
    }

    #[test]
    fn ktls_policy_refuses_unless_the_kernel_can_rekey() {
        use crate::config::UpgradeConfig;
        let up = |enabled, allow_old_kernel| UpgradeConfig {
            enabled,
            allow_old_kernel,
            ..UpgradeConfig::default()
        };
        assert_eq!(
            ktls_policy(&up(false, false), &caps(false, false)).expect("off"),
            KtlsPolicy::Off
        );
        assert_eq!(
            ktls_policy(&up(true, false), &caps(true, true)).expect("on"),
            KtlsPolicy::On
        );
        let e = ktls_policy(&up(true, true), &caps(false, false))
            .expect_err("no kTLS at all")
            .to_string();
        assert!(
            e.contains("modprobe tls or set upgrade.enabled=false"),
            "{e}"
        );
        let e = ktls_policy(&up(true, false), &caps(true, false))
            .expect_err("old kernel")
            .to_string();
        assert!(
            e.contains("hot reload needs Linux ≥ 6.14.0 (kTLS rekey) or set upgrade.enabled=false"),
            "{e}"
        );
        assert!(e.contains("allow_old_kernel"), "{e}");
        let KtlsPolicy::OnWithoutRekey(warning) =
            ktls_policy(&up(true, true), &caps(true, false)).expect("allowed")
        else {
            panic!("expected kTLS without rekey");
        };
        assert!(warning.contains("KeyUpdate"), "{warning}");
        assert!(KtlsPolicy::OnWithoutRekey(warning).ktls());
    }

    /// A hub whose mesh link and TLS clients run on kTLS is frozen and exported: the records say
    /// kTLS and carry the traffic secrets. Every connection then crosses a socketpair as a bare
    /// descriptor (as to the next process) and is rebuilt from the record's secrets; the adopted
    /// hub carries on with its clients and its peer.
    #[tokio::test]
    async fn ktls_connections_cross_a_handover_as_descriptors_and_secrets() {
        use std::os::fd::AsFd;

        use crate::handover::codec;
        use crate::handover::state::HandoverState;

        if !ktls_available("ktls_connections_cross_a_handover_as_descriptors_and_secrets") {
            return;
        }
        let (c1, c2, irc) = (cert("hub1"), cert("hub2"), cert("irc.testnet"));
        let ((l1, a1), (l2, a2)) = (listener().await, listener().await);
        let mut net = network(vec![
            member("hub1", 1, &a1.to_string(), &c1.sha256),
            member("hub2", 2, &a2.to_string(), &c2.sha256),
        ]);
        net.links = vec![LinkSpec {
            a: "hub1".into(),
            b: "hub2".into(),
        }];
        let cfg = |name: &str, id: u32| {
            let mut c = NodeConfig::with_defaults(name, ServerId(id), net.clone());
            c.heartbeat_interval_ms = 100;
            c.join_grace_ms = 200;
            c
        };
        let setup_of = |name: &str,
                        id: u32,
                        mesh: TcpListener,
                        c: &TestCert,
                        client: TcpListener,
                        tls: bool| {
            let mut setup = Setup::new(
                cfg(name, id),
                mesh,
                Arc::new(transport(&net, c).with_ktls(true)),
            );
            setup.ktls = true;
            setup.server.flood.client_throttle = false;
            setup.client_listeners =
                vec![ClientListener::new(client, tls.then(|| irc_acceptor(&irc)))];
            setup
        };
        let ((tl, ta), (pl, pa)) = (listener().await, listener().await);
        let r1 = Runtime::launch(setup_of("hub1", 1, l1, &c1, tl, true)).expect("hub1");
        let r2 = Runtime::launch(setup_of("hub2", 2, l2, &c2, pl, false)).expect("hub2");
        let h2 = r2.handle();
        until(&r1.handle(), "kTLS mesh link", |s| {
            s.links
                .iter()
                .any(|l| l.peer == ServerId(2) && l.established)
        })
        .await;
        // Channels exist once the highest rules version is active on both hubs.
        for h in [r1.handle(), h2.clone()] {
            until(&h, "rules active", |s| {
                s.state.rules_version == s.max_rules_version
            })
            .await;
        }
        let mut carol = tls_client(ta, &rustls::version::TLS13, None).await;
        let mut dave = tls_client(ta, &rustls::version::TLS12, None).await;
        let mut alice = TestClient::plain(pa).await;
        for (c, nick) in [
            (&mut carol, "carol"),
            (&mut dave, "dave"),
            (&mut alice, "alice"),
        ] {
            c.register(nick).await;
            c.send("JOIN #x").await;
            c.expect("366").await;
        }
        until(&h2, "everyone in #x", |s| {
            s.state
                .channels
                .get("#x")
                .is_some_and(|c| c.members.len() == 3)
        })
        .await;

        let frozen = r1
            .freeze(Duration::from_millis(500))
            .await
            .map_err(|(_, e)| e)
            .expect("freeze");
        let (state, handles) = frozen.export().await.expect("export");
        let state: HandoverState =
            codec::decode(&codec::encode(&state).expect("encode")).expect("decode");
        assert_eq!(state.links.len(), 1);
        let link = &state.links[0];
        assert_eq!(link.transport, TransportKind::KtlsTls13);
        let secrets = link.secrets.as_ref().expect("link secrets");
        assert_eq!(secrets.cipher_suite(), MESH_SUITE);
        let mut kinds: Vec<TransportKind> = state.clients.iter().map(|c| c.transport).collect();
        kinds.sort_by_key(|k| format!("{k:?}"));
        assert_eq!(kinds, [TransportKind::KtlsTls12, TransportKind::KtlsTls13]);
        assert!(state.clients.iter().all(|c| c.secrets.is_some()));

        // Each connection leaves as a descriptor and comes back with the record's secrets only.
        let secrets_of = |handle: usize| {
            let handle = u32::try_from(handle).expect("handle");
            state
                .links
                .iter()
                .find(|l| l.handle == handle)
                .and_then(|l| l.secrets.clone())
                .or_else(|| {
                    state
                        .clients
                        .iter()
                        .find(|c| c.handle == handle)
                        .and_then(|c| c.secrets.clone())
                })
                .expect("a record for every handle")
        };
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        let mut streams = Vec::new();
        for (i, stream) in handles.streams.into_iter().enumerate() {
            let ConnStream::Ktls(k) = stream else {
                panic!("handle {i} is not kTLS");
            };
            let (fd, handoff) = k.into_parts().expect("into_parts");
            assert!(handoff.buffered.is_empty());
            ircu3_platform::send_fds(&ours, &[fd.as_fd()]).expect("send");
            drop(fd);
            let fd = ircu3_platform::recv_fds(&theirs, 1)
                .expect("recv")
                .remove(0);
            let handoff = ircu3_platform::KtlsHandoff {
                secrets: secrets_of(i),
                buffered: Vec::new(),
                key_update_pending: false,
            };
            streams.push(ConnStream::Ktls(
                ircu3_platform::KtlsStream::from_parts(fd, handoff).expect("from_parts"),
            ));
        }
        let mut client_listeners = handles.client_listeners.into_iter();
        let setup = setup_of(
            "hub1",
            1,
            handles.mesh_listener,
            &c1,
            client_listeners.next().expect("client listener"),
            true,
        );
        let r1 = Runtime::adopt(setup, state, streams).expect("adopt");

        // Both clients and the mesh link carry on, both ways.
        carol.send("PRIVMSG #x :after the handover").await;
        for c in [&mut dave, &mut alice] {
            let line = c.expect("PRIVMSG").await;
            assert!(line.ends_with(":after the handover"), "{line}");
        }
        alice.send("PRIVMSG #x :from hub2").await;
        for c in [&mut carol, &mut dave] {
            let line = c.expect("PRIVMSG").await;
            assert!(line.ends_with(":from hub2"), "{line}");
        }
        r1.shutdown().await;
        r2.shutdown().await;
    }

    /// Gives a key file the owner-only mode the loaders require.
    fn private(path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        #[cfg(not(unix))]
        let _ = path;
    }

    #[test]
    fn load_client_acceptor_names_bad_paths() {
        let c = cert("irc.testnet");
        let dir = std::env::temp_dir().join(format!("ircd-client-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let (crt, key) = (dir.join("irc.crt"), dir.join("irc.key"));
        std::fs::write(&crt, &c.cert_pem).expect("write crt");
        std::fs::write(&key, &c.key_pem).expect("write key");
        private(&key);
        load_client_acceptor(&crt, &key).expect("loads");
        let err = load_client_acceptor(&dir.join("nope.crt"), &key)
            .err()
            .expect("missing cert");
        assert!(err.to_string().contains("nope.crt"), "{err}");
        let err = load_client_acceptor(&crt, &dir.join("nope.key"))
            .err()
            .expect("missing key");
        assert!(err.to_string().contains("nope.key"), "{err}");
        // A key that does not match the certificate.
        let other = dir.join("other.key");
        std::fs::write(&other, cert("x").key_pem).expect("write other key");
        private(&other);
        let err = load_client_acceptor(&crt, &other)
            .err()
            .expect("mismatched key");
        assert!(format!("{err:#}").contains("other.key"), "{err:#}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn set_network_adds_and_drops_pins() {
        let (c1, c2) = (cert("hub1"), cert("hub2"));
        let (l, addr) = listener().await;
        let hub1 = member("hub1", 1, &addr.to_string(), &c1.sha256);
        let hub2 = member("hub2", 2, "unused:2", &c2.sha256);
        let alone = network(vec![hub1.clone()]);
        let both = network(vec![hub1.clone(), hub2.clone()]);
        // hub1 does not know hub2 yet; hub2 knows both.
        let (t1, t2) = (transport(&alone, &c1), transport(&both, &c2));
        let (_, accepted) = handshake(&t2, &t1, &hub1, &l).await;
        assert!(accepted.is_err(), "hub2 is not pinned yet");

        t1.set_network(&both);
        let (dialled, accepted) = handshake(&t2, &t1, &hub1, &l).await;
        assert_eq!(accepted.expect("hub2 now pinned").peer, "hub2");
        assert_eq!(dialled.expect("dialled").peer, "hub1");

        t1.set_network(&alone);
        let (_, accepted) = handshake(&t2, &t1, &hub1, &l).await;
        assert!(accepted.is_err(), "hub2's pin was dropped");
    }

    #[test]
    fn lenient_pins_skip_bad_and_shared_fingerprints() {
        let (a, b) = (cert("hub1"), cert("hub3"));
        let net = network(vec![
            member("hub1", 1, "a:1", &a.sha256),
            member("hub2", 2, "a:2", "xyz"),
            member("hub3", 3, "a:3", &b.sha256),
            member("hub4", 4, "a:4", &b.sha256.to_uppercase()),
        ]);
        let pins = Pins::lenient(&net);
        assert!(pins.identify(&a.der).is_ok());
        // hub3 and hub4 share a pin: neither is trusted.
        assert!(pins.identify(&b.der).is_err());
        let names: Vec<&str> = pins.members.iter().map(|(n, _, _)| n.as_str()).collect();
        assert_eq!(names, ["hub1"]);
    }

    /// The pin is the SHA-256 of the certificate's SubjectPublicKeyInfo, as openssl prints it: the key rcgen
    /// generated, DER-encoded, not the certificate.
    #[test]
    fn key_pin_is_the_spki_hash() {
        let c = cert("hub1");
        let pin = cert_key_sha256(&c.der).expect("parses");
        assert_eq!(hex::encode(pin), c.key_sha256);
        assert_ne!(c.key_sha256, c.sha256);
        assert_eq!(
            peer_key_sha256(Some(std::slice::from_ref(&c.der))),
            Some(c.key_sha256)
        );
        assert!(cert_key_sha256(&CertificateDer::from(vec![1, 2, 3])).is_err());
    }

    /// `ircd pin` reads the first certificate of a PEM file and gives both pins; a file without one is an error naming
    /// it. Where openssl is installed, the documented pipelines print the same pins.
    #[test]
    fn pem_pins_match_openssl() {
        let c = cert("hub1");
        let dir = std::env::temp_dir().join(format!("ircd-pin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let (crt, empty) = (dir.join("hub1.crt"), dir.join("empty.crt"));
        std::fs::write(&crt, &c.cert_pem).expect("write");
        std::fs::write(&empty, "").expect("write");
        assert_eq!(
            pem_pins(&crt).expect("pins"),
            (c.sha256.clone(), c.key_sha256.clone())
        );
        let e = pem_pins(&empty).expect_err("no certificate");
        assert!(e.to_string().contains("empty.crt"), "{e}");
        let path = crt.display();
        for (pipeline, want) in [
            (
                format!("openssl x509 -in {path} -outform der | openssl dgst -sha256 -r"),
                &c.sha256,
            ),
            (
                format!(
                    "openssl x509 -in {path} -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -r"
                ),
                &c.key_sha256,
            ),
        ] {
            if let Ok(out) = std::process::Command::new("sh")
                .args(["-c", &pipeline])
                .output()
                && out.status.success()
            {
                let printed = String::from_utf8_lossy(&out.stdout);
                assert_eq!(printed.split_whitespace().next(), Some(want.as_str()));
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A renewed certificate (a new serial and subject, the same key) is accepted under the old key pin in both
    /// directions; no config change is needed. A certificate pin does not match the renewal.
    #[tokio::test]
    async fn renewed_certificate_with_the_same_key_accepted() {
        let k1 = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("keygen");
        let k2 = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("keygen");
        let (c1, c2) = (
            cert_with_key("hub1", &k1, ""),
            cert_with_key("hub2", &k2, ""),
        );
        let (l, addr) = listener().await;
        let net = network(vec![
            key_member("hub1", 1, "unused:1", &[&c1.key_sha256]),
            key_member("hub2", 2, &addr.to_string(), &[&c2.key_sha256]),
        ]);
        let (r1, r2) = (
            cert_with_key("hub1", &k1, "renewed"),
            cert_with_key("hub2", &k2, "renewed"),
        );
        assert_ne!(r1.der, c1.der, "a different certificate");
        assert_eq!(r1.key_sha256, c1.key_sha256, "the same key");
        let (dialled, accepted) = handshake(
            &transport(&net, &r1),
            &transport(&net, &r2),
            &net.members[1],
            &l,
        )
        .await;
        assert_eq!(dialled.expect("renewed hub2 accepted").peer, "hub2");
        assert_eq!(accepted.expect("renewed hub1 accepted").peer, "hub1");
        let by_cert =
            Pins::new(&network(vec![member("hub1", 1, "a:1", &c1.sha256)])).expect("pins");
        assert!(
            by_cert.identify(&r1.der).is_err(),
            "a certificate pin names one certificate"
        );
    }

    /// A certificate with a new key is refused until its pin is added; listing both pins accepts either key, and
    /// dropping the old pin refuses the old key.
    #[tokio::test]
    async fn new_key_refused_until_pinned_and_two_pins_accept_both() {
        let (c1, old, new) = (cert("hub1"), cert("hub2"), cert("hub2"));
        let (l, addr) = listener().await;
        // Both members at the one listener: each side takes a turn accepting.
        let pins = |keys: &[&str]| {
            network(vec![
                member("hub1", 1, &addr.to_string(), &c1.sha256),
                key_member("hub2", 2, &addr.to_string(), keys),
            ])
        };
        let run = |net: NetworkConfig, hub2: &TestCert| {
            let (t1, t2) = (transport(&net, &c1), transport(&net, hub2));
            (t1, t2, net)
        };

        let (t1, t2, net) = run(pins(&[old.key_sha256.as_str()]), &new);
        let (dialled, accepted) = handshake(&t1, &t2, &net.members[1], &l).await;
        assert!(dialled.is_err(), "dialler refuses the unpinned new key");
        assert!(accepted.is_err(), "the handshake fails on both ends");
        let (_, accepted) = handshake(&t2, &t1, &net.members[0], &l).await;
        assert!(accepted.is_err(), "acceptor refuses the unpinned new key");

        let both = pins(&[old.key_sha256.as_str(), new.key_sha256.as_str()]);
        for hub2 in [&old, &new] {
            let (t1, t2, net) = run(both.clone(), hub2);
            let (dialled, accepted) = handshake(&t1, &t2, &net.members[1], &l).await;
            assert_eq!(dialled.expect("dialler accepts either key").peer, "hub2");
            assert_eq!(accepted.expect("accepted").peer, "hub1");
            let (_, accepted) = handshake(&t2, &t1, &net.members[0], &l).await;
            assert_eq!(accepted.expect("acceptor accepts either key").peer, "hub2");
        }

        let (t1, t2, net) = run(pins(&[new.key_sha256.as_str()]), &old);
        let (dialled, _) = handshake(&t1, &t2, &net.members[1], &l).await;
        assert!(
            dialled.is_err(),
            "the old key is refused once its pin is dropped"
        );
    }

    /// A member with both kinds of pins is matched by either: one certificate by its certificate pin, another by its
    /// key pin; a certificate matching neither is refused.
    #[test]
    fn a_member_with_both_kinds_is_matched_by_either() {
        let (by_cert, by_key, neither) = (cert("hub1"), cert("hub1"), cert("hub1"));
        let mut hub1 = member("hub1", 1, "a:1", &by_cert.sha256);
        hub1.key_sha256 = vec![by_key.key_sha256.clone()];
        let pins = Pins::new(&network(vec![hub1])).expect("pins");
        assert_eq!(pins.identify(&by_cert.der), Ok("hub1"));
        assert_eq!(pins.identify(&by_key.der), Ok("hub1"));
        assert!(pins.identify(&neither.der).is_err());
    }

    /// Pins of a later config: a malformed one is dropped and the member's other pins, of either kind, stay.
    #[test]
    fn lenient_pins_keep_a_members_good_pins() {
        let (a, b) = (cert("hub1"), cert("hub1"));
        let mut hub1 = member("hub1", 1, "a:1", "xyz");
        hub1.cert_sha256.push(a.sha256.clone());
        hub1.key_sha256 = vec!["xyz".into(), b.key_sha256.clone()];
        let pins = Pins::lenient(&network(vec![hub1]));
        assert_eq!(pins.identify(&a.der), Ok("hub1"));
        assert_eq!(pins.identify(&b.der), Ok("hub1"));
    }

    #[test]
    fn member_without_a_pin_is_a_config_error() {
        let hub1 = key_member("hub1", 1, "a:1", &[]);
        let err = Pins::new(&network(vec![hub1])).expect_err("rejected");
        assert!(err.to_string().contains("hub1"), "{err}");
    }

    #[test]
    fn bad_pin_is_a_config_error() {
        let net = network(vec![member("hub1", 1, "a:1", "xyz")]);
        let err = Pins::new(&net).expect_err("rejected");
        assert!(err.to_string().contains("hub1"), "{err}");
    }

    #[test]
    fn shared_pin_is_a_config_error() {
        // One certificate pinned for two members would let either impersonate the other
        // wherever its SAN allows; refuse it outright (pins compare case-insensitively).
        let c = cert("hub1");
        let net = network(vec![
            member("hub1", 1, "a:1", &c.sha256),
            member("hub2", 2, "a:2", &c.sha256.to_uppercase()),
        ]);
        let err = Pins::new(&net).expect_err("rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("cert_sha256") && msg.contains("hub1") && msg.contains("hub2"),
            "{msg}"
        );
    }

    #[test]
    fn load_reads_pem_files_and_names_missing_paths() {
        let c1 = cert("hub1");
        let dir = std::env::temp_dir().join(format!("ircd-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let (crt, key) = (dir.join("hub1.crt"), dir.join("hub1.key"));
        std::fs::write(&crt, &c1.cert_pem).expect("write crt");
        std::fs::write(&key, &c1.key_pem).expect("write key");
        let net = network(vec![member("hub1", 1, "a:1", &c1.sha256)]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let chmod = |p: &Path, mode| {
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).expect("chmod")
            };
            // A key readable by group or others is refused, naming the file and the fix.
            for mode in [0o644, 0o640, 0o604, 0o660] {
                chmod(&key, mode);
                let err = TlsTransport::load(&net, &crt, &key)
                    .err()
                    .expect("loose key refused");
                let msg = err.to_string();
                assert!(
                    msg.contains("hub1.key") && msg.contains("chmod 600"),
                    "{mode:o}: {msg}"
                );
            }
            // The same for the client listener's key and a joining server's key (bootstrap).
            chmod(&key, 0o640);
            let err = load_client_acceptor(&crt, &key)
                .err()
                .expect("loose client key refused");
            assert!(err.to_string().contains("chmod 600"), "{err}");
            let plan = crate::config::SeedPlan {
                server_name: "hub1".into(),
                server_id: ServerId(1),
                admin_key: [0; 32],
                cert: crt.clone(),
                key: key.clone(),
                cache: dir.join("cache.json"),
                seeds: Vec::new(),
            };
            let err = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(async {
                    tokio::time::timeout(Duration::from_secs(2), crate::bootstrap::run(&plan)).await
                })
                .expect("refused at once, not retried")
                .expect_err("loose bootstrap key refused");
            assert!(err.to_string().contains("chmod 600"), "{err}");
            chmod(&key, 0o400);
            TlsTransport::load(&net, &crt, &key).expect("0400 loads");
            load_client_acceptor(&crt, &key).expect("0400 client key loads");
            chmod(&key, 0o600);
            // The certificate file is used as a key below: give it a private mode too.
            chmod(&crt, 0o600);
        }
        TlsTransport::load(&net, &crt, &key).expect("loads");

        let missing = dir.join("nope.crt");
        let err = TlsTransport::load(&net, &missing, &key)
            .err()
            .expect("missing cert");
        assert!(err.to_string().contains("nope.crt"), "{err}");
        let err = TlsTransport::load(&net, &crt, &dir.join("nope.key"))
            .err()
            .expect("missing key");
        assert!(err.to_string().contains("nope.key"), "{err}");
        // A certificate file given as the key.
        let err = TlsTransport::load(&net, &crt, &crt)
            .err()
            .expect("not a key");
        assert!(err.to_string().contains("hub1.crt"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn two_runtimes_exchange_a_probe_over_tls() {
        let (c1, c2) = (cert("hub1"), cert("hub2"));
        let ((l1, a1), (l2, a2)) = (listener().await, listener().await);
        let mut net = network(vec![
            member("hub1", 1, &a1.to_string(), &c1.sha256),
            member("hub2", 2, &a2.to_string(), &c2.sha256),
        ]);
        net.links = vec![LinkSpec {
            a: "hub1".into(),
            b: "hub2".into(),
        }];
        let cfg = |name: &str, id: u32| {
            let mut c = NodeConfig::with_defaults(name, ServerId(id), net.clone());
            c.heartbeat_interval_ms = 100;
            c.join_grace_ms = 200;
            c
        };
        let r2 = Runtime::start(cfg("hub2", 2), l2, Arc::new(transport(&net, &c2))).expect("r2");
        let r1 = Runtime::start(cfg("hub1", 1), l1, Arc::new(transport(&net, &c1))).expect("r1");
        let (h1, h2) = (r1.handle(), r2.handle());
        let deadline = tokio::time::Instant::now() + WAIT;
        let origin = loop {
            let linked = h2
                .snapshot()
                .await
                .expect("snap")
                .links
                .iter()
                .any(|l| l.peer == ServerId(1) && l.established);
            if linked {
                match h1
                    .inject(InjectOp::Probe { value: 9 })
                    .await
                    .expect("inject")
                {
                    InjectOutcome::Confirmed { origin, .. }
                    | InjectOutcome::ConfirmTimeout { origin, .. } => break origin,
                    InjectOutcome::Refused { .. } => {}
                }
            }
            assert!(tokio::time::Instant::now() < deadline, "no TLS link");
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        loop {
            if h2
                .snapshot()
                .await
                .expect("snap")
                .state
                .probes
                .contains(&(origin, 9))
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "probe not delivered"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        r1.shutdown().await;
        r2.shutdown().await;
    }

    /// The `ircu3::s2s` trace lines logged while it is alive (messages only, in order).
    #[cfg(feature = "test-control")]
    #[derive(Clone, Default)]
    struct TraceLog(Arc<std::sync::Mutex<Vec<u8>>>);

    #[cfg(feature = "test-control")]
    impl io::Write for TraceLog {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[cfg(feature = "test-control")]
    impl TraceLog {
        /// Installs a subscriber writing trace lines here for the current thread.
        fn install(&self) -> tracing::subscriber::DefaultGuard {
            use tracing_subscriber::Layer;
            use tracing_subscriber::filter::{LevelFilter, Targets};
            use tracing_subscriber::layer::SubscriberExt;

            let writer = self.clone();
            let subscriber = tracing_subscriber::registry().with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(move || writer.clone())
                    .with_filter(
                        Targets::new().with_target(crate::trace::TARGET, LevelFilter::TRACE),
                    ),
            );
            tracing::subscriber::set_default(subscriber)
        }

        fn lines(&self) -> Vec<String> {
            let marker = format!("{}: ", crate::trace::TARGET);
            String::from_utf8_lossy(&self.0.lock().expect("lock"))
                .lines()
                .filter_map(|l| l.split_once(&marker).map(|(_, m)| m.to_string()))
                .collect()
        }

        /// Index of the first line at or after `from` starting with `prefix`.
        fn find(&self, prefix: &str, from: usize) -> Option<usize> {
            self.lines()
                .iter()
                .skip(from)
                .position(|l| l.starts_with(prefix))
                .map(|i| i + from)
        }

        /// Waits until a line at or after `from` starts with `prefix`; returns its index.
        async fn wait_for(&self, prefix: &str, from: usize) -> usize {
            let deadline = tokio::time::Instant::now() + WAIT;
            loop {
                if let Some(i) = self.find(prefix, from) {
                    return i;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "no {prefix:?} after line {from}:\n{}",
                    self.lines().join("\n")
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        /// The JSON content of line `i`, whose message starts with `prefix`.
        fn content(&self, i: usize, prefix: &str) -> serde_json::Value {
            let line = &self.lines()[i];
            let body = line.strip_prefix(prefix).expect("prefix");
            serde_json::from_str(body.trim()).expect("JSON content")
        }
    }

    #[cfg(feature = "test-control")]
    #[tokio::test]
    async fn tls_link_lifecycle_is_traced_and_a_dropped_link_handshakes_again() {
        use crate::runtime::Setup;
        use crate::trace::TraceSettings;

        let log = TraceLog::default();
        // The test runtime is single-threaded: every task logs to this subscriber.
        let _guard = log.install();

        let (c1, c2) = (cert("hub1"), cert("hub2"));
        let ((l1, a1), (l2, a2)) = (listener().await, listener().await);
        let mut net = network(vec![
            member("hub1", 1, &a1.to_string(), &c1.sha256),
            member("hub2", 2, &a2.to_string(), &c2.sha256),
        ]);
        net.links = vec![LinkSpec {
            a: "hub1".into(),
            b: "hub2".into(),
        }];
        let launch = |name: &str, id: u32, l: TcpListener, c: &TestCert| {
            let mut cfg = NodeConfig::with_defaults(name, ServerId(id), net.clone());
            cfg.heartbeat_interval_ms = 100;
            cfg.join_grace_ms = 200;
            let mut setup = Setup::new(cfg, l, Arc::new(transport(&net, c)));
            setup.trace = TraceSettings {
                frames: true,
                full: false,
            };
            Runtime::launch(setup).expect("launch")
        };
        let r2 = launch("hub2", 2, l2, &c2);
        let r1 = launch("hub1", 1, l1, &c1);

        // hub1 dials: connect, TLS, link up, then the Hello exchange.
        let connect = log.wait_for("hub1 • hub2 link=- Connect ", 0).await;
        let v = log.content(connect, "hub1 • hub2 link=- Connect");
        assert_eq!(v["dir"], "dial");
        assert_eq!(v["remote"], a2.to_string());
        assert_eq!(v["address"], a2.to_string());
        assert!(v["local"].is_string(), "{v}");
        let tls = log
            .wait_for("hub1 • hub2 link=- TlsHandshake ", connect)
            .await;
        let v = log.content(tls, "hub1 • hub2 link=- TlsHandshake");
        assert_eq!(v["version"], "TLSv1_3");
        assert!(
            v["cipher_suite"]
                .as_str()
                .is_some_and(|s| s.starts_with("TLS13_")),
            "{v}"
        );
        assert_eq!(v["peer_key_sha256"], c2.key_sha256);
        assert_eq!(v["pinned_member"], "hub2");
        assert_eq!(v["pin_matched"], true);
        assert!(v["ms"].as_f64().is_some(), "{v}");
        let up = log.wait_for("hub1 • hub2 link=1 LinkUp ", tls).await;
        let hello_out = log.wait_for("hub1 → hub2 link=1 Hello ", up).await;
        log.wait_for("hub1 ← hub2 link=1 Hello ", hello_out).await;

        // hub2 accepts: the peer is unknown until the handshake names it.
        let connect = log.wait_for("hub2 • ? link=- Connect ", 0).await;
        assert_eq!(
            log.content(connect, "hub2 • ? link=- Connect")["dir"],
            "accept"
        );
        let tls = log
            .wait_for("hub2 • hub1 link=- TlsHandshake ", connect)
            .await;
        let v = log.content(tls, "hub2 • hub1 link=- TlsHandshake");
        assert_eq!(v["peer_key_sha256"], c1.key_sha256);
        assert_eq!(v["dir"], "accept");
        let up = log.wait_for("hub2 • hub1 link=1 LinkUp ", tls).await;
        let hello_out = log.wait_for("hub2 → hub1 link=1 Hello ", up).await;
        log.wait_for("hub2 ← hub1 link=1 Hello ", hello_out).await;

        // Dropping the link: LinkDown on both sides, then hub1 dials a fresh handshake.
        let mark = log.lines().len();
        let dropped = r1
            .handle()
            .drop_links(Some("hub2".into()))
            .await
            .expect("drop");
        assert_eq!(
            dropped,
            [crate::runtime::DroppedLink {
                link: 1,
                peer: "hub2".into()
            }]
        );
        let down = log.wait_for("hub1 • hub2 link=1 LinkDown ", mark).await;
        let v = log.content(down, "hub1 • hub2 link=1 LinkDown");
        assert_eq!(v["reason"], crate::runtime::REASON_DROPPED);
        assert!(v["up_ms"].as_f64().is_some(), "{v}");
        log.wait_for("hub2 • hub1 link=1 LinkDown ", mark).await;
        let connect = log.wait_for("hub1 • hub2 link=- Connect ", down).await;
        let tls = log
            .wait_for("hub1 • hub2 link=- TlsHandshake ", connect)
            .await;
        let up = log.wait_for("hub1 • hub2 link=2 LinkUp ", tls).await;
        log.wait_for("hub1 → hub2 link=2 Hello ", up).await;
        log.wait_for("hub2 • hub1 link=2 LinkUp ", mark).await;

        r1.shutdown().await;
        r2.shutdown().await;
        // Shutdown takes the links down too.
        log.wait_for("hub1 • hub2 link=2 LinkDown ", up).await;
    }

    #[cfg(feature = "test-control")]
    #[tokio::test]
    async fn failed_pin_check_is_traced() {
        use crate::runtime::Setup;
        use crate::trace::TraceSettings;

        let log = TraceLog::default();
        let _guard = log.install();
        // hub1 presents a certificate that is not pinned.
        let (c1, c2, stranger) = (cert("hub1"), cert("hub2"), cert("hub1"));
        let (l2, a2) = listener().await;
        let mut net = network(vec![
            member("hub1", 1, "unused:1", &c1.sha256),
            member("hub2", 2, &a2.to_string(), &c2.sha256),
        ]);
        net.links = vec![LinkSpec {
            a: "hub1".into(),
            b: "hub2".into(),
        }];
        let mut cfg = NodeConfig::with_defaults("hub2", ServerId(2), net.clone());
        cfg.join_grace_ms = 200;
        let mut setup = Setup::new(cfg, l2, Arc::new(transport(&net, &c2)));
        setup.trace = TraceSettings {
            frames: true,
            full: false,
        };
        let r2 = Runtime::launch(setup).expect("launch");
        let tcp = TcpStream::connect(a2).await.expect("connect");
        let hub2 = net.members[1].clone();
        let _ = tokio::time::timeout(WAIT, transport(&net, &stranger).connect(&hub2, tcp)).await;
        let failed = log.wait_for("hub2 • ? link=- HandshakeFailed ", 0).await;
        let v = log.content(failed, "hub2 • ? link=- HandshakeFailed");
        assert_eq!(v["stage"], "handshake");
        assert!(
            v["error"]
                .as_str()
                .is_some_and(|e| e.contains("certificate")),
            "{v}"
        );
        assert!(log.find("hub2 • hub1", 0).is_none(), "{:?}", log.lines());
        r2.shutdown().await;
    }

    // ---- IRC clients over the runtime's client acceptor ----

    use crate::policy::fake::{FakeAccount, policy_auth};
    use crate::runtime::test_client::{TestClient, command};
    use crate::runtime::{ClientListener, RuntimeHandle, Setup};

    /// Polls `check` against snapshots of `h` until it holds or `WAIT` elapses.
    async fn until(
        h: &RuntimeHandle,
        what: &str,
        check: impl Fn(&ircu3_node::io::NodeSnapshot) -> bool,
    ) {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let snap = h.snapshot().await.expect("snapshot");
            if check(&snap) {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {what}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn has_nick(snap: &ircu3_node::io::NodeSnapshot, nick: &str) -> bool {
        snap.state.users.values().any(|u| u.nick == nick)
    }

    /// A TLS IRC client to `addr` speaking `version`, presenting `identity` if given.
    async fn tls_client(
        addr: SocketAddr,
        version: &'static rustls::SupportedProtocolVersion,
        identity: Option<&TestCert>,
    ) -> TestClient {
        try_tls_client(addr, version, identity)
            .await
            .expect("client handshake")
    }

    /// [`tls_client`], giving back a failed connect or handshake.
    async fn try_tls_client(
        addr: SocketAddr,
        version: &'static rustls::SupportedProtocolVersion,
        identity: Option<&TestCert>,
    ) -> std::io::Result<TestClient> {
        let tcp = TcpStream::connect(addr).await?;
        let tls = irc_client(version, identity)
            .connect(ServerName::try_from("irc.testnet").expect("name"), tcp)
            .await?;
        Ok(TestClient::new(Box::new(tls)))
    }

    /// kTLS works here; otherwise the test is skipped with a message (a failure with
    /// `IRCU3_REQUIRE_KTLS=1` on Linux).
    fn ktls_available(test: &str) -> bool {
        let caps = ircu3_platform::probe();
        if caps.ktls {
            return true;
        }
        if cfg!(target_os = "linux") && std::env::var("IRCU3_REQUIRE_KTLS").as_deref() == Ok("1") {
            panic!(
                "{test}: kTLS required (IRCU3_REQUIRE_KTLS=1) but unavailable: {}",
                caps.summary()
            );
        }
        eprintln!("SKIP {test}: kTLS unavailable: {}", caps.summary());
        false
    }

    #[tokio::test]
    async fn tls_linked_runtimes_host_tls_and_plaintext_clients() {
        linked_runtimes_host_tls_and_plaintext_clients(false).await;
    }

    /// The same with every TLS connection (mesh and clients) handed to the kernel.
    #[tokio::test]
    async fn ktls_linked_runtimes_host_tls_and_plaintext_clients() {
        if !ktls_available("ktls_linked_runtimes_host_tls_and_plaintext_clients") {
            return;
        }
        let before = ircu3_platform::stats().installed;
        linked_runtimes_host_tls_and_plaintext_clients(true).await;
        // Both ends of the mesh link, bob and carol.
        assert!(ircu3_platform::stats().installed >= before + 4);
    }

    async fn linked_runtimes_host_tls_and_plaintext_clients(ktls: bool) {
        let (c1, c2, irc) = (cert("hub1"), cert("hub2"), cert("irc.testnet"));
        let user = cert("bob");
        let ((l1, a1), (l2, a2)) = (listener().await, listener().await);
        let mut net = network(vec![
            member("hub1", 1, &a1.to_string(), &c1.sha256),
            member("hub2", 2, &a2.to_string(), &c2.sha256),
        ]);
        net.links = vec![LinkSpec {
            a: "hub1".into(),
            b: "hub2".into(),
        }];
        let mut runtimes = Vec::new();
        // Per runtime: (TLS client address, plaintext client address).
        let mut addrs = Vec::new();
        for (name, id, l, c) in [("hub1", 1, l1, &c1), ("hub2", 2, l2, &c2)] {
            let mut cfg = NodeConfig::with_defaults(name, ServerId(id), net.clone());
            cfg.heartbeat_interval_ms = 100;
            cfg.join_grace_ms = 200;
            let mut setup = Setup::new(cfg, l, Arc::new(transport(&net, c).with_ktls(ktls)));
            setup.ktls = ktls;
            let ((tl, ta), (pl, pa)) = (listener().await, listener().await);
            setup.client_listeners = vec![
                ClientListener::new(tl, Some(irc_acceptor(&irc))),
                ClientListener::new(pl, None),
            ];
            setup.server.sasl_external = true;
            setup.auth = policy_auth(vec![
                FakeAccount::new("bob", "unused").with_cert(&user.sha256),
            ])
            .await;
            runtimes.push(Runtime::launch(setup).expect("launch"));
            addrs.push((ta, pa));
        }
        let (h1, h2) = (runtimes[0].handle(), runtimes[1].handle());
        until(&h1, "TLS mesh link", |s| {
            s.links
                .iter()
                .any(|l| l.peer == ServerId(2) && l.established)
        })
        .await;

        // A plaintext client on hub1, a TLS 1.3 client with a certificate on hub2 (SASL
        // EXTERNAL), and a TLS 1.2 client without one on hub1.
        let mut alice = TestClient::plain(addrs[0].1).await;
        assert!(
            alice
                .register("alice")
                .await
                .starts_with(":hub1.testnet 001")
        );
        let mut bob = tls_client(addrs[1].0, &rustls::version::TLS13, Some(&user)).await;
        bob.send("CAP LS 302").await;
        let ls = bob.expect("CAP").await;
        assert!(ls.contains("sasl=PLAIN,EXTERNAL"), "{ls}");
        bob.send("CAP REQ :sasl").await;
        bob.expect("CAP").await;
        bob.send("AUTHENTICATE EXTERNAL").await;
        bob.expect("AUTHENTICATE").await;
        bob.send("AUTHENTICATE +").await;
        let done = loop {
            let line = bob.line().await.expect("open");
            if matches!(command(&line), "903" | "904") {
                break line;
            }
        };
        assert_eq!(command(&done), "903", "{done}");
        bob.send("CAP END").await;
        assert!(bob.register("bob").await.starts_with(":hub2.testnet 001"));
        // WHO flags a local TLS client with `z`.
        bob.send("WHO bob").await;
        let who = bob.expect("352").await;
        let flags = who.split(' ').nth(8).unwrap_or_default();
        assert!(flags.contains('z'), "{who}");
        let mut carol = tls_client(addrs[0].0, &rustls::version::TLS12, None).await;
        assert!(
            carol
                .register("carol")
                .await
                .starts_with(":hub1.testnet 001")
        );

        let tls_of = |cs: &[ircu3_irc::server::ClientInfo], nick: &str| {
            cs.iter()
                .find(|c| c.nick.as_deref() == Some(nick))
                .map(|c| (c.tls, c.account.clone()))
        };
        let c1s = h1.clients().await.expect("clients");
        assert_eq!(tls_of(&c1s, "alice"), Some((false, None)));
        assert_eq!(tls_of(&c1s, "carol"), Some((true, None)));
        let c2s = h2.clients().await.expect("clients");
        assert_eq!(tls_of(&c2s, "bob"), Some((true, Some("bob".into()))));

        for nick in ["alice", "bob", "carol"] {
            until(&h1, nick, |s| has_nick(s, nick)).await;
            until(&h2, nick, |s| has_nick(s, nick)).await;
        }
        // A TLS client leaving quits its session on the other server too.
        drop(carol);
        until(&h2, "carol quit at hub2", |s| !has_nick(s, "carol")).await;
        alice.send("QUIT").await;
        alice.closed().await;
        until(&h2, "alice quit at hub2", |s| !has_nick(s, "alice")).await;
        for r in runtimes {
            r.shutdown().await;
        }
        // Shutdown said goodbye to the TLS client.
        let rest = bob.closed().await;
        assert!(
            rest.last().is_some_and(|l| l.starts_with("ERROR ")),
            "{rest:?}"
        );
    }

    #[tokio::test]
    async fn failed_client_handshake_does_not_register_a_client() {
        let irc = cert("irc.testnet");
        let c1 = cert("hub1");
        let (l1, a1) = listener().await;
        let net = network(vec![member("hub1", 1, &a1.to_string(), &c1.sha256)]);
        let cfg = NodeConfig::with_defaults("hub1", ServerId(1), net.clone());
        let mut setup = Setup::new(cfg, l1, Arc::new(transport(&net, &c1)));
        let (tl, ta) = listener().await;
        setup.client_listeners = vec![ClientListener::new(tl, Some(irc_acceptor(&irc)))];
        let r = Runtime::launch(setup).expect("launch");
        // Plaintext IRC on the TLS port is not a TLS handshake.
        let mut raw = TcpStream::connect(ta).await.expect("connect");
        raw.write_all(b"NICK x\r\nUSER x 0 * :x\r\n")
            .await
            .expect("write");
        let mut sink = Vec::new();
        let read = tokio::time::timeout(WAIT, raw.read_to_end(&mut sink)).await;
        assert!(read.is_ok(), "connection was not closed");
        assert!(
            !String::from_utf8_lossy(&sink).contains(" 001 "),
            "registered over plaintext"
        );
        assert!(r.handle().clients().await.expect("clients").is_empty());
        r.shutdown().await;
    }

    /// A runtime with one TLS client listener under `limits` (and `server` adjusting the server config); its address.
    async fn tls_listener_runtime(
        limits: crate::runtime::ClientLimits,
        server: impl FnOnce(&mut ircu3_irc::config::ServerConfig),
    ) -> (Runtime, SocketAddr) {
        let irc = cert("irc.testnet");
        let c1 = cert("hub1");
        let (l1, a1) = listener().await;
        let net = network(vec![member("hub1", 1, &a1.to_string(), &c1.sha256)]);
        let cfg = NodeConfig::with_defaults("hub1", ServerId(1), net.clone());
        let mut setup = Setup::new(cfg, l1, Arc::new(transport(&net, &c1)));
        let (tl, ta) = listener().await;
        setup.client_listeners = vec![ClientListener::new(tl, Some(irc_acceptor(&irc)))];
        setup.client_limits = limits;
        server(&mut setup.server);
        (Runtime::launch(setup).expect("launch"), ta)
    }

    /// A runtime with one TLS client listener of `options` (kTLS with `ktls`), offering SASL EXTERNAL to `user`'s
    /// certificate as account `bob`; its address.
    async fn tls_port_runtime(
        options: crate::config::ListenerOptions,
        user: &TestCert,
        ktls: bool,
    ) -> (Runtime, SocketAddr) {
        let irc = cert("irc.testnet");
        let c1 = cert("hub1");
        let (l1, a1) = listener().await;
        let net = network(vec![member("hub1", 1, &a1.to_string(), &c1.sha256)]);
        let cfg = NodeConfig::with_defaults("hub1", ServerId(1), net.clone());
        let mut setup = Setup::new(cfg, l1, Arc::new(transport(&net, &c1).with_ktls(ktls)));
        setup.ktls = ktls;
        let (tl, ta) = listener().await;
        let mut l = ClientListener::new(tl, Some(irc_acceptor(&irc)));
        l.options = options;
        setup.client_listeners = vec![l];
        setup.server.sasl_external = true;
        setup.server.flood.client_throttle = false;
        setup.auth = policy_auth(vec![
            FakeAccount::new("bob", "unused").with_cert(&user.sha256),
        ])
        .await;
        (Runtime::launch(setup).expect("launch"), ta)
    }

    /// TLS over `tcp` (already connected, maybe after a PROXY header) presenting `user`'s certificate.
    async fn tls_over(
        tcp: TcpStream,
        user: &TestCert,
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        irc_client(&rustls::version::TLS13, Some(user))
            .connect(ServerName::try_from("irc.testnet").expect("name"), tcp)
            .await
            .expect("client handshake")
    }

    /// SASL EXTERNAL over a WebSocket client: the final numeric (`903` or `904`).
    async fn ws_sasl_external(c: &mut crate::runtime::test_client::WsClient) -> String {
        c.send("CAP LS 302").await;
        c.expect("CAP").await;
        c.send("CAP REQ :sasl").await;
        c.expect("CAP").await;
        c.send("AUTHENTICATE EXTERNAL").await;
        loop {
            let line = c.line().await.expect("open during SASL");
            match command(&line) {
                "AUTHENTICATE" => c.send("AUTHENTICATE +").await,
                "903" | "904" => return line,
                _ => {}
            }
        }
    }

    #[tokio::test]
    async fn wss_clients_register_over_tls() {
        wss_clients_register_over_tls_with(false).await;
    }

    /// The same with the connection handed to the kernel at the end of its handshake.
    #[tokio::test]
    async fn wss_clients_register_over_ktls() {
        if !ktls_available("wss_clients_register_over_ktls") {
            return;
        }
        wss_clients_register_over_tls_with(true).await;
    }

    async fn wss_clients_register_over_tls_with(ktls: bool) {
        use crate::runtime::test_client::WsClient;
        let user = cert("bob");
        let options = crate::config::ListenerOptions {
            websocket: true,
            ..Default::default()
        };
        let (r, ta) = tls_port_runtime(options, &user, ktls).await;
        let tls = tls_over(TcpStream::connect(ta).await.expect("connect"), &user).await;
        let (mut c, head) =
            WsClient::upgrade(Box::new(tls), "Sec-WebSocket-Protocol: text.ircv3.net\r\n")
                .await
                .expect("upgrade");
        assert!(head.contains("text.ircv3.net"), "{head}");
        let done = ws_sasl_external(&mut c).await;
        assert!(
            done.contains(" 903 "),
            "the certificate is the user's: {done}"
        );
        c.send("CAP END").await;
        c.register("bob").await;
        let clients = r.handle().clients().await.expect("clients");
        assert!(
            clients[0].tls && clients[0].account.as_deref() == Some("bob"),
            "{clients:?}"
        );
        r.shutdown().await;
    }

    #[tokio::test]
    async fn wss_behind_cloudflare_drops_the_edges_certificate() {
        use crate::runtime::test_client::WsClient;
        let user = cert("bob");
        let options = crate::config::ListenerOptions {
            websocket: true,
            proxy: crate::config::ProxyMode::Cloudflare,
            ..Default::default()
        };
        let (r, ta) = tls_port_runtime(options, &user, false).await;
        let tls = tls_over(TcpStream::connect(ta).await.expect("connect"), &user).await;
        let (mut c, _) = WsClient::upgrade(Box::new(tls), "CF-Connecting-IP: 2001:db8::5\r\n")
            .await
            .expect("upgrade");
        let done = ws_sasl_external(&mut c).await;
        assert!(
            done.contains(" 904 "),
            "no certificate behind Cloudflare: {done}"
        );
        c.send("CAP END").await;
        c.register("carl").await;
        let clients = r.handle().clients().await.expect("clients");
        assert_eq!(
            (clients[0].ip.as_str(), clients[0].tls),
            ("2001:db8::5", true)
        );
        r.shutdown().await;
    }

    /// `proxy = "yes"` on a TLS listener: the header comes before the ClientHello, and the client's certificate
    /// still counts (end-to-end TLS through a TCP proxy).
    #[tokio::test]
    async fn the_proxy_header_comes_before_the_tls_handshake() {
        let user = cert("bob");
        let options = crate::config::ListenerOptions {
            proxy: crate::config::ProxyMode::Protocol,
            ..Default::default()
        };
        let (r, ta) = tls_port_runtime(options, &user, false).await;
        let mut tcp = TcpStream::connect(ta).await.expect("connect");
        tcp.write_all(&crate::runtime::test_client::proxy_v2(Some((
            [198, 51, 100, 40],
            7,
        ))))
        .await
        .expect("header");
        let mut c = TestClient::new(Box::new(tls_over(tcp, &user).await));
        c.send("CAP LS 302").await;
        c.expect("CAP").await;
        c.send("CAP REQ :sasl").await;
        c.expect("CAP").await;
        c.send("AUTHENTICATE EXTERNAL").await;
        c.expect("AUTHENTICATE").await;
        c.send("AUTHENTICATE +").await;
        c.expect("903").await;
        c.send("CAP END").await;
        c.register("bob").await;
        let clients = r.handle().clients().await.expect("clients");
        assert_eq!(
            (clients[0].ip.as_str(), clients[0].tls),
            ("198.51.100.40", true)
        );
        // A TLS client that sends no header: closed without a word.
        let tcp = TcpStream::connect(ta).await.expect("connect");
        let hs = tokio::time::timeout(
            WAIT,
            irc_client(&rustls::version::TLS13, None)
                .connect(ServerName::try_from("irc.testnet").expect("name"), tcp),
        )
        .await
        .expect("handshake hung");
        assert!(hs.is_err(), "no TLS without the PROXY header");
        r.shutdown().await;
    }

    /// Whether the server closes `raw` within `within` without sending anything.
    async fn closed_silently(raw: &mut TcpStream, within: Duration) -> bool {
        let mut sink = Vec::new();
        match tokio::time::timeout(within, raw.read_to_end(&mut sink)).await {
            Ok(_) => sink.is_empty(),
            Err(_) => false,
        }
    }

    #[tokio::test]
    async fn idle_tls_handshakes_are_capped_per_address_and_overall() {
        let limits = crate::runtime::ClientLimits {
            max_handshakes_per_ip: 2,
            first_byte_timeout: Duration::from_secs(30),
            ..crate::runtime::ClientLimits::default()
        };
        let (r, ta) = tls_listener_runtime(limits, |_| {}).await;
        let mut idle = Vec::new();
        for _ in 0..2 {
            idle.push(TcpStream::connect(ta).await.expect("connect"));
        }
        let mut third = TcpStream::connect(ta).await.expect("connect");
        assert!(
            closed_silently(&mut third, Duration::from_secs(2)).await,
            "a third handshake from one address is dropped at accept"
        );
        // A slot frees when an idle connection goes; then a real client gets in.
        idle.clear();
        let user = cert("bob");
        let deadline = tokio::time::Instant::now() + WAIT;
        let mut ok = false;
        while tokio::time::Instant::now() < deadline {
            if let Ok(Ok(mut c)) = tokio::time::timeout(
                Duration::from_secs(2),
                try_tls_client(ta, &rustls::version::TLS13, Some(&user)),
            )
            .await
            {
                ok = c.register("bob").await.starts_with(":hub1.testnet 001");
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ok, "the freed handshake slot admits a real client");
        r.shutdown().await;

        let limits = crate::runtime::ClientLimits {
            max_handshakes: 1,
            first_byte_timeout: Duration::from_secs(30),
            ..crate::runtime::ClientLimits::default()
        };
        let (r, ta) = tls_listener_runtime(limits, |_| {}).await;
        let _idle = TcpStream::connect(ta).await.expect("connect");
        let mut second = TcpStream::connect(ta).await.expect("connect");
        assert!(
            closed_silently(&mut second, Duration::from_secs(2)).await,
            "over the server-wide handshake cap"
        );
        r.shutdown().await;
    }

    #[tokio::test]
    async fn a_tls_connection_that_sends_nothing_is_dropped_at_the_first_byte_deadline() {
        let limits = crate::runtime::ClientLimits {
            first_byte_timeout: Duration::from_millis(300),
            ..crate::runtime::ClientLimits::default()
        };
        let (r, ta) = tls_listener_runtime(limits, |_| {}).await;
        let began = tokio::time::Instant::now();
        let mut raw = TcpStream::connect(ta).await.expect("connect");
        assert!(closed_silently(&mut raw, Duration::from_secs(3)).await);
        assert!(began.elapsed() >= Duration::from_millis(250));
        r.shutdown().await;
    }

    #[tokio::test]
    async fn a_throttled_address_is_refused_before_the_tls_handshake() {
        let limits = crate::runtime::ClientLimits {
            first_byte_timeout: Duration::from_secs(30),
            ..crate::runtime::ClientLimits::default()
        };
        // No grace after start: the fourth quick connection is throttled (IRCu IPcheck).
        let (r, ta) = tls_listener_runtime(limits, |s| s.ipcheck.clone_delay = -1).await;
        let mut first = Vec::new();
        for _ in 0..3 {
            first.push(TcpStream::connect(ta).await.expect("connect"));
        }
        let mut fourth = TcpStream::connect(ta).await.expect("connect");
        assert!(
            closed_silently(&mut fourth, Duration::from_secs(2)).await,
            "refused at accept, before any TLS"
        );
        r.shutdown().await;
    }
}
