//! Joining a network from a seed member instead of a copied `network.toml` (docs/design/seed-bootstrap.md), shared by
//! the ircd (`ircu3-host`) and service members (`ircu3-service`).
//!
//! A member whose config file has no `network_config` pins only `network_admin_key` and names one or more `[[seed]]`
//! addresses. At its first start it has no member list, so it cannot pin the seed's certificate in advance:
//!
//! 1. It dials each seed on the mesh port with TLS 1.3, presenting its own mesh certificate as the client
//!    certificate and offering the ALPN protocol [`ALPN`]. The seed's certificate is not checked during the
//!    handshake (only its handshake signature, which proves the seed holds the key of the certificate it shows);
//!    its fingerprint is recorded. The seed, for its part, only completes the handshake for a client certificate
//!    pinned by its current network config, so the chain is disclosed to members only.
//! 2. The seed answers with its signed network config chain ([`Reply`]: a 4-byte big-endian length, then JSON)
//!    and closes the connection. Nothing else is exchanged.
//! 3. The joiner trusts the reply only after [`verify_chain_for`]: every entry verifies and every root of the chain
//!    carries the pinned `network_admin_key` ([`netconfig::verify_chain_rooted`]: each config signed by its parent's
//!    admin key, versions ascending, merges recomputed, none over unrelated roots), and the head config lists this
//!    server under its own name and id with a pin matching its own certificate (`cert_sha256` or `key_sha256`; and,
//!    for a service member, with role `service`: [`check_role`]).
//! 4. Then [`identify_seed`]: the seed's recorded certificate must be pinned by a member of the verified config (the
//!    one the `[[seed]]` names, if it names one). A seed presenting any other certificate is abandoned, its reply
//!    discarded.
//!
//! The verified chain is written to the member's cache file ([`Cache`], `network_cache`), with the member each seed
//! authenticated as. Every later start loads the cache instead of contacting a seed, so a restart does not need the
//! seed; the running member rewrites the cache whenever it adopts a newer config ([`refreshed`],
//! [`keep_cache_with`]). From the cache the member starts like any other: the head config is its start-up network
//! (TLS pins and dial targets), and each verified seed becomes a dial peer, so a leaf or a service links to its seeds
//! without a `[[peer]]` for it on the hub side (the hub accepts it as a member and link neighbour of the signed
//! config).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use ircu3_core::ids::ServerId;
use ircu3_core::netconfig::{self, ChainEntry, ChainError, NetConfig, NetRole, Rejection};
use ircu3_core::rules;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::{info, warn};

/// The ALPN protocol a joiner offers to ask a seed for its network config chain. Mesh links offer none.
pub const ALPN: &str = "ircu3-bootstrap/1";

/// Largest reply a joiner reads.
pub const MAX_REPLY_BYTES: u32 = 16 << 20;

/// The only protocol version mesh connections negotiate, the bootstrap request included.
pub const MESH_VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// The only cipher suite mesh connections negotiate, the bootstrap request included.
pub const MESH_SUITE: rustls::CipherSuite = rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256;

/// Default `network_cache`, relative to the directory of the config file.
pub const DEFAULT_CACHE: &str = "network-cache.json";

/// Upper bound for one seed: connect, handshake and reply.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Retry delays while no seed yields a verified config (the admin may not have signed this server in yet).
const RETRY_INITIAL: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(30);

/// A seed: a mesh address and, optionally, the member it must authenticate as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seed {
    pub address: String,
    pub name: Option<String>,
}

/// What a member without `network_config` keeps running with: where its verified config lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedMode {
    pub cache: PathBuf,
    pub admin_key: [u8; 32],
}

/// A bootstrap to run before the member can load its config: no `network_config` and no cache yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedPlan {
    pub server_name: String,
    pub server_id: ServerId,
    pub admin_key: [u8; 32],
    pub cert: PathBuf,
    pub key: PathBuf,
    pub cache: PathBuf,
    pub seeds: Vec<Seed>,
}

/// A `[[seed]]` table or `network_cache` key that is not accepted: the key and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedKeyError {
    pub field: &'static str,
    pub reason: String,
}

/// The `[[seed]]` entries, checked: `host:port` addresses, a `name` not empty, no address twice.
pub fn check_seeds(seeds: &[Seed]) -> Result<(), SeedKeyError> {
    for (i, s) in seeds.iter().enumerate() {
        if !netconfig::address_ok(&s.address) {
            return Err(SeedKeyError {
                field: "seed.address",
                reason: format!("{:?} is not host:port", s.address),
            });
        }
        if s.name.as_deref().is_some_and(str::is_empty) {
            return Err(SeedKeyError {
                field: "seed.name",
                reason: "must not be empty".into(),
            });
        }
        if seeds[..i].iter().any(|o| o.address == s.address) {
            return Err(SeedKeyError {
                field: "seed.address",
                reason: format!("{:?} is listed twice", s.address),
            });
        }
    }
    Ok(())
}

/// `network_cache` (default [`DEFAULT_CACHE`]), a relative path resolved against the directory of the config file
/// at `config_path`.
pub fn cache_path(config_path: &Path, network_cache: Option<&Path>) -> PathBuf {
    let cache = network_cache.map_or_else(|| PathBuf::from(DEFAULT_CACHE), Path::to_path_buf);
    match config_path.parent() {
        Some(dir) if cache.is_relative() => dir.join(cache),
        _ => cache,
    }
}

/// What a seed sends: its `State::network_chain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    pub chain: Vec<ChainEntry>,
}

/// This server, as the verified config must list it.
#[derive(Debug, Clone, Copy)]
pub struct Joiner<'a> {
    pub name: &'a str,
    pub id: ServerId,
    /// The hashes of this server's mesh certificate; `None` skips the check (loading the cache, whose certificate
    /// was checked when it was written).
    pub cert_sha256: Option<CertHashes<'a>>,
}

/// The two hashes of a certificate a member pin may match (64 hex digits each).
#[derive(Debug, Clone, Copy)]
pub struct CertHashes<'a> {
    /// SHA-256 of the certificate's DER: what a `cert_sha256` pin matches.
    pub cert_sha256: &'a str,
    /// SHA-256 of its SubjectPublicKeyInfo DER ([`peer_key_sha256`]): what a `key_sha256` pin matches.
    pub key_sha256: &'a str,
}

impl CertHashes<'_> {
    /// `member` pins the certificate: one of its `cert_sha256` or `key_sha256` pins matches (case-insensitively).
    pub fn pinned_by(&self, member: &netconfig::NetMember) -> bool {
        let any = |pins: &[String], hash: &str| pins.iter().any(|p| p.eq_ignore_ascii_case(hash));
        any(&member.cert_sha256, self.cert_sha256) || any(&member.key_sha256, self.key_sha256)
    }
}

/// A member's pins for an error message: its `cert_sha256` and `key_sha256` lists.
fn listed_pins(member: &netconfig::NetMember) -> String {
    format!(
        "cert_sha256 [{}] key_sha256 [{}]",
        member.cert_sha256.join(", "),
        member.key_sha256.join(", ")
    )
}

/// Why a seed's reply (or the cache) is not trusted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("the network config chain is empty (the seed has no signed config yet)")]
    Empty,
    #[error("{0}")]
    Chain(#[from] ChainError),
    #[error(
        "network config chain entry {index} is rooted at admin key {found}, not the pinned network_admin_key"
    )]
    WrongRoot { index: usize, found: String },
    #[error("this server ({name}, id {id}) is not a member of network config v{version}")]
    NotMember { name: String, id: u32, version: u64 },
    #[error(
        "network config v{version} lists {name} with id {listed}, but this server's config says server_id = {id}"
    )]
    WrongId {
        name: String,
        id: u32,
        listed: u32,
        version: u64,
    },
    #[error(
        "network config v{version} pins {name} to {listed}, but this server's certificate is {found}"
    )]
    WrongCert {
        name: String,
        listed: String,
        found: String,
        version: u64,
    },
    #[error("network config v{version} lists {name} with role {listed}, not {expected}")]
    WrongRole {
        name: String,
        listed: &'static str,
        expected: &'static str,
        version: u64,
    },
    #[error(
        "the seed's certificate {found} is not pinned by any member of network config v{version}"
    )]
    SeedNotPinned { found: String, version: u64 },
    #[error("the seed authenticated as member {found}, but its [[seed]] names {expected}")]
    SeedNameMismatch { found: String, expected: String },
    #[error("the seed presented this server's own certificate")]
    SeedIsSelf,
}

/// The head config of `chain`, if every entry verifies (at the highest rules version this build applies), every root
/// carries `admin_key`, and the head lists `me`.
pub fn verify_chain_for(
    chain: &[ChainEntry],
    admin_key: &[u8; 32],
    me: &Joiner<'_>,
) -> Result<NetConfig, Refusal> {
    // Every root carries the pinned key, not only the first (`verify_chain_rooted`, the node's own trust check).
    let head =
        match netconfig::verify_chain_rooted(chain, Some(*admin_key), rules::SUPPORTED_MAX_RULES) {
            Ok(head) => head.ok_or(Refusal::Empty)?,
            Err(ChainError {
                index,
                rejection: Rejection::WrongRoot,
            }) => {
                let found = chain[index]
                    .signed_config()
                    .map_or_else(String::new, |c| hex::encode(c.admin_key));
                return Err(Refusal::WrongRoot { index, found });
            }
            Err(e) => return Err(e.into()),
        };
    let version = head.version;
    let Some(member) = head.members.iter().find(|m| m.name == me.name) else {
        return Err(Refusal::NotMember {
            name: me.name.to_string(),
            id: me.id.0,
            version,
        });
    };
    if member.id != me.id {
        return Err(Refusal::WrongId {
            name: me.name.to_string(),
            id: me.id.0,
            listed: member.id.0,
            version,
        });
    }
    if let Some(found) = me.cert_sha256
        && !found.pinned_by(member)
    {
        return Err(Refusal::WrongCert {
            name: me.name.to_string(),
            listed: listed_pins(member),
            found: format!("{} (key {})", found.cert_sha256, found.key_sha256),
            version,
        });
    }
    Ok(head)
}

/// The role's name in `network.toml`.
pub fn role_name(role: NetRole) -> &'static str {
    match role {
        NetRole::Hub => "hub",
        NetRole::Leaf => "leaf",
        NetRole::Service => "service",
        NetRole::Gateway => "gateway",
    }
}

/// `config` lists `me` with `role` (a service member must be one in the config it starts from).
pub fn check_role(config: &NetConfig, me: &Joiner<'_>, role: NetRole) -> Result<(), Refusal> {
    let Some(member) = config.members.iter().find(|m| m.name == me.name) else {
        return Err(Refusal::NotMember {
            name: me.name.to_string(),
            id: me.id.0,
            version: config.version,
        });
    };
    if member.role == role {
        return Ok(());
    }
    Err(Refusal::WrongRole {
        name: me.name.to_string(),
        listed: role_name(member.role),
        expected: role_name(role),
        version: config.version,
    })
}

/// The member of the verified `config` that pins the seed's certificate (`seed`); it must be `expected`
/// when the `[[seed]]` names one, and not this server (`me`).
pub fn identify_seed(
    config: &NetConfig,
    me: &str,
    seed: CertHashes<'_>,
    expected: Option<&str>,
) -> Result<String, Refusal> {
    let Some(member) = config.members.iter().find(|m| seed.pinned_by(m)) else {
        return Err(Refusal::SeedNotPinned {
            found: seed.cert_sha256.to_string(),
            version: config.version,
        });
    };
    if member.name == me {
        return Err(Refusal::SeedIsSelf);
    }
    if let Some(expected) = expected
        && member.name != expected
    {
        return Err(Refusal::SeedNameMismatch {
            found: member.name.clone(),
            expected: expected.to_string(),
        });
    }
    Ok(member.name.clone())
}

/// A seed address and the member it authenticated as.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedMember {
    pub address: String,
    pub name: String,
}

/// The cache file (`network_cache`): the verified chain and the seeds' members. JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cache {
    pub chain: Vec<ChainEntry>,
    #[serde(default)]
    pub seeds: Vec<SeedMember>,
}

impl Cache {
    /// The cache at `path`; `None` if there is no file.
    pub fn read(path: &Path) -> io::Result<Option<Cache>> {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Writes the cache to `path` atomically (a temporary file renamed over it), readable and writable by its owner
    /// only.
    pub fn write(&self, path: &Path) -> io::Result<()> {
        let json = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        write_owner_only(&tmp, &json)?;
        std::fs::rename(&tmp, path)
    }

    /// The member the seed at `address` authenticated as, when it was verified.
    pub fn seed_name(&self, address: &str) -> Option<&str> {
        self.seeds
            .iter()
            .find(|s| s.address == address)
            .map(|s| s.name.as_str())
    }
}

/// Writes `bytes` to `path` with mode 0600 on Unix, also over a file left with a looser mode.
fn write_owner_only(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        options.mode(0o600);
        let mut file = options.open(path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.write_all(bytes)
    }
    #[cfg(not(unix))]
    {
        options.open(path)?.write_all(bytes)
    }
}

/// The cache to write when the member runs `chain` and `cached` is on disk: `chain` (with `cached`'s seeds) if it
/// differs, verifies for `me` under `admin_key` and is not older than the cached head. `None` keeps the file.
pub fn refreshed(
    cached: &Cache,
    chain: &[ChainEntry],
    admin_key: &[u8; 32],
    me: &Joiner<'_>,
) -> Option<Cache> {
    if chain.is_empty() || cached.chain == chain {
        return None;
    }
    let head = verify_chain_for(chain, admin_key, me).ok()?;
    let cached_version = cached.chain.last().map_or(0, ChainEntry::version);
    (head.version >= cached_version).then(|| Cache {
        chain: chain.to_vec(),
        seeds: cached.seeds.clone(),
    })
}

/// How often a running seed-mode member compares its chain with the cache ([`keep_cache_with`]).
pub const CACHE_REFRESH: Duration = Duration::from_secs(5);

/// Rewrites the cache of a seed-mode member (`mode`) from `chain`, the chain the member runs now
/// (`State::network_chain`), when [`refreshed`] says so, so the next start pins the members of the config it runs
/// now. Failures are logged. Returns whether the file was written.
pub fn keep_cache_with(chain: &[ChainEntry], mode: &SeedMode, name: &str, id: ServerId) -> bool {
    let cached = match Cache::read(&mode.cache) {
        Ok(Some(c)) => c,
        Ok(None) => Cache {
            chain: Vec::new(),
            seeds: Vec::new(),
        },
        Err(e) => {
            warn!(cache = %mode.cache.display(), error = %e, "cannot read the network cache");
            return false;
        }
    };
    let me = Joiner {
        name,
        id,
        cert_sha256: None,
    };
    let Some(next) = refreshed(&cached, chain, &mode.admin_key, &me) else {
        return false;
    };
    let version = next.chain.last().map_or(0, ChainEntry::version);
    match next.write(&mode.cache) {
        Ok(()) => {
            info!(version, cache = %mode.cache.display(), "network cache updated");
            true
        }
        Err(e) => {
            warn!(cache = %mode.cache.display(), error = %e, "cannot write the network cache");
            false
        }
    }
}

/// Seed side: writes `chain` as a [`Reply`] frame and shuts the stream down.
pub async fn serve<S: AsyncWrite + Unpin>(stream: &mut S, chain: &[ChainEntry]) -> io::Result<()> {
    let body = serde_json::to_vec(&Reply {
        chain: chain.to_vec(),
    })
    .map_err(io::Error::other)?;
    let len = u32::try_from(body.len())
        .ok()
        .filter(|&n| n <= MAX_REPLY_BYTES)
        .ok_or_else(|| io::Error::other("network config chain too large"))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;
    stream.shutdown().await
}

/// Joiner side: reads one [`Reply`] frame.
pub async fn read_reply<S: AsyncRead + Unpin>(stream: &mut S) -> anyhow::Result<Reply> {
    let mut len = [0u8; 4];
    stream
        .read_exact(&mut len)
        .await
        .context("reading the reply length")?;
    let len = u32::from_be_bytes(len);
    if len > MAX_REPLY_BYTES {
        bail!("reply of {len} bytes is larger than {MAX_REPLY_BYTES}");
    }
    let mut body = vec![0u8; len as usize];
    stream
        .read_exact(&mut body)
        .await
        .context("reading the reply")?;
    serde_json::from_slice(&body).context("decoding the reply")
}

/// SHA-256 of the leaf of `certs` (lowercase hex), as a member's `cert_sha256`.
pub fn peer_cert_sha256(certs: Option<&[CertificateDer<'_>]>) -> Option<String> {
    let leaf = certs?.first()?;
    Some(hex::encode(Sha256::digest(leaf.as_ref())))
}

/// SHA-256 of the SubjectPublicKeyInfo DER of the leaf of `certs` (lowercase hex), as a member's `key_sha256`; `None`
/// without a leaf or for one that does not parse.
pub fn peer_key_sha256(certs: Option<&[CertificateDer<'_>]>) -> Option<String> {
    let leaf = certs?.first()?;
    let parsed = rustls::server::ParsedCertificate::try_from(leaf).ok()?;
    Some(hex::encode(Sha256::digest(
        parsed.subject_public_key_info().as_ref(),
    )))
}

/// Accepts any server certificate during the handshake but verifies its TLS 1.3 handshake signature (the seed holds
/// the key of the certificate it shows). Its fingerprint is checked against the verified config afterwards.
#[derive(Debug)]
struct RecordServerCert {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for RecordServerCert {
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

/// The joiner's TLS connector: the mesh's TLS 1.3 and cipher suite, this server's certificate as the client
/// certificate, ALPN [`ALPN`], and a verifier that records the seed's certificate.
pub fn connector(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> anyhow::Result<TlsConnector> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites.retain(|s| s.suite() == MESH_SUITE);
    let provider = Arc::new(provider);
    let certified =
        CertifiedKey::from_der(chain, key, &provider).context("certificate and private key")?;
    let verifier = Arc::new(RecordServerCert {
        algorithms: provider.signature_verification_algorithms,
    });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(MESH_VERSIONS)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    config.resumption = rustls::client::Resumption::disabled();
    config.alpn_protocols = vec![ALPN.as_bytes().to_vec()];
    Ok(TlsConnector::from(Arc::new(config)))
}

/// What one seed answered.
#[derive(Debug)]
pub struct Fetched {
    pub chain: Vec<ChainEntry>,
    /// SHA-256 of the seed's certificate (lowercase hex).
    pub cert_sha256: String,
    /// SHA-256 of its public key ([`peer_key_sha256`], lowercase hex).
    pub key_sha256: String,
}

impl Fetched {
    /// The seed certificate's hashes.
    pub fn hashes(&self) -> CertHashes<'_> {
        CertHashes {
            cert_sha256: &self.cert_sha256,
            key_sha256: &self.key_sha256,
        }
    }
}

/// The TLS server name sent to a seed: its member name if the `[[seed]]` gives one, else the address's host.
pub fn server_name(address: &str, name: Option<&str>) -> ServerName<'static> {
    let host = address
        .rsplit_once(':')
        .map_or(address, |(h, _)| h)
        .trim_start_matches('[')
        .trim_end_matches(']');
    name.and_then(|n| ServerName::try_from(n.to_string()).ok())
        .or_else(|| ServerName::try_from(host.to_string()).ok())
        .unwrap_or_else(|| ServerName::try_from("ircu3-seed").expect("valid DNS name"))
}

/// Dials the seed at `address`, asks it for its chain and records its certificate. Nothing is verified here.
pub async fn fetch(
    connector: &TlsConnector,
    address: &str,
    name: Option<&str>,
) -> anyhow::Result<Fetched> {
    let run = async {
        let tcp = TcpStream::connect(address)
            .await
            .with_context(|| format!("connecting to {address}"))?;
        tcp.set_nodelay(true)?;
        let mut tls = connector
            .connect(server_name(address, name), tcp)
            .await
            .context("TLS handshake")?;
        let state = tls.get_ref().1;
        if state.alpn_protocol() != Some(ALPN.as_bytes()) {
            bail!("the seed does not serve {ALPN} (an older ircd?)");
        }
        let cert_sha256 = peer_cert_sha256(state.peer_certificates())
            .ok_or_else(|| anyhow!("the seed presented no certificate"))?;
        let key_sha256 = peer_key_sha256(state.peer_certificates())
            .ok_or_else(|| anyhow!("the seed presented an unreadable certificate"))?;
        let reply = read_reply(&mut tls).await?;
        Ok(Fetched {
            chain: reply.chain,
            cert_sha256,
            key_sha256,
        })
    };
    tokio::time::timeout(FETCH_TIMEOUT, run)
        .await
        .map_err(|_| anyhow!("timed out after {FETCH_TIMEOUT:?}"))?
}

/// What one seed answered in a bootstrap round.
#[derive(Debug)]
pub struct Answer<'a> {
    pub address: &'a str,
    /// The member its `[[seed]]` names, if any.
    pub name: Option<&'a str>,
    /// Its chain and certificate, or why it could not be fetched.
    pub fetched: Result<Fetched, String>,
}

/// One round over every seed of `plan`: every seed is asked ([`fetch`]) and the answers decided by [`choose`].
pub async fn attempt(
    plan: &SeedPlan,
    connector: &TlsConnector,
    own: CertHashes<'_>,
) -> Result<Cache, Vec<String>> {
    attempt_as(plan, None, connector, own).await
}

/// [`attempt`], and with `role` the adopted config must list this server with that role ([`check_role`]); if it
/// does not, nothing is adopted.
pub async fn attempt_as(
    plan: &SeedPlan,
    role: Option<NetRole>,
    connector: &TlsConnector,
    own: CertHashes<'_>,
) -> Result<Cache, Vec<String>> {
    let me = Joiner {
        name: &plan.server_name,
        id: plan.server_id,
        cert_sha256: Some(own),
    };
    let mut answers = Vec::with_capacity(plan.seeds.len());
    for seed in &plan.seeds {
        let fetched = fetch(connector, &seed.address, seed.name.as_deref())
            .await
            .map_err(|e| format!("{e:#}"));
        answers.push(Answer {
            address: &seed.address,
            name: seed.name.as_deref(),
            fetched,
        });
    }
    let chosen = choose(&me, &plan.admin_key, answers);
    if let (Ok(cache), Some(role)) = (&chosen, role) {
        // `choose` verified the chain for `me`; the role is the one thing left to check.
        let role_ok = verify_chain_for(&cache.chain, &plan.admin_key, &me)
            .and_then(|head| check_role(&head, &me, role));
        if let Err(e) = role_ok {
            let from: Vec<&str> = cache.seeds.iter().map(|s| s.address.as_str()).collect();
            return Err(vec![format!(
                "seed {}: {e} (the newest config any seed served)",
                from.join(", ")
            )]);
        }
    }
    if let Ok(cache) = &chosen {
        let version = cache.chain.last().map_or(0, ChainEntry::version);
        for s in &cache.seeds {
            info!(seed = %s.address, member = %s.name, version, "seed verified");
        }
    }
    chosen
}

/// The config a bootstrap round adopts from the seeds' `answers` ("Rollback" in
/// docs/design/seed-bootstrap.md):
///
/// 1. A seed's answer counts when its chain verifies under `admin_key` (every root carries it) and the seed's
///    certificate is pinned by a member of its own head (and is the member its `[[seed]]` names, and not `me`).
/// 2. The highest head among them (by version; the first answer on a tie) is the network's newest config this round
///    can see. It must list `me` ([`verify_chain_for`]); if it does not, nothing is adopted, not even an older head
///    that still lists `me`: the joiner was removed (or is not signed in yet).
/// 3. The seeds kept are those the newest head pins; a seed it does not pin was removed by a newer config another
///    seed served, and is abandoned with its head.
///
/// `Err` lists why each seed failed (and why the newest head was refused); with `Ok` they are logged.
pub fn choose(
    me: &Joiner<'_>,
    admin_key: &[u8; 32],
    answers: Vec<Answer<'_>>,
) -> Result<Cache, Vec<String>> {
    let mut failures = Vec::new();
    // (seed address, its answer, its head, the member it authenticated as)
    let mut verified: Vec<(&str, Fetched, NetConfig, String)> = Vec::new();
    for a in answers {
        let what = format!("seed {}", a.address);
        let fetched = match a.fetched {
            Ok(f) => f,
            Err(e) => {
                failures.push(format!("{what}: {e}"));
                continue;
            }
        };
        let head = match netconfig::verify_chain_rooted(
            &fetched.chain,
            Some(*admin_key),
            rules::SUPPORTED_MAX_RULES,
        ) {
            Ok(Some(head)) => head,
            Ok(None) => {
                failures.push(format!("{what}: {}", Refusal::Empty));
                continue;
            }
            Err(e) => {
                failures.push(format!("{what}: {}", Refusal::Chain(e)));
                continue;
            }
        };
        match identify_seed(&head, me.name, fetched.hashes(), a.name) {
            Ok(member) => verified.push((a.address, fetched, head, member)),
            // The seed is not who its own signed config says any member is: abandon it and whatever it sent.
            Err(e) => failures.push(format!("{what}: {e}; seed abandoned")),
        }
    }
    let newest = verified
        .iter()
        .enumerate()
        .max_by(|(i, a), (j, b)| a.2.version.cmp(&b.2.version).then(j.cmp(i)))
        .map(|(i, _)| i);
    let Some(newest) = newest else {
        return Err(failures);
    };
    let (address, fetched, head, _) = &verified[newest];
    let chain = &fetched.chain;
    let config = match verify_chain_for(chain, admin_key, me) {
        Ok(config) => config,
        Err(e) => {
            failures.push(format!(
                "seed {address}: {e} (the newest config any seed served; older ones are not taken)"
            ));
            return Err(failures);
        }
    };
    let mut seeds = Vec::new();
    for (address, fetched, _, member) in &verified {
        // Identified against its own head above; the newest one must still pin its certificate for the same member.
        let pinned = config
            .members
            .iter()
            .find(|m| m.name == *member)
            .is_some_and(|n| fetched.hashes().pinned_by(n));
        if pinned {
            seeds.push(SeedMember {
                address: (*address).to_string(),
                name: member.clone(),
            });
        } else {
            failures.push(format!(
                "seed {address}: member {member} is not pinned by network config v{} (removed by a newer config \
                 another seed served); seed abandoned",
                head.version
            ));
        }
    }
    for f in &failures {
        warn!("{f}");
    }
    Ok(Cache {
        chain: chain.clone(),
        seeds,
    })
}

/// Bootstraps from `plan`'s seeds with `connector` (made by [`connector`] from the certificate whose hashes are
/// `own`) until one round yields a verified config ([`attempt_as`] with `role`), then writes the cache.
/// Rounds that verify nothing are retried with backoff (1 s, doubling to 30 s), so this returns only once a config
/// is adopted or the cache cannot be written.
pub async fn run_with(
    plan: &SeedPlan,
    role: Option<NetRole>,
    connector: &TlsConnector,
    own: CertHashes<'_>,
) -> anyhow::Result<Cache> {
    info!(
        seeds = plan.seeds.len(),
        cache = %plan.cache.display(),
        "no network config yet: bootstrapping from the seeds"
    );
    let mut delay = RETRY_INITIAL;
    loop {
        match attempt_as(plan, role, connector, own).await {
            Ok(cache) => {
                cache.write(&plan.cache).with_context(|| {
                    format!("{}: cannot write the network cache", plan.cache.display())
                })?;
                let version = cache.chain.last().map_or(0, ChainEntry::version);
                info!(version, cache = %plan.cache.display(), "network config bootstrapped from a seed");
                return Ok(cache);
            }
            Err(failures) => {
                for f in failures {
                    warn!("bootstrap: {f}");
                }
                info!(retry_in = ?delay, "no seed gave a verified network config");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(RETRY_MAX);
            }
        }
    }
}

#[cfg(test)]
mod tests;
