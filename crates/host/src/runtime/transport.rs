//! How mesh links are established and authenticated: the [`Transport`] trait (TLS with pinned certificate fingerprints
//! in `tls.rs`), what an authenticated connection carries, and the test-only plain TCP transport.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;

#[cfg(test)]
use ircu3_core::ids::ServerId;
use ircu3_node::config::{Member, NetworkConfig};
#[cfg(test)]
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(test)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::ConnStream;

/// A bidirectional byte stream (test clients and in-memory pipes; connections are [`ConnStream`]s).
#[cfg(test)]
pub trait LinkStream: AsyncRead + AsyncWrite + Send + Unpin {}
#[cfg(test)]
impl<T: AsyncRead + AsyncWrite + Send + Unpin> LinkStream for T {}

#[cfg(test)]
pub type BoxedStream = Box<dyn LinkStream>;
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A connection whose peer has been identified by the transport.
pub struct Authenticated {
    pub stream: ConnStream,
    /// Member name of the peer, as verified by the transport.
    pub peer: String,
    /// What the TLS handshake negotiated; `None` for a transport without TLS.
    pub tls: Option<TlsInfo>,
}

/// What a completed mesh TLS handshake negotiated (for traces).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsInfo {
    /// Protocol version, e.g. `TLSv1_3`.
    pub version: String,
    /// Cipher suite, e.g. `TLS13_AES_256_GCM_SHA384`.
    pub cipher_suite: String,
    /// The ALPN protocol, if one was negotiated.
    pub alpn: Option<String>,
    /// Lowercase hex SHA-256 of the peer's leaf certificate (what a `cert_sha256` pin matches).
    pub peer_cert_sha256: String,
    /// Lowercase hex SHA-256 of the public key of the peer's leaf certificate (what a `key_sha256` pin matches).
    pub peer_key_sha256: String,
}

/// Which side opened a mesh connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnSide {
    Dial,
    Accept,
}

impl ConnSide {
    pub fn as_str(self) -> &'static str {
        match self {
            ConnSide::Dial => "dial",
            ConnSide::Accept => "accept",
        }
    }
}

/// The ends of one mesh connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnEnds {
    pub side: ConnSide,
    /// Our socket address; `None` before a dial's TCP connection is up.
    pub local: Option<SocketAddr>,
    /// The peer's socket address, or the configured address while a dial is not connected.
    pub remote: String,
}

/// How mesh links are established and authenticated: TLS with pinned certificate fingerprints
/// in `tls.rs`; unauthenticated plain TCP (`PlainTcp`) in tests only.
pub trait Transport: Send + Sync + 'static {
    /// Authenticates `tcp`, a connection the runtime dialled to `peer`.
    fn connect<'a>(
        &'a self,
        peer: &'a Member,
        tcp: TcpStream,
    ) -> BoxFuture<'a, io::Result<Authenticated>>;
    /// Authenticates a freshly accepted TCP connection.
    fn accept(&self, tcp: TcpStream) -> BoxFuture<'_, io::Result<Authenticated>>;
    /// The effective network changed: authenticate its members from now on (connections
    /// already up are not affected). The default keeps the start-up member set.
    fn set_network(&self, network: &NetworkConfig) {
        let _ = network;
    }
}

/// Test-only, unauthenticated plain TCP. The dialer sends its `ServerId` as a 4-byte big-endian
/// preamble before any frame; the acceptor reads it and maps it to a member name. The dialer
/// trusts the address it dialled. This identifies but does not authenticate peers; `ircd` itself
/// always uses the TLS transport.
#[cfg(test)]
pub struct PlainTcp {
    me: ServerId,
    network: std::sync::RwLock<NetworkConfig>,
}

#[cfg(test)]
impl PlainTcp {
    pub fn new(me: ServerId, network: NetworkConfig) -> PlainTcp {
        PlainTcp {
            me,
            network: std::sync::RwLock::new(network),
        }
    }
}

#[cfg(test)]
impl Transport for PlainTcp {
    fn connect<'a>(
        &'a self,
        peer: &'a Member,
        mut tcp: TcpStream,
    ) -> BoxFuture<'a, io::Result<Authenticated>> {
        Box::pin(async move {
            tcp.set_nodelay(true)?;
            tcp.write_all(&self.me.0.to_be_bytes()).await?;
            Ok(Authenticated {
                stream: ConnStream::Plain(tcp),
                peer: peer.name.clone(),
                tls: None,
            })
        })
    }

    fn accept(&self, mut tcp: TcpStream) -> BoxFuture<'_, io::Result<Authenticated>> {
        Box::pin(async move {
            tcp.set_nodelay(true)?;
            let mut preamble = [0u8; 4];
            tcp.read_exact(&mut preamble).await?;
            let id = ServerId(u32::from_be_bytes(preamble));
            let name = self
                .network
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .member_by_id(id)
                .map(|m| m.name.clone())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("preamble names unknown server id {}", id.0),
                    )
                })?;
            Ok(Authenticated {
                stream: ConnStream::Plain(tcp),
                peer: name,
                tls: None,
            })
        })
    }

    fn set_network(&self, network: &NetworkConfig) {
        *self.network.write().unwrap_or_else(|e| e.into_inner()) = network.clone();
    }
}
