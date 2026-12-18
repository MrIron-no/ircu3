//! The HTTP client of the policy service: one HTTP/1.1 `POST` per request on a fresh connection (no pooling, no
//! caching), JSON both ways, at most [`MAX_BODY`] bytes of answer.
//!
//! **Caller authentication is mutual TLS**: the node presents its own mesh certificate (`cert`/`key`, or `[policy]
//! client_cert`/`client_key`), which the service pins as it pins members. **The service is authenticated** by its
//! certificate: its SHA-256 pinned with `server_cert_sha256` or its public key's with `server_key_sha256`, and/or a
//! chain to `ca_file`'s roots valid for the
//! endpoint's host name (both must hold when both are set). TLS 1.3 only (as cservice-api serves it). A bearer token (`token_file`) is sent
//! only when configured, for a TLS-terminating proxy that cannot pass the client certificate on. `http://` is for a
//! loopback sidecar (or test-control builds) only.
//!
//! Endpoints are replicas tried in order: a transport error (refused, reset, TLS failure), a timeout (`timeout_ms`
//! per attempt) or a 5xx answer moves on to the next; any other non-2xx answer is final. Every failure is an error
//! for the caller, which fails the login closed.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::{PolicyConfig, PolicyEndpoint};

/// Largest answer body read.
pub const MAX_BODY: usize = 16 * 1024;

/// `User-Agent` of every request.
const USER_AGENT: &str = concat!("ircu3/", env!("CARGO_PKG_VERSION"));

/// Talks to the configured endpoints.
pub struct PolicyClient {
    endpoints: Vec<PolicyEndpoint>,
    /// `None` without an `https://` endpoint.
    tls: Option<TlsConnector>,
    timeout: Duration,
    token: Option<super::PolicyToken>,
}

/// Why one endpoint gave no answer, and whether the next one is tried.
#[derive(Debug)]
struct Failed {
    why: String,
    next: bool,
}

impl PolicyClient {
    /// Loads the TLS material `cfg` names (the client key must be owner-only, like the mesh key).
    pub fn new(cfg: &PolicyConfig) -> anyhow::Result<PolicyClient> {
        let tls = if cfg.endpoints.iter().any(|e| e.https) {
            Some(TlsConnector::from(Arc::new(client_config(cfg)?)))
        } else {
            None
        };
        Ok(PolicyClient {
            endpoints: cfg.endpoints.clone(),
            tls,
            timeout: cfg.timeout,
            token: cfg.token.clone(),
        })
    }

    /// `POST`s `body` (JSON) to `path` under each endpoint in turn; the first 2xx answer's body, or why none came.
    pub async fn post(&self, path: &str, body: Vec<u8>, request_id: &str) -> Result<Bytes, String> {
        let (url, status, answer) = self
            .request(
                hyper::Method::POST,
                path,
                Some(Bytes::from(body)),
                request_id,
            )
            .await?;
        if status.is_success() {
            Ok(answer)
        } else {
            Err(format!("{url}: HTTP {status}"))
        }
    }

    /// `GET`s `path` under each endpoint in turn: the first final answer (any status but 5xx) and its body, or why
    /// none came.
    pub async fn get(&self, path: &str, request_id: &str) -> Result<(StatusCode, Bytes), String> {
        let (_, status, answer) = self
            .request(hyper::Method::GET, path, None, request_id)
            .await?;
        Ok((status, answer))
    }

    /// One request to each endpoint in turn until one gives a final answer: its URL, status and body.
    async fn request(
        &self,
        method: hyper::Method,
        path: &str,
        body: Option<Bytes>,
        request_id: &str,
    ) -> Result<(String, StatusCode, Bytes), String> {
        let mut errors = Vec::new();
        for ep in &self.endpoints {
            match tokio::time::timeout(
                self.timeout,
                self.exchange(ep, method.clone(), path, body.clone(), request_id),
            )
            .await
            {
                Ok(Ok((status, answer))) => return Ok((ep.url.clone(), status, answer)),
                Ok(Err(f)) => {
                    errors.push(format!("{}: {}", ep.url, f.why));
                    if !f.next {
                        break;
                    }
                }
                Err(_) => errors.push(format!(
                    "{}: no answer within {} ms",
                    ep.url,
                    self.timeout.as_millis()
                )),
            }
        }
        Err(errors.join("; "))
    }

    /// One request to `ep`: a final answer (any status but 5xx), or why there is none.
    async fn exchange(
        &self,
        ep: &PolicyEndpoint,
        method: hyper::Method,
        path: &str,
        body: Option<Bytes>,
        request_id: &str,
    ) -> Result<(StatusCode, Bytes), Failed> {
        let transport = |why: String| Failed { why, next: true };
        let tcp = TcpStream::connect((ep.host.as_str(), ep.port))
            .await
            .map_err(|e| transport(format!("connect: {e}")))?;
        let _ = tcp.set_nodelay(true);
        let mut req = Request::builder()
            .method(method)
            .uri(format!("{}{path}", ep.path))
            .header(hyper::header::HOST, ep.authority())
            .header(hyper::header::ACCEPT, "application/json")
            .header(hyper::header::USER_AGENT, USER_AGENT)
            .header(hyper::header::CONNECTION, "close")
            .header("x-request-id", request_id);
        if body.is_some() {
            req = req.header(hyper::header::CONTENT_TYPE, "application/json");
        }
        if let Some(token) = &self.token {
            req = req.header(
                hyper::header::AUTHORIZATION,
                format!("Bearer {}", token.expose()),
            );
        }
        let req = req
            .body(Full::new(body.unwrap_or_default()))
            .map_err(|e| Failed {
                why: format!("request: {e}"),
                next: false,
            })?;
        let (status, answer) = if ep.https {
            let Some(tls) = &self.tls else {
                return Err(transport("no TLS client".into()));
            };
            let name = server_name(&ep.host).map_err(transport)?;
            let stream = tls
                .connect(name, tcp)
                .await
                .map_err(|e| transport(format!("TLS: {e}")))?;
            send(stream, req).await?
        } else {
            send(tcp, req).await?
        };
        if status.is_server_error() {
            Err(Failed {
                why: format!("HTTP {status}"),
                next: true,
            })
        } else {
            Ok((status, answer))
        }
    }
}

/// One request on `io`; the status and the body (at most [`MAX_BODY`]).
async fn send<S>(io: S, req: Request<Full<Bytes>>) -> Result<(StatusCode, Bytes), Failed>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let transport = |why: String| Failed { why, next: true };
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|e| transport(format!("HTTP: {e}")))?;
    // The connection task ends with the exchange (or when this future is dropped: cancel).
    let driver = AbortOnDrop(tokio::spawn(async move {
        let _ = conn.await;
    }));
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| transport(format!("HTTP: {e}")))?;
    let status = resp.status();
    let body = Limited::new(resp.into_body(), MAX_BODY)
        .collect()
        .await
        .map_err(|e| Failed {
            why: format!("answer body: {e}"),
            next: status.is_server_error(),
        })?
        .to_bytes();
    drop(driver);
    Ok((status, body))
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn server_name(host: &str) -> Result<ServerName<'static>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_string()).map_err(|e| format!("host {host:?}: {e}"))
}

/// The TLS client: the node's certificate for caller authentication, the pinned or CA-verified service.
fn client_config(cfg: &PolicyConfig) -> anyhow::Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    crate::tls::check_key_mode(&cfg.client_key)?;
    let (chain, key) = crate::tls::load_pem(&cfg.client_cert, &cfg.client_key)?;
    let webpki = match &cfg.ca_file {
        Some(path) => {
            let mut roots = RootCertStore::empty();
            let certs = CertificateDer::pem_file_iter(path)
                .and_then(|c| c.collect::<Result<Vec<_>, _>>())
                .map_err(|e| {
                    anyhow::anyhow!("{}: cannot load CA certificates: {e}", path.display())
                })?;
            if certs.is_empty() {
                bail!("{}: no CA certificate found", path.display());
            }
            for c in certs {
                roots
                    .add(c)
                    .with_context(|| format!("{}: bad CA certificate", path.display()))?;
            }
            Some(
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                    .build()
                    .context("[policy] ca_file")?,
            )
        }
        None => None,
    };
    if cfg.server_cert_sha256.is_empty() && cfg.server_key_sha256.is_empty() && webpki.is_none() {
        bail!("[policy]: https endpoints need server_cert_sha256, server_key_sha256 or ca_file");
    }
    let verifier = Arc::new(ServiceVerifier {
        pins: cfg.server_cert_sha256.clone(),
        key_pins: cfg.server_key_sha256.clone(),
        webpki,
        algorithms: provider.signature_verification_algorithms,
    });
    let mut config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("TLS versions")?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(chain, key)
        .context("[policy] client certificate and key")?;
    // One request per connection: nothing to resume, and every handshake checks the pin.
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// The service's certificate: its SHA-256 among `pins` or its public key's among `key_pins` (when either is set) and a valid chain to the CA roots for the host
/// name (when `ca_file` is set). Handshake signatures are always verified.
#[derive(Debug)]
struct ServiceVerifier {
    pins: Vec<[u8; 32]>,
    key_pins: Vec<[u8; 32]>,
    webpki: Option<Arc<WebPkiServerVerifier>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for ServiceVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if !self.pins.is_empty() || !self.key_pins.is_empty() {
            let digest: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
            let by_key = || {
                crate::tls::cert_key_sha256(end_entity).is_ok_and(|k| self.key_pins.contains(&k))
            };
            if !self.pins.contains(&digest) && !by_key() {
                return Err(Error::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure,
                ));
            }
        }
        if let Some(w) = &self.webpki {
            w.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // Never negotiated (TLS 1.3 only); refuse rather than skip.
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
