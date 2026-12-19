//! The policy service as the SASL backend (`[policy]` in `node.toml`; docs/design/policy-api.md, the `authenticate`
//! hook): every SASL verification is one `POST <endpoint>/v1/sasl` ([`wire`]) over mutually authenticated TLS
//! ([`client`]). Service members' account lookups are one `GET <endpoint>/v1/account/{name}` each, on the same
//! transport and queue. The first backend is Undernet's cservice-api (`/irc/v1/sasl`); TOTP is the service's business (the
//! code rides at the end of the PLAIN password).
//!
//! **SASL always fails closed**: a transport error, a timeout, a non-2xx answer, an invalid answer (bad JSON, an
//! unknown `set` key, an account name ircu3 refuses) or a full queue is a `904`, logged with the request id and the
//! reason (never the password). Nothing is cached: every login asks. Requests share an [`Admission`]: at most
//! `max_inflight` at once, at most [`MAX_WAITING_VERIFICATIONS`] waiting, at most [`MAX_WAITING_PER_ADDR`] of those
//! from one address.
//!
//! Hot reload: a request in flight at a handover is recorded with its connection and attempt (`PendingAuth`) and
//! run again by the successor with the same request id (`{server}-{conn}-{attempt}`), so the service may see a
//! request twice and must answer both alike (it has no side effect a retry could double).

pub mod client;
pub mod wire;

#[cfg(test)]
pub(crate) mod fake;
#[cfg(test)]
mod tests;

use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ircu3_irc::remote::AccountLookupResult;
use ircu3_irc::sasl::{AuthRequest, AuthResult};
use serde::Deserialize;
use tracing::{info, warn};

use crate::auth::{
    Admission, AuthBackend, AuthContext, MAX_WAITING_PER_ADDR, MAX_WAITING_VERIFICATIONS,
};
use crate::runtime::BoxFuture;
use client::PolicyClient;
use wire::{SaslRequest, Verdict};

/// `timeout_ms` default: each endpoint attempt.
pub const DEFAULT_TIMEOUT_MS: u64 = 5_000;
/// Largest `timeout_ms` accepted.
const MAX_TIMEOUT_MS: u64 = 60_000;
/// `max_inflight` default: requests at the service at once.
pub const DEFAULT_MAX_INFLIGHT: usize = 64;
/// Largest `max_inflight` accepted.
const MAX_MAX_INFLIGHT: usize = 4096;
/// The path of the `authenticate` hook under an endpoint.
pub const SASL_PATH: &str = "/v1/sasl";

/// `[policy]` as written in `node.toml`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    /// Base URLs (e.g. `https://api.example.net:8443/irc`), replicas in order of preference.
    #[serde(default)]
    endpoints: Vec<String>,
    /// The certificate and key the node authenticates with; default the mesh `cert`/`key`.
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
    /// SHA-256 of the service's certificate (64 hex digits), or a list of them (rotation).
    server_cert_sha256: Option<OneOrMany>,
    /// SHA-256 of the service's public key (SubjectPublicKeyInfo DER, 64 hex digits), or a list of them (rotation).
    server_key_sha256: Option<OneOrMany>,
    /// PEM roots the service's certificate must chain to (for its host name).
    ca_file: Option<PathBuf>,
    /// Bearer token file (owner-only), only for a TLS-terminating proxy in front of the service.
    token_file: Option<PathBuf>,
    timeout_ms: Option<u64>,
    max_inflight: Option<usize>,
    /// The mechanisms offered: `PLAIN`, `EXTERNAL` (default both).
    sasl_mechanisms: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

/// The validated `[policy]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyConfig {
    pub endpoints: Vec<PolicyEndpoint>,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
    /// Pins of the service's certificate: its SHA-256 ...
    pub server_cert_sha256: Vec<[u8; 32]>,
    /// ... or the SHA-256 of its public key (`tls::cert_key_sha256`). Either kind matching admits it.
    pub server_key_sha256: Vec<[u8; 32]>,
    pub ca_file: Option<PathBuf>,
    pub token: Option<PolicyToken>,
    /// Per endpoint attempt.
    pub timeout: Duration,
    pub max_inflight: usize,
    pub sasl_plain: bool,
    pub sasl_external: bool,
}

/// One endpoint: where to connect and the path prefix of the hooks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEndpoint {
    /// As configured (for logs).
    pub url: String,
    pub https: bool,
    /// Host name or IP address (IPv6 without brackets).
    pub host: String,
    pub port: u16,
    /// The URL's path without a trailing `/` (`""` for none).
    pub path: String,
}

impl PolicyEndpoint {
    /// The `Host` header value.
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// A bearer token; never shown by `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct PolicyToken(String);

impl PolicyToken {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PolicyToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PolicyToken(<redacted>)")
    }
}

/// One kind of the service's pins (`field`): one string or a list, at most `MAX_PINS`, each 64 hex digits.
fn server_pins(
    field: &'static str,
    pins: Option<OneOrMany>,
) -> Result<Vec<[u8; 32]>, (&'static str, String)> {
    let pins = match pins {
        None => Vec::new(),
        Some(OneOrMany::One(s)) => vec![s],
        Some(OneOrMany::Many(v)) => v,
    };
    let max = ircu3_core::netconfig::MAX_PINS;
    if pins.len() > max {
        return Err((field, format!("{} pins, at most {max}", pins.len())));
    }
    pins.iter()
        .map(|p| {
            let mut out = [0u8; 32];
            hex::decode_to_slice(p, &mut out)
                .map(|()| out)
                .map_err(|_| (field, format!("{p:?}: must be 64 hex digits")))
        })
        .collect()
}

/// Validates `[policy]`; `cert`/`key` are the node's mesh certificate (the default client certificate). An error is
/// `(field, reason)`. `http://` endpoints are accepted only for loopback hosts, or in test-control builds.
pub fn policy_config(
    f: PolicyFile,
    cert: &Path,
    key: &Path,
) -> Result<PolicyConfig, (&'static str, String)> {
    if f.endpoints.is_empty() {
        return Err((
            "policy.endpoints",
            "at least one endpoint is required".into(),
        ));
    }
    let endpoints = f
        .endpoints
        .iter()
        .map(|e| endpoint(e).map_err(|why| ("policy.endpoints", format!("{e:?}: {why}"))))
        .collect::<Result<Vec<_>, _>>()?;
    for e in &endpoints {
        if !e.https && !loopback(&e.host) && !cfg!(feature = "test-control") {
            return Err((
                "policy.endpoints",
                format!(
                    "{:?}: http:// only to a loopback address (a sidecar); use https://",
                    e.url
                ),
            ));
        }
    }
    let server_cert_sha256 = server_pins("policy.server_cert_sha256", f.server_cert_sha256)?;
    let server_key_sha256 = server_pins("policy.server_key_sha256", f.server_key_sha256)?;
    if endpoints.iter().any(|e| e.https)
        && server_cert_sha256.is_empty()
        && server_key_sha256.is_empty()
        && f.ca_file.is_none()
    {
        return Err((
            "policy.server_cert_sha256",
            "https endpoints need the service's certificate pinned (server_cert_sha256 or server_key_sha256) or a \
             ca_file"
                .into(),
        ));
    }
    let (client_cert, client_key) = match (f.client_cert, f.client_key) {
        (Some(c), Some(k)) => (c, k),
        (None, None) => (cert.to_path_buf(), key.to_path_buf()),
        (Some(_), None) => {
            return Err(("policy.client_key", "required with client_cert".into()));
        }
        (None, Some(_)) => {
            return Err(("policy.client_cert", "required with client_key".into()));
        }
    };
    let token = f.token_file.as_deref().map(read_token).transpose()?;
    let timeout_ms = f.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
    if !(1..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(("policy.timeout_ms", format!("must be 1..={MAX_TIMEOUT_MS}")));
    }
    let max_inflight = f.max_inflight.unwrap_or(DEFAULT_MAX_INFLIGHT);
    if !(1..=MAX_MAX_INFLIGHT).contains(&max_inflight) {
        return Err((
            "policy.max_inflight",
            format!("must be 1..={MAX_MAX_INFLIGHT}"),
        ));
    }
    let mechanisms = f
        .sasl_mechanisms
        .unwrap_or_else(|| vec!["PLAIN".into(), "EXTERNAL".into()]);
    let (mut sasl_plain, mut sasl_external) = (false, false);
    for m in &mechanisms {
        match m.as_str() {
            "PLAIN" => sasl_plain = true,
            "EXTERNAL" => sasl_external = true,
            other => {
                return Err((
                    "policy.sasl_mechanisms",
                    format!("{other:?}: PLAIN or EXTERNAL"),
                ));
            }
        }
    }
    if !(sasl_plain || sasl_external) {
        return Err((
            "policy.sasl_mechanisms",
            "at least one of PLAIN, EXTERNAL".into(),
        ));
    }
    Ok(PolicyConfig {
        endpoints,
        client_cert,
        client_key,
        server_cert_sha256,
        server_key_sha256,
        ca_file: f.ca_file,
        token,
        timeout: Duration::from_millis(timeout_ms),
        max_inflight,
        sasl_plain,
        sasl_external,
    })
}

fn endpoint(s: &str) -> Result<PolicyEndpoint, String> {
    let uri: hyper::Uri = s.parse().map_err(|e| format!("not a URL: {e}"))?;
    let https = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => false,
        _ => return Err("the scheme must be https:// (or http:// for a loopback sidecar)".into()),
    };
    let authority = uri.authority().ok_or("no host")?;
    if authority.as_str().contains('@') {
        return Err("no user information in the URL (use mutual TLS, or token_file)".into());
    }
    let host = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if host.is_empty() {
        return Err("no host".into());
    }
    if uri.query().is_some() {
        return Err("no query string".into());
    }
    Ok(PolicyEndpoint {
        url: s.to_string(),
        https,
        port: uri.port_u16().unwrap_or(if https { 443 } else { 80 }),
        host,
        path: uri.path().trim_end_matches('/').to_string(),
    })
}

fn loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// The token in `path`: the file must be owner-only (like a key), the token one line of visible ASCII.
fn read_token(path: &Path) -> Result<PolicyToken, (&'static str, String)> {
    let field = "policy.token_file";
    match crate::config::loose_mode(path) {
        Ok(Some(mode)) => {
            return Err((
                field,
                format!(
                    "{}: accessible by group or others (mode {mode:o}); chmod 600 it",
                    path.display()
                ),
            ));
        }
        Ok(None) => {}
        Err(e) => return Err((field, format!("{}: {e}", path.display()))),
    }
    let text =
        std::fs::read_to_string(path).map_err(|e| (field, format!("{}: {e}", path.display())))?;
    let token = text.trim();
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err((
            field,
            format!("{}: one token of visible ASCII expected", path.display()),
        ));
    }
    Ok(PolicyToken(token.to_string()))
}

/// The policy service as the [`AuthBackend`].
pub struct PolicyAuth {
    inner: Arc<Inner>,
}

struct Inner {
    client: PolicyClient,
    admission: Admission,
    /// This node's name (`server` in requests).
    server: String,
}

impl PolicyAuth {
    /// The backend for `cfg` on node `server`; loads the TLS material.
    pub fn new(cfg: &PolicyConfig, server: &str) -> anyhow::Result<PolicyAuth> {
        Ok(PolicyAuth {
            inner: Arc::new(Inner {
                client: PolicyClient::new(cfg)?,
                admission: Admission::new(
                    cfg.max_inflight,
                    MAX_WAITING_VERIFICATIONS,
                    MAX_WAITING_PER_ADDR,
                ),
                server: server.to_string(),
            }),
        })
    }

    #[cfg(test)]
    fn admission(&self) -> &Admission {
        &self.inner.admission
    }
}

impl AuthBackend for PolicyAuth {
    /// `GET <endpoint>/v1/account/{name}` ([`wire::account_answer`]); a transport error, a timeout or a full queue is
    /// unavailable.
    fn account_lookup(
        &self,
        name: String,
        request_id: String,
    ) -> BoxFuture<'static, AccountLookupResult> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let Some(_slot) = inner.admission.admit(None).await else {
                return AccountLookupResult::Unavailable("policy service queue full".into());
            };
            match inner
                .client
                .get(&wire::account_path(&name), &request_id)
                .await
            {
                Ok((status, body)) => {
                    let result = wire::account_answer(status.as_u16(), &body);
                    if let AccountLookupResult::Unavailable(why) = &result {
                        warn!(%request_id, "policy service account lookup refused ({why})");
                    }
                    result
                }
                Err(why) => {
                    warn!(%request_id, "policy service unavailable for an account lookup ({why})");
                    AccountLookupResult::Unavailable(why)
                }
            }
        })
    }

    fn authenticate(&self, req: AuthRequest, ctx: AuthContext) -> BoxFuture<'static, AuthResult> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let request_id = ctx.request_id.clone();
            // The slot is held for the whole exchange; dropping this future (cancel) frees it and drops the request.
            let Some(_slot) = inner.admission.admit(ctx.peer).await else {
                return AuthResult::Failure;
            };
            let external = matches!(req, AuthRequest::External { .. });
            let body = match serde_json::to_vec(&SaslRequest::new(&inner.server, &req, &ctx)) {
                Ok(b) => b,
                Err(e) => {
                    warn!(%request_id, "policy service: cannot encode the request: {e}; SASL fails");
                    return AuthResult::Failure;
                }
            };
            let answer = match inner.client.post(SASL_PATH, body, &request_id).await {
                Ok(a) => a,
                Err(why) => {
                    warn!(%request_id, "policy service unavailable ({why}); SASL fails closed");
                    return AuthResult::Failure;
                }
            };
            match wire::verdict(&answer, external) {
                Ok(Verdict::Allow {
                    account,
                    id,
                    flags,
                    oper,
                }) => AuthResult::Success {
                    account,
                    account_id: id,
                    account_flags: flags,
                    oper,
                },
                Ok(Verdict::Deny { reason }) => {
                    info!(
                        %request_id,
                        reason = %reason.as_deref().unwrap_or("").escape_debug(),
                        "policy service denied the SASL login"
                    );
                    AuthResult::Failure
                }
                Err(why) => {
                    warn!(%request_id, "policy service answer refused ({why}); SASL fails closed");
                    AuthResult::Failure
                }
            }
        })
    }
}
