//! `policyd`: a fake policy service for test networks, speaking the `authenticate` hook of docs/design/policy-api.md
//! exactly as Undernet's cservice-api serves it (`/irc/v1/sasl`, `/irc/v1/info`, `/irc/v1/account/{name}`), so the
//! harness exercises the
//! production code path of ircd (`[policy]`).
//!
//! - **Caller authentication**: mutual TLS 1.3; a client certificate is required and its SHA-256 must be one of
//!   `pins` (the members of the topology's signed network config), else the handshake fails.
//! - **Accounts** from the config (`[[account]]`, plaintext test passwords): [`test_accounts`] are the harness
//!   accounts `alice`, `bob`, `carol` (as `TEST_ACCOUNTS`), `dave` (TOTP) and `eve` (suspended).
//! - **SASL decoding** follows GNUWorld (`doXQSASL`, cservice-api `DecodeSASL`): PLAIN needs a non-empty authzid,
//!   authcid and password; with TOTP on the account, the password's last space-separated token is the code. EXTERNAL
//!   needs the client certificate's fingerprint and a username (`<username> [<TOTP code>]`); the certificate must be
//!   the account's. Operator grants (`oper_class`) ride on PLAIN only.
//! - **Answers**: `200 {v:1, decision:"allow", set:{account:{name,id}, oper?}}`, `200 {v:1, decision:"deny",
//!   reason}`, `400 {v:1, error}` for a malformed request.
//! - **Account lookups** (`GET <base>/v1/account/{name}`, service members' `account.lookup`): `200 {v:1,
//!   account:{name,id}}` for an account of the config (case-insensitive, its name as configured; a suspended one
//!   too), else `404 {v:1, error}`.
//! - **Test control** on a separate plain-HTTP listener (`control_listen`): `POST /_script` (`{delay_ms?, status?,
//!   hang?, times?}`: delay, fail with a status or never answer the next `times` SASL requests, every one without
//!   `times`; `{}` clears), `GET /_requests` (what was asked and decided).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use serde_json::json;

/// The base32 TOTP secret of the test account `dave` (RFC 6238, SHA-1, 30 s, 6 digits). Test-only.
pub const TEST_TOTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
/// The harness's policyd port (TLS) and control port (plain HTTP) inside its container.
pub const POLICYD_PORT: u16 = 8443;
pub const CONTROL_PORT: u16 = 8444;
/// The path prefix of the hooks, as cservice-api serves them.
pub const BASE_PATH: &str = "/irc";

/// `policyd.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicydConfig {
    pub listen: SocketAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_listen: Option<SocketAddr>,
    pub cert: PathBuf,
    pub key: PathBuf,
    #[serde(default = "base_path")]
    pub base_path: String,
    /// SHA-256 (hex) of the certificates that may call (the members).
    #[serde(default)]
    pub pins: Vec<String>,
    #[serde(default)]
    pub account: Vec<PolicydAccount>,
}

fn base_path() -> String {
    BASE_PATH.to_string()
}

/// One account.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicydAccount {
    pub name: String,
    #[serde(default)]
    pub id: u32,
    /// Plaintext: a fake service with test credentials.
    pub password: String,
    /// SHA-256 (hex) of the account's client certificate, for EXTERNAL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_sha256: Option<String>,
    /// Base32 TOTP secret: logins need the code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_secret: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suspended: bool,
    /// An operator grant with a PLAIN login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oper_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oper_scope: Option<String>,
}

impl std::fmt::Debug for PolicydAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicydAccount")
            .field("name", &self.name)
            .field("id", &self.id)
            .field("suspended", &self.suspended)
            .finish_non_exhaustive()
    }
}

/// The harness accounts: `TEST_ACCOUNTS` (`alice`, `bob`, `carol`), `dave` with TOTP ([`TEST_TOTP_SECRET`]) and
/// `eve`, suspended. Test-only credentials.
pub fn test_accounts() -> Vec<PolicydAccount> {
    let account = |name: &str, id: u32| PolicydAccount {
        name: name.to_string(),
        id,
        password: format!("{name}-secret"),
        cert_sha256: None,
        totp_secret: None,
        suspended: false,
        oper_class: None,
        oper_scope: None,
    };
    let mut accounts: Vec<PolicydAccount> = crate::topology::TEST_ACCOUNTS
        .iter()
        .zip(1..)
        .map(|((name, _), id)| account(name, id))
        .collect();
    accounts.push(PolicydAccount {
        totp_secret: Some(TEST_TOTP_SECRET.to_string()),
        ..account("dave", 4)
    });
    accounts.push(PolicydAccount {
        suspended: true,
        ..account("eve", 5)
    });
    accounts
}

/// The `authenticate` request.
#[derive(Debug, Clone, Deserialize)]
pub struct SaslRequest {
    pub v: u32,
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub server: String,
    pub conn: ConnInfo,
    #[serde(default)]
    pub user: UserInfo,
    pub sasl: SaslStep,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ConnInfo {
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub tls: Option<TlsInfo>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TlsInfo {
    #[serde(default)]
    pub cert_sha256: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct UserInfo {
    #[serde(default)]
    pub nick: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SaslStep {
    pub mechanism: String,
    #[serde(default)]
    pub step: u32,
    #[serde(default)]
    pub data: String,
}

/// A decision: the answer body, and the username and reason for the request log.
#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub body: serde_json::Value,
    pub username: String,
    pub reason: Option<String>,
}

fn deny(username: &str, reason: &str) -> Decision {
    Decision {
        body: json!({"v": 1, "decision": "deny", "reason": reason}),
        username: username.to_string(),
        reason: Some(reason.to_string()),
    }
}

/// GNUWorld's SASL decoding (cservice-api `DecodeSASL`): `(username, password)` or the deny reason.
pub fn decode_sasl(
    mechanism: &str,
    data: &str,
    fingerprint: Option<&str>,
) -> Result<(String, String), &'static str> {
    let data = if data == "+" { "" } else { data };
    match mechanism {
        "PLAIN" => {
            let raw = BASE64.decode(data).map_err(|_| "Invalid credentials")?;
            let mut parts = raw.splitn(3, |&b| b == 0);
            let (authzid, authcid, password) = (
                parts.next().unwrap_or_default(),
                parts.next().ok_or("Invalid credentials")?,
                parts.next().ok_or("Invalid credentials")?,
            );
            if authzid.is_empty() || authcid.is_empty() || password.is_empty() {
                return Err("Invalid credentials");
            }
            let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
            Ok((text(authcid), text(password)))
        }
        "EXTERNAL" => {
            if fingerprint.is_none_or(str::is_empty) {
                return Err("Client certificate required for SASL EXTERNAL authentication");
            }
            if data.is_empty() {
                return Err("Username required for SASL EXTERNAL authentication");
            }
            let raw = BASE64.decode(data).map_err(|_| "Invalid username")?;
            let text = String::from_utf8_lossy(&raw).into_owned();
            let mut tokens = text.split_whitespace();
            let username = tokens.next().ok_or("Invalid username")?.to_string();
            Ok((username, tokens.next().unwrap_or_default().to_string()))
        }
        _ => Err("unsupported mechanism"),
    }
}

/// RFC 6238 TOTP (HMAC-SHA-1, 6 digits) of `secret` (base32) for `counter` (unix time / 30).
pub fn totp(secret: &str, counter: u64) -> Option<u32> {
    let key = data_encoding::BASE32_NOPAD
        .decode(secret.trim_end_matches('=').to_ascii_uppercase().as_bytes())
        .ok()?;
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key);
    let mac = aws_lc_rs::hmac::sign(&key, &counter.to_be_bytes());
    let mac = mac.as_ref();
    let offset = usize::from(mac[mac.len() - 1] & 0x0f);
    let bin = u32::from_be_bytes([
        mac[offset] & 0x7f,
        mac[offset + 1],
        mac[offset + 2],
        mac[offset + 3],
    ]);
    Some(bin % 1_000_000)
}

/// `code` is `secret`'s TOTP at `unix` (one 30 s step of drift either way).
pub fn totp_ok(secret: &str, code: &str, unix: u64) -> bool {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(code) = code.parse::<u32>() else {
        return false;
    };
    let step = unix / 30;
    [step.saturating_sub(1), step, step + 1]
        .into_iter()
        .any(|c| totp(secret, c) == Some(code))
}

/// The decision on `req` against `accounts` at `unix` (seconds).
pub fn decide(accounts: &[PolicydAccount], req: &SaslRequest, unix: u64) -> Decision {
    let fingerprint = req
        .conn
        .tls
        .as_ref()
        .and_then(|t| t.cert_sha256.as_deref())
        .map(|f| f.replace(':', "").to_ascii_lowercase());
    let (username, secret) =
        match decode_sasl(&req.sasl.mechanism, &req.sasl.data, fingerprint.as_deref()) {
            Ok(u) => u,
            Err(reason) => return deny("", reason),
        };
    let Some(account) = accounts
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(&username))
    else {
        return deny(&username, "Invalid credentials");
    };
    let external = req.sasl.mechanism == "EXTERNAL";
    let ok = if external {
        let cert = account
            .cert_sha256
            .as_deref()
            .map(|c| c.replace(':', "").to_ascii_lowercase());
        cert.is_some()
            && cert == fingerprint
            && account
                .totp_secret
                .as_deref()
                .is_none_or(|s| totp_ok(s, &secret, unix))
    } else {
        match &account.totp_secret {
            // GNUWorld: with TOTP the password's last space-separated token is the code.
            Some(s) => secret
                .rsplit_once(' ')
                .is_some_and(|(pw, code)| pw == account.password && totp_ok(s, code, unix)),
            None => secret == account.password,
        }
    };
    if !ok {
        return deny(&username, "Invalid credentials");
    }
    if account.suspended {
        return deny(&username, "account suspended");
    }
    let mut set = json!({"account": {"name": account.name, "id": account.id}});
    if let Some(class) = account.oper_class.as_ref().filter(|_| !external) {
        let mut oper = json!({"class": class});
        if let Some(scope) = &account.oper_scope {
            oper["scope"] = json!(scope);
        }
        set["oper"] = oper;
    }
    Decision {
        body: json!({"v": 1, "decision": "allow", "set": set}),
        username,
        reason: None,
    }
}

/// `POST /_script`: what the next SASL requests get instead of a decision.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Script {
    /// Answer only after this long.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_ms: Option<u64>,
    /// Answer with this HTTP status (and no decision).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Never answer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hang: bool,
    /// For this many requests; every request when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub times: Option<u32>,
}

impl Script {
    fn is_empty(&self) -> bool {
        self.delay_ms.is_none() && self.status.is_none() && !self.hang
    }
}

/// One SASL request as `GET /_requests` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Logged {
    pub request_id: String,
    pub server: String,
    pub ip: String,
    pub nick: String,
    pub mechanism: String,
    pub username: String,
    /// `allow`, `deny`, `error` (400) or `scripted`.
    pub outcome: String,
    pub reason: Option<String>,
    /// SHA-256 of the caller's certificate.
    pub caller: Option<String>,
}

#[derive(Debug, Default)]
struct Shared {
    accounts: Vec<PolicydAccount>,
    script: Script,
    requests: Vec<Logged>,
}

type Ctx = Arc<Mutex<Shared>>;

/// The caller's certificate fingerprint, per connection.
#[derive(Debug, Clone)]
struct Caller(Option<String>);

fn error(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({"v": 1, "error": msg}))).into_response()
}

async fn info() -> Json<serde_json::Value> {
    Json(
        json!({"v": 1, "service": "policyd", "version": env!("CARGO_PKG_VERSION"), "mechanisms": ["PLAIN", "EXTERNAL"]}),
    )
}

async fn sasl(
    State(ctx): State<Ctx>,
    Extension(caller): Extension<Caller>,
    body: axum::body::Bytes,
) -> Response {
    let log = |ctx: &Ctx, entry: Logged| {
        ctx.lock()
            .unwrap_or_else(|e| e.into_inner())
            .requests
            .push(entry)
    };
    let req: SaslRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            log(
                &ctx,
                Logged {
                    request_id: String::new(),
                    server: String::new(),
                    ip: String::new(),
                    nick: String::new(),
                    mechanism: String::new(),
                    username: String::new(),
                    outcome: "error".into(),
                    reason: Some(e.to_string()),
                    caller: caller.0,
                },
            );
            return error(StatusCode::BAD_REQUEST, "invalid request");
        }
    };
    let entry = |outcome: &str, username: &str, reason: Option<String>| Logged {
        request_id: req.request_id.clone(),
        server: req.server.clone(),
        ip: req.conn.ip.clone(),
        nick: req.user.nick.clone(),
        mechanism: req.sasl.mechanism.clone(),
        username: username.to_string(),
        outcome: outcome.to_string(),
        reason,
        caller: caller.0.clone(),
    };
    if req.v != 1 || req.sasl.step != 0 {
        log(&ctx, entry("error", "", Some("version or step".into())));
        return error(StatusCode::BAD_REQUEST, "unsupported version or step");
    }
    let (script, decision) = {
        let mut shared = ctx.lock().unwrap_or_else(|e| e.into_inner());
        let script = shared.script.clone();
        if let Some(n) = shared.script.times.as_mut() {
            *n = n.saturating_sub(1);
            if *n == 0 {
                shared.script = Script::default();
            }
        }
        let unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        (script, decide(&shared.accounts, &req, unix))
    };
    if let Some(ms) = script.delay_ms {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
    if script.hang {
        log(
            &ctx,
            entry("scripted", &decision.username, Some("hang".into())),
        );
        std::future::pending::<()>().await;
    }
    if let Some(status) = script.status {
        log(
            &ctx,
            entry(
                "scripted",
                &decision.username,
                Some(format!("status {status}")),
            ),
        );
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        return error(status, "scripted failure");
    }
    let outcome = if decision.reason.is_some() {
        "deny"
    } else {
        "allow"
    };
    log(
        &ctx,
        entry(outcome, &decision.username, decision.reason.clone()),
    );
    Json(decision.body).into_response()
}

async fn account(
    State(ctx): State<Ctx>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Response {
    let shared = ctx.lock().unwrap_or_else(|e| e.into_inner());
    match shared
        .accounts
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(&name))
    {
        Some(a) => Json(json!({"v": 1, "account": {"name": a.name, "id": a.id}})).into_response(),
        None => error(StatusCode::NOT_FOUND, "no such account"),
    }
}

async fn set_script(State(ctx): State<Ctx>, Json(script): Json<Script>) -> StatusCode {
    let mut shared = ctx.lock().unwrap_or_else(|e| e.into_inner());
    shared.script = if script.is_empty() {
        Script::default()
    } else {
        script
    };
    StatusCode::NO_CONTENT
}

async fn requests(State(ctx): State<Ctx>) -> Json<Vec<Logged>> {
    Json(
        ctx.lock()
            .unwrap_or_else(|e| e.into_inner())
            .requests
            .clone(),
    )
}

/// The service's routes under `base`.
fn service_router(ctx: Ctx, base: &str) -> Router {
    let base = base.trim_end_matches('/');
    Router::new()
        .route(&format!("{base}/v1/info"), get(info))
        .route(&format!("{base}/v1/sasl"), post(sasl))
        .route(&format!("{base}/v1/account/{{name}}"), get(account))
        .with_state(ctx)
}

/// The test control routes.
fn control_router(ctx: Ctx) -> Router {
    Router::new()
        .route("/_script", post(set_script))
        .route("/_requests", get(requests))
        .with_state(ctx)
}

/// Accepts only client certificates whose SHA-256 is pinned.
#[derive(Debug)]
struct PinnedCallers {
    pins: Vec<[u8; 32]>,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::server::danger::ClientCertVerifier for PinnedCallers {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        use sha2::Digest as _;
        let digest: [u8; 32] = sha2::Sha256::digest(end_entity.as_ref()).into();
        if self.pins.contains(&digest) {
            Ok(rustls::server::danger::ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not supported".into()))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn acceptor(cfg: &PolicydConfig) -> anyhow::Result<tokio_rustls::TlsAcceptor> {
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let chain = CertificateDer::pem_file_iter(&cfg.cert)
        .and_then(|c| c.collect::<Result<Vec<_>, _>>())
        .with_context(|| format!("{}: certificate", cfg.cert.display()))?;
    let key = PrivateKeyDer::from_pem_file(&cfg.key)
        .with_context(|| format!("{}: key", cfg.key.display()))?;
    let pins = cfg
        .pins
        .iter()
        .map(|p| {
            let mut out = [0u8; 32];
            hex::decode_to_slice(p, &mut out).with_context(|| format!("pin {p:?}"))?;
            Ok(out)
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(PinnedCallers {
        pins,
        algorithms: provider.signature_verification_algorithms,
    });
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .context("certificate and key")?;
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

/// A running policyd: its addresses; dropping it stops it.
pub struct Policyd {
    pub addr: SocketAddr,
    pub control: Option<SocketAddr>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Policyd {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// Binds and serves `cfg` until dropped.
pub async fn start(cfg: &PolicydConfig) -> anyhow::Result<Policyd> {
    let acceptor = acceptor(cfg)?;
    let ctx: Ctx = Arc::new(Mutex::new(Shared {
        accounts: cfg.account.clone(),
        ..Shared::default()
    }));
    let listener = tokio::net::TcpListener::bind(cfg.listen)
        .await
        .with_context(|| format!("binding {}", cfg.listen))?;
    let addr = listener.local_addr()?;
    let router = service_router(Arc::clone(&ctx), &cfg.base_path);
    let mut tasks = vec![tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                continue;
            };
            let (acceptor, router) = (acceptor.clone(), router.clone());
            tokio::spawn(async move {
                // A caller that is not pinned fails here (the handshake).
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let caller = tls
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .map(|c| {
                        use sha2::Digest as _;
                        hex::encode(sha2::Sha256::digest(c.as_ref()))
                    });
                let service = hyper_util::service::TowerToHyperService::new(
                    router.layer(Extension(Caller(caller))),
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                    .await;
            });
        }
    })];
    let control = match cfg.control_listen {
        Some(a) => {
            let l = tokio::net::TcpListener::bind(a)
                .await
                .with_context(|| format!("binding {a}"))?;
            let control = l.local_addr()?;
            let app = control_router(ctx);
            tasks.push(tokio::spawn(async move {
                let _ = axum::serve(l, app).await;
            }));
            Some(control)
        }
        None => None,
    };
    Ok(Policyd {
        addr,
        control,
        tasks,
    })
}

#[cfg(test)]
mod tests;
