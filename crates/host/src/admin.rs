//! Admin HTTP/JSON API (`/state`, `/summary`, `/lookup/*`, `/network-config`, `/network-chain`, `/upgrade`, `/metrics` when
//! `[metrics] on_admin` is set (`crate::metrics`), and under `test-control`: `/audit`, `/inject`, `/clock`,
//! `/clients`, `/trace`, `/links/drop`).
//!
//! **Exposure.** `/state` returns the whole merged state: every user's nick, ident, real host and
//! IP-derived host, account, away message, every channel with its key and ban lists, plus the
//! mesh topology and counters. Keep the listener on loopback (the reference config uses
//! `127.0.0.1:8080`) or a private network, and set `admin_token` in `node.toml` to require
//! `Authorization: Bearer <token>` on every endpoint (unknown paths included); a request without
//! the right token gets `401 {"error":"unauthorized"}`. The token is compared in constant time.
//! `node.toml` is refused when `admin_listen` is not a loopback address and `admin_token` is not set.
//! `network_chain_token` (only with `admin_token`) is a second token that reaches `GET /network-chain` and nothing
//! else ([`with_tokens`]), for a service that follows the signed network config.
//!
//! **Browsers** ([`harden`]): a page a browser loads must not be able to drive the API (DNS rebinding, cross-site
//! `POST`s): a request whose `Host` is not an IP literal or `localhost`, or that carries an `Origin` header, gets
//! `403`; a `POST` without `Content-Type: application/json` gets `415`. At most [`STATE_CONCURRENCY`] `/state`
//! requests are served at once (others wait up to [`STATE_QUEUE_WAIT`], then `503`), and a connection must send a
//! request's headers within [`HEADER_READ_TIMEOUT`].
//!
//! - `GET /state` → `NodeSnapshot` as JSON.
//! - `GET /summary` → `summary::Summary`: a compact view of the snapshot (identity, health,
//!   links, reachable/excluded servers, network config version and members, users and channels;
//!   no state internals, chain, seq vectors, frontier or archive), cheap to poll every second. Per link end, as far as
//!   this server knows it: its own hold-downs (`link_holds`: an operator `SQUIT` or flap damping, with the time left)
//!   and the peers it dials and fails to reach (`dials`: failures in a row, the latest error, since when).
//!   `?brief=true` leaves out the user and channel lists (`summary::summarize_brief`). Built in the node from its
//!   live state (`Node::summary`), without the copy of the state `/state` makes. `version` is this server's version
//!   string and each `mesh` server's `version` the one it reports (`None` while unknown).
//! - `GET /lookup/users?q=<mask>`, `GET /lookup/channels?q=<mask>`, `GET /lookup/channel?name=<#chan>` (each with
//!   `limit` and `cursor`): a page of the matching users or channels, or one channel and a page of its members, read
//!   from the state in place with bounded work per request ([`lookup`]).
//! - `GET /network-config` → `{"head": "<64 hex>", "version": <n>, "config": <NetConfig>}`: the running network
//!   config (`State::network`) and the id of the chain entry it is the config of, the head of `GET /network-chain`;
//!   the head is also the strong `ETag` (`"<64 hex>"`). `404 {"error":"no signed network config"}` before any config
//!   was signed.
//! - `POST /network-config` with a signed config (`netadmin::SignedConfig`, as
//!   `ircd network sign` writes it) → `Input::ProposeNetworkConfig`; waits
//!   up to `ack_timeout_ms + 500` ms. `200 {"accepted":true,"confirmed":true,"origin","seq"}`,
//!   `202` the same with `"confirmed":false` (no ack in time; the event stands), `409
//!   {"accepted":false,"error":<reason>}` when the node refuses it ("no majority", "bad
//!   signature", "not newer", …). This endpoint is compiled into every build: the admin's
//!   signature is what authorizes a change, not access to the admin listener (which should stay
//!   on loopback or a private network, behind `admin_token`, all the same).
//!
//!   **Lost updates.** `If-Match: "<head>"` (the `ETag` of the config the change was made against) or
//!   `If-None-Match: *` (a network's first config) makes the post a compare-and-swap: the node refuses it unless its
//!   chain head is still that one (no config at all for `*`), checked in the same step that creates the event
//!   (`ExpectHead`). A stale one gets `412 {"accepted":false,"error":"stale","head":"<64 hex>"|null}` with the head
//!   the node holds now (also as `ETag`); a malformed precondition gets `400`. Without either header nothing is
//!   checked, as before. The check is made at the member posted to only: a config posted at another member at the
//!   same moment can still come first; read `GET /network-chain` afterwards to see whether the new entry's parent is
//!   the expected head.
//! - `GET /network-chain` → `{"chain": [<ChainEntry>, …]}`, the head's id as `ETag`: the node's signed network
//!   config chain (`State::network_chain`) exactly as it holds it, the form a seed serves a joining member and `ircd network verify`
//!   takes; `{"chain": []}` before any config was signed. Only admin-signed configs and what is verified with them
//!   (parent links, quorum proofs, merge entries recomputed by every verifier), nothing private. The endpoint is
//!   untrusted transport: a reader trusts the chain only after verifying it against the network admin key
//!   (`netconfig::verify_chain_rooted`, `ircd network verify`). It is still guarded like the rest (the member list,
//!   pins and addresses are not public: a seed serves them to members only); `network_chain_token` reaches it alone.
//! - `GET /audit?since=<n>` → `AuditPage` (`test-control` only).
//! - `POST /inject` with an `InjectOp` body (`test-control` only): waits up to
//!   `ack_timeout_ms + 500` ms; `200` confirmed, `202` ack timeout, `503` refused or not ready.
//! - `POST /clock` with `{"offset_ms": <i64>}` → `200 {}` (`test-control` only).
//! - `GET /clients` → every client connection as a JSON array of `ClientInfo` (`test-control`
//!   only).
//! - `GET /trace` → `{"frames": <bool>, "full": <bool>}`, the mesh frame tracing settings
//!   (`crate::trace`); `POST /trace` with `{"frames": <bool>, "full": <bool>}` (a key left out
//!   keeps its value) switches them and answers with the new settings (`test-control` only:
//!   traces show private messages).
//! - `POST /links/drop` with `{"peer": "<member>"}` (or `{}`, or no body, for every link) closes
//!   those mesh links at once, without flushing, so that the dialling side redials them with a
//!   fresh handshake; answers `{"dropped": [{"link": <id>, "peer": <member>}, …]}`
//!   (`test-control` only).
//! - `POST /upgrade` (body optional: `{"allow_rules_downgrade": <bool>}`, plus `"fault": <name>` in `test-control`
//!   builds) starts a hot reload of the binary (`crate::handover::upgrade`) → `202 {"id": <id>}`, or `409
//!   {"error", "id"}` while one runs. `GET /upgrade/status` → `UpgradeStatus`: `state` (`idle`, `running`,
//!   `succeeded`, `failed`), the latest `id`, `phase`, `error`, the answering process's `pid`, `build` (the build id
//!   the upgrade checks compare) and `version` (its version string, `ircu3_version::VERSION`), start and end times,
//!   and `last_upgrade` (`{unix_ms, freeze_ms}` of the upgrade that started this process). The process
//!   answering changes with a successful upgrade: the successor reports `succeeded` with the same id. Compiled into
//!   every build, like `/network-config`.
//! - Malformed bodies or queries → `400 {"error": …}`; a stopped node → `503 {"error": …}`;
//!   any other path → `404 {"error":"not found"}`; a known path with the wrong method → `405`.
//!
//! Without the `test-control` feature the test endpoints are not compiled in at all, so they
//! answer like any unknown path.

use std::future::Future;
use std::io;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use ircu3_core::netconfig::{self, ChainEntry, EntryId, NetConfig};
use ircu3_irc::conn::Lusers;
use ircu3_node::io::{ExpectHead, NodeSnapshot};
use ircu3_node::summary::Overview;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;

use crate::config::AdminToken;
use crate::handover::upgrade::{UpgradeOptions, Upgrades};
use crate::netadmin::SignedConfig;
use crate::runtime::{InjectOutcome, NetworkHead, RuntimeHandle, RuntimeStopped};
#[cfg(feature = "test-control")]
use ircu3_irc::server::ClientInfo;
#[cfg(feature = "test-control")]
use ircu3_node::io::{AuditPage, InjectOp};
use lookup::{Lookup, LookupAnswer};

#[cfg(feature = "test-control")]
use crate::runtime::DroppedLink;
#[cfg(feature = "test-control")]
use crate::trace::TraceSettings;

pub mod lookup;

/// Extra time `/inject` waits beyond `ack_timeout_ms` for the node's final word.
pub const INJECT_GRACE: Duration = Duration::from_millis(500);

/// What the admin API needs from a node; implemented by [`RuntimeHandle`] and by test stubs.
pub trait NodeApi: Clone + Send + Sync + 'static {
    fn snapshot(&self) -> impl Future<Output = Result<NodeSnapshot, RuntimeStopped>> + Send;

    /// The node's summary and overview (`/summary`, `/metrics`), without a copy of its state; with `lists`, the
    /// summary carries the user and channel lists.
    fn overview(
        &self,
        lists: bool,
    ) -> impl Future<Output = Result<Overview, RuntimeStopped>> + Send;

    /// The peers this server dials and has failed to reach (`Summary::dials`); none by default.
    fn dial_failures(&self) -> Vec<ircu3_node::summary::SummaryDial> {
        Vec::new()
    }

    /// The node's signed network config chain (`State::network_chain`).
    fn network_chain(&self)
    -> impl Future<Output = Result<Vec<ChainEntry>, RuntimeStopped>> + Send;

    /// The server's `LUSERS` counts (the metrics endpoint's local client count).
    fn lusers(&self) -> impl Future<Output = Result<Lusers, RuntimeStopped>> + Send;

    /// Answers a `/lookup/*` request from the node's state ([`lookup`]).
    fn lookup(
        &self,
        query: Lookup,
    ) -> impl Future<Output = Result<LookupAnswer, RuntimeStopped>> + Send;

    /// The running network config and its chain head id; `None` before any config was signed.
    fn network_head(
        &self,
    ) -> impl Future<Output = Result<Option<NetworkHead>, RuntimeStopped>> + Send;

    /// Proposes a signed network config, refused as "stale" unless the chain head is `expect_head` (when given),
    /// waiting at most `wait` for the outcome.
    fn propose_network(
        &self,
        config: NetConfig,
        signature: Vec<u8>,
        expect_head: Option<ExpectHead>,
        wait: Duration,
    ) -> impl Future<Output = Result<InjectOutcome, RuntimeStopped>> + Send;

    #[cfg(feature = "test-control")]
    fn audit(&self, since: u64) -> impl Future<Output = Result<AuditPage, RuntimeStopped>> + Send;

    /// Injects `op`, waiting at most `wait` for the outcome.
    #[cfg(feature = "test-control")]
    fn inject(
        &self,
        op: InjectOp,
        wait: Duration,
    ) -> impl Future<Output = Result<InjectOutcome, RuntimeStopped>> + Send;

    #[cfg(feature = "test-control")]
    fn set_clock_offset_ms(&self, offset_ms: i64);

    #[cfg(feature = "test-control")]
    fn clients(&self) -> impl Future<Output = Result<Vec<ClientInfo>, RuntimeStopped>> + Send;

    #[cfg(feature = "test-control")]
    fn trace(&self) -> TraceSettings;

    #[cfg(feature = "test-control")]
    fn set_trace(&self, settings: TraceSettings);

    /// Closes the mesh links to `peer` (every link if `None`).
    #[cfg(feature = "test-control")]
    fn drop_links(
        &self,
        peer: Option<String>,
    ) -> impl Future<Output = Result<Vec<DroppedLink>, RuntimeStopped>> + Send;
}

impl NodeApi for RuntimeHandle {
    fn snapshot(&self) -> impl Future<Output = Result<NodeSnapshot, RuntimeStopped>> + Send {
        RuntimeHandle::snapshot(self)
    }

    fn overview(
        &self,
        lists: bool,
    ) -> impl Future<Output = Result<Overview, RuntimeStopped>> + Send {
        RuntimeHandle::overview(self, lists)
    }

    fn dial_failures(&self) -> Vec<ircu3_node::summary::SummaryDial> {
        RuntimeHandle::dial_failures(self)
    }

    fn network_chain(
        &self,
    ) -> impl Future<Output = Result<Vec<ChainEntry>, RuntimeStopped>> + Send {
        RuntimeHandle::network_chain(self)
    }

    fn network_head(
        &self,
    ) -> impl Future<Output = Result<Option<NetworkHead>, RuntimeStopped>> + Send {
        RuntimeHandle::network_head(self)
    }

    fn lusers(&self) -> impl Future<Output = Result<Lusers, RuntimeStopped>> + Send {
        RuntimeHandle::lusers(self)
    }

    fn lookup(
        &self,
        query: Lookup,
    ) -> impl Future<Output = Result<LookupAnswer, RuntimeStopped>> + Send {
        RuntimeHandle::lookup(self, query)
    }

    fn propose_network(
        &self,
        config: NetConfig,
        signature: Vec<u8>,
        expect_head: Option<ExpectHead>,
        wait: Duration,
    ) -> impl Future<Output = Result<InjectOutcome, RuntimeStopped>> + Send {
        self.propose_network_expecting(config, signature, expect_head, wait)
    }

    #[cfg(feature = "test-control")]
    fn audit(&self, since: u64) -> impl Future<Output = Result<AuditPage, RuntimeStopped>> + Send {
        RuntimeHandle::audit(self, since)
    }

    #[cfg(feature = "test-control")]
    fn inject(
        &self,
        op: InjectOp,
        wait: Duration,
    ) -> impl Future<Output = Result<InjectOutcome, RuntimeStopped>> + Send {
        self.inject_within(op, wait)
    }

    #[cfg(feature = "test-control")]
    fn set_clock_offset_ms(&self, offset_ms: i64) {
        RuntimeHandle::set_clock_offset_ms(self, offset_ms);
    }

    #[cfg(feature = "test-control")]
    fn clients(&self) -> impl Future<Output = Result<Vec<ClientInfo>, RuntimeStopped>> + Send {
        RuntimeHandle::clients(self)
    }

    #[cfg(feature = "test-control")]
    fn trace(&self) -> TraceSettings {
        RuntimeHandle::trace(self)
    }

    #[cfg(feature = "test-control")]
    fn set_trace(&self, settings: TraceSettings) {
        RuntimeHandle::set_trace(self, settings);
    }

    #[cfg(feature = "test-control")]
    fn drop_links(
        &self,
        peer: Option<String>,
    ) -> impl Future<Output = Result<Vec<DroppedLink>, RuntimeStopped>> + Send {
        RuntimeHandle::drop_links(self, peer)
    }
}

#[derive(Clone)]
struct AppState<N> {
    node: N,
    inject_wait: Duration,
}

/// The admin routes for `node`; `/inject` and `/network-config` wait `ack_timeout_ms` +
/// [`INJECT_GRACE`].
pub fn router<N: NodeApi>(node: N, ack_timeout_ms: u64) -> Router {
    let routes = Router::new()
        .route(
            "/state",
            get(state::<N>).route_layer(axum::middleware::from_fn_with_state(
                Limit::new(STATE_CONCURRENCY, STATE_QUEUE_WAIT),
                limited,
            )),
        )
        .route("/summary", get(summary::<N>))
        .route("/lookup/users", get(lookup_users::<N>))
        .route("/lookup/channels", get(lookup_channels::<N>))
        .route("/lookup/channel", get(lookup_channel::<N>))
        .route(
            "/network-config",
            get(running_config::<N>).post(network_config::<N>),
        )
        .route(NETWORK_CHAIN_PATH, get(network_chain::<N>));
    #[cfg(feature = "test-control")]
    let routes = {
        routes
            .route("/audit", get(control::audit::<N>))
            .route("/inject", post(control::inject::<N>))
            .route("/clock", post(control::clock::<N>))
            .route("/clients", get(control::clients::<N>))
            .route(
                "/trace",
                get(control::trace::<N>).post(control::set_trace::<N>),
            )
            .route("/links/drop", post(control::drop_links::<N>))
    };
    routes
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .with_state(AppState {
            node,
            inject_wait: Duration::from_millis(ack_timeout_ms).saturating_add(INJECT_GRACE),
        })
}

/// The path of the signed network config chain, the one path `network_chain_token` reaches.
pub const NETWORK_CHAIN_PATH: &str = "/network-chain";

/// `router` behind the bearer token check when `admin` is set; unchanged otherwise. The check covers every request,
/// unknown paths and wrong methods included. `chain` (`network_chain_token`) is accepted too, for `GET /network-chain`
/// alone; without `admin` it guards nothing (config loading refuses that combination).
pub fn with_tokens(
    router: Router,
    admin: Option<&AdminToken>,
    chain: Option<&AdminToken>,
) -> Router {
    let digest = |t: &AdminToken| -> [u8; 32] { Sha256::digest(t.0.as_bytes()).into() };
    match admin {
        None => router,
        Some(t) => router.layer(axum::middleware::from_fn_with_state(
            Tokens {
                admin: digest(t),
                chain: chain.map(digest),
            },
            require_token,
        )),
    }
}

/// SHA-256 digests of the admin token and of the optional chain-only token.
#[derive(Clone, Copy)]
struct Tokens {
    admin: [u8; 32],
    chain: Option<[u8; 32]>,
}

/// Lets the request through if it carries `Authorization: Bearer <token>` whose SHA-256 is
/// the admin token's, or the chain token's for `GET /network-chain`. Comparing digests in constant time hides the
/// token's length and contents.
async fn require_token(State(tokens): State<Tokens>, req: Request, next: Next) -> Response {
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| -> [u8; 32] { Sha256::digest(token.trim().as_bytes()).into() });
    let chain_request =
        req.method() == axum::http::Method::GET && req.uri().path() == NETWORK_CHAIN_PATH;
    let ok = presented.is_some_and(|digest| {
        let admin = bool::from(digest.ct_eq(&tokens.admin));
        let chain = chain_request
            && tokens
                .chain
                .is_some_and(|chain| bool::from(digest.ct_eq(&chain)));
        admin || chain
    });
    if ok {
        return next.run(req).await;
    }
    let mut resp = error(StatusCode::UNAUTHORIZED, "unauthorized");
    resp.headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    resp
}

/// `router` refusing what a browser could be made to send it (DNS rebinding, cross-site requests): a request whose
/// `Host` is not an IP literal or `localhost` gets `403`, as does any request with an `Origin` header; a `POST`
/// without `Content-Type: application/json` gets `415`. Covers every path.
pub fn harden(router: Router) -> Router {
    router.layer(axum::middleware::from_fn(browser_guard))
}

async fn browser_guard(req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok());
    if !host.is_some_and(allowed_host) {
        return error(
            StatusCode::FORBIDDEN,
            "Host must be an IP address or localhost",
        );
    }
    if req.headers().contains_key(header::ORIGIN) {
        return error(
            StatusCode::FORBIDDEN,
            "cross-origin requests are not served",
        );
    }
    if req.method() == axum::http::Method::POST {
        let json = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"));
        if !json {
            return error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "POST needs Content-Type: application/json",
            );
        }
    }
    next.run(req).await
}

/// Whether `host` (a `Host` header: host, optional `:port`) names an IP literal or `localhost`.
fn allowed_host(host: &str) -> bool {
    let port_ok = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    if let Some(rest) = host.strip_prefix('[') {
        let Some((v6, after)) = rest.split_once(']') else {
            return false;
        };
        return v6.parse::<std::net::Ipv6Addr>().is_ok()
            && (after.is_empty() || after.strip_prefix(':').is_some_and(port_ok));
    }
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port_ok(port) => name,
        Some(_) => return false,
        None => host,
    };
    name.parse::<std::net::Ipv4Addr>().is_ok() || name.eq_ignore_ascii_case("localhost")
}

/// `/state` requests served at once; more wait.
pub const STATE_CONCURRENCY: usize = 2;
/// How long a `/state` request waits for its turn before `503`.
pub const STATE_QUEUE_WAIT: Duration = Duration::from_secs(5);

/// The state of [`limited`]: at most `permits` requests at once, a request waiting longer than `wait` gets `503`.
#[derive(Clone)]
struct Limit {
    permits: Arc<tokio::sync::Semaphore>,
    wait: Duration,
}

impl Limit {
    fn new(max: usize, wait: Duration) -> Limit {
        Limit {
            permits: Arc::new(tokio::sync::Semaphore::new(max)),
            wait,
        }
    }
}

/// Runs the request once a [`Limit`] permit is free, or answers `503` after its wait.
async fn limited(State(limit): State<Limit>, req: Request, next: Next) -> Response {
    match tokio::time::timeout(limit.wait, limit.permits.acquire_owned()).await {
        Ok(Ok(_permit)) => next.run(req).await,
        _ => error(StatusCode::SERVICE_UNAVAILABLE, "busy; retry later"),
    }
}

/// How long a connection may take to send a request's headers (also bounds an idle keep-alive connection).
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Serves `router` on `listener` until `shutdown` resolves, then lets requests in progress finish.
pub async fn serve(
    listener: TcpListener,
    router: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    serve_with(listener, router, shutdown, HEADER_READ_TIMEOUT).await
}

/// [`serve`] with a header read timeout of `header_timeout` (HTTP/1.1 only).
async fn serve_with(
    listener: TcpListener,
    router: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
    header_timeout: Duration,
) -> io::Result<()> {
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let mut conns = tokio::task::JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        let tcp = tokio::select! {
            r = listener.accept() => match r {
                Ok((tcp, _)) => tcp,
                Err(e) => {
                    // E.g. out of file descriptors: do not spin.
                    tracing::warn!(error = %e, "admin accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            () = &mut shutdown => break,
        };
        while conns.try_join_next().is_some() {}
        let service = hyper_util::service::TowerToHyperService::new(router.clone());
        let mut stopping = stopping.clone();
        conns.spawn(async move {
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(header_timeout);
            let conn = builder.serve_connection(hyper_util::rt::TokioIo::new(tcp), service);
            tokio::pin!(conn);
            tokio::select! {
                _ = conn.as_mut() => {}
                () = async { let _ = stopping.wait_for(|&s| s).await; } => {
                    conn.as_mut().graceful_shutdown();
                    let _ = conn.await;
                }
            }
        });
    }
    drop(listener);
    stop.send_replace(true);
    while conns.join_next().await.is_some() {}
    Ok(())
}

fn error(status: StatusCode, message: impl std::fmt::Display) -> Response {
    (status, axum::Json(json!({ "error": message.to_string() }))).into_response()
}

pub(crate) fn stopped(e: RuntimeStopped) -> Response {
    error(StatusCode::SERVICE_UNAVAILABLE, e)
}

async fn state<N: NodeApi>(State(app): State<AppState<N>>) -> Response {
    match app.node.snapshot().await {
        Ok(snapshot) => axum::Json(snapshot).into_response(),
        Err(e) => stopped(e),
    }
}

/// The query string of `GET /summary`.
#[derive(serde::Deserialize)]
struct SummaryParams {
    /// Leave out the user and channel lists (`summary::summarize_brief`).
    #[serde(default)]
    brief: bool,
}

async fn summary<N: NodeApi>(
    State(app): State<AppState<N>>,
    params: Result<axum::extract::Query<SummaryParams>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let brief = match params {
        Ok(axum::extract::Query(p)) => p.brief,
        Err(e) => return error(StatusCode::BAD_REQUEST, e.body_text()),
    };
    match app.node.overview(!brief).await {
        Ok(overview) => {
            let mut summary = overview.summary;
            summary.dials = app.node.dial_failures();
            axum::Json(summary).into_response()
        }
        Err(e) => stopped(e),
    }
}

async fn network_chain<N: NodeApi>(State(app): State<AppState<N>>) -> Response {
    match app.node.network_chain().await {
        Ok(chain) => with_etag(
            axum::Json(json!({ "chain": chain })).into_response(),
            netconfig::chain_head_id(&chain),
        ),
        Err(e) => stopped(e),
    }
}

/// The query string of the `/lookup/*` endpoints.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LookupParams {
    q: Option<String>,
    name: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
    /// `/lookup/users`: `false` matches a `nick!user@host` mask against the shown host only.
    real: Option<bool>,
}

/// The validated parts of [`LookupParams`] every lookup has: the text, the limit and the decoded cursor.
fn lookup_params(
    params: Result<axum::extract::Query<LookupParams>, axum::extract::rejection::QueryRejection>,
    text: fn(&LookupParams) -> Option<&String>,
    what: &str,
) -> Result<(LookupParams, String, usize, Option<String>), Response> {
    let axum::extract::Query(p) =
        params.map_err(|e| error(StatusCode::BAD_REQUEST, e.body_text()))?;
    let t = text(&p).map(|t| t.trim()).unwrap_or_default().to_string();
    if t.is_empty() {
        return Err(error(
            StatusCode::BAD_REQUEST,
            format!("{what} is required"),
        ));
    }
    if t.len() > lookup::MAX_QUERY {
        return Err(error(
            StatusCode::BAD_REQUEST,
            format!("{what} is longer than {} bytes", lookup::MAX_QUERY),
        ));
    }
    let limit = match p.limit {
        None => lookup::DEFAULT_LIMIT,
        Some(n @ 1..=lookup::MAX_LIMIT) => n,
        Some(_) => {
            return Err(error(
                StatusCode::BAD_REQUEST,
                format!("limit must be 1 to {}", lookup::MAX_LIMIT),
            ));
        }
    };
    // The cursor is the hex of the casefolded key to resume after: opaque to clients, safe in any URL.
    let after = match &p.cursor {
        None => None,
        Some(c) => Some(
            hex::decode(c)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .ok_or_else(|| error(StatusCode::BAD_REQUEST, "bad cursor"))?,
        ),
    };
    Ok((p, t, limit, after))
}

fn encode_cursor(next: &mut Option<String>) {
    if let Some(n) = next {
        *n = hex::encode(n.as_bytes());
    }
}

async fn run_lookup<N: NodeApi>(app: &AppState<N>, query: Lookup) -> Response {
    match app.node.lookup(query).await {
        Ok(LookupAnswer::Users(mut page)) => {
            encode_cursor(&mut page.next);
            axum::Json(page).into_response()
        }
        Ok(LookupAnswer::Channels(mut page)) => {
            encode_cursor(&mut page.next);
            axum::Json(page).into_response()
        }
        Ok(LookupAnswer::Channel(Some(mut detail))) => {
            encode_cursor(&mut detail.next);
            axum::Json(detail).into_response()
        }
        Ok(LookupAnswer::Channel(None)) => error(StatusCode::NOT_FOUND, "no such channel"),
        Err(e) => stopped(e),
    }
}

/// `GET /lookup/users?q=<mask>&limit=<n>&cursor=<c>&real=<bool>`.
async fn lookup_users<N: NodeApi>(
    State(app): State<AppState<N>>,
    params: Result<axum::extract::Query<LookupParams>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let (p, mask, limit, after) = match lookup_params(params, |p| p.q.as_ref(), "q") {
        Ok(v) => v,
        Err(r) => return r,
    };
    let query = lookup::UserQuery {
        mask,
        limit,
        after,
        match_real: p.real.unwrap_or(true),
    };
    run_lookup(&app, Lookup::Users(query)).await
}

/// `GET /lookup/channels?q=<mask>&limit=<n>&cursor=<c>`.
async fn lookup_channels<N: NodeApi>(
    State(app): State<AppState<N>>,
    params: Result<axum::extract::Query<LookupParams>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let (_, mask, limit, after) = match lookup_params(params, |p| p.q.as_ref(), "q") {
        Ok(v) => v,
        Err(r) => return r,
    };
    let query = lookup::ChannelQuery { mask, limit, after };
    run_lookup(&app, Lookup::Channels(query)).await
}

/// `GET /lookup/channel?name=<#chan>&limit=<n>&cursor=<c>`.
async fn lookup_channel<N: NodeApi>(
    State(app): State<AppState<N>>,
    params: Result<axum::extract::Query<LookupParams>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let (_, name, limit, after) = match lookup_params(params, |p| p.name.as_ref(), "name") {
        Ok(v) => v,
        Err(r) => return r,
    };
    let query = lookup::MemberQuery { name, limit, after };
    run_lookup(&app, Lookup::Channel(query)).await
}

/// `resp` with `ETag: "<head>"` when there is a head.
fn with_etag(mut resp: Response, head: Option<EntryId>) -> Response {
    if let Some(value) = head.and_then(|h| HeaderValue::from_str(&etag(h)).ok()) {
        resp.headers_mut().insert(header::ETAG, value);
    }
    resp
}

/// The strong entity tag of a chain head: its id in 64 lowercase hex digits, quoted.
pub fn etag(head: EntryId) -> String {
    format!("\"{}\"", hex::encode(head.0))
}

/// `GET /network-config`: the running config and its chain head.
async fn running_config<N: NodeApi>(State(app): State<AppState<N>>) -> Response {
    match app.node.network_head().await {
        Ok(Some(NetworkHead { head, config })) => {
            let body = json!({
                "head": hex::encode(head.0),
                "version": config.version,
                "config": config,
            });
            with_etag(axum::Json(body).into_response(), Some(head))
        }
        Ok(None) => error(StatusCode::NOT_FOUND, "no signed network config"),
        Err(e) => stopped(e),
    }
}

/// The precondition of a `POST /network-config`: `If-Match: "<head>"` (the chain head the config was edited
/// against) or `If-None-Match: *` (no config yet); `None` without either. `Err` names what is malformed.
fn expected_head(headers: &axum::http::HeaderMap) -> Result<Option<ExpectHead>, String> {
    let one = |name: header::HeaderName| -> Result<Option<String>, String> {
        let mut values = headers.get_all(&name).iter();
        let Some(value) = values.next() else {
            return Ok(None);
        };
        if values.next().is_some() {
            return Err(format!("{name}: one value only"));
        }
        let text = value
            .to_str()
            .map_err(|_| format!("{name}: not ASCII text"))?;
        Ok(Some(text.trim().to_owned()))
    };
    match (one(header::IF_MATCH)?, one(header::IF_NONE_MATCH)?) {
        (Some(_), Some(_)) => Err("give If-Match or If-None-Match, not both".into()),
        (None, None) => Ok(None),
        (None, Some(v)) if v == "*" => Ok(Some(ExpectHead::NoConfig)),
        (None, Some(_)) => Err("If-None-Match takes only * (no network config yet)".into()),
        (Some(v), None) => {
            let mut id = [0u8; 32];
            v.strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .filter(|h| h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
                .and_then(|h| hex::decode_to_slice(h, &mut id).ok())
                .ok_or_else(|| {
                    "If-Match takes one chain head id: 64 lowercase hex digits in double quotes"
                        .to_string()
                })?;
            Ok(Some(ExpectHead::Entry(EntryId(id))))
        }
    }
}

async fn network_config<N: NodeApi>(
    State(app): State<AppState<N>>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let expect_head = match expected_head(&headers) {
        Ok(e) => e,
        Err(e) => return error(StatusCode::BAD_REQUEST, e),
    };
    let signed: SignedConfig = match serde_json::from_slice(&body) {
        Ok(s) => s,
        Err(e) => return error(StatusCode::BAD_REQUEST, e),
    };
    let signature = match signed.signature_bytes() {
        Ok(sig) => sig,
        Err(e) => return error(StatusCode::BAD_REQUEST, e),
    };
    let accepted = |status, confirmed, origin, seq| {
        let body =
            json!({ "accepted": true, "confirmed": confirmed, "origin": origin, "seq": seq });
        (status, axum::Json(body)).into_response()
    };
    match app
        .node
        .propose_network(signed.config, signature, expect_head, app.inject_wait)
        .await
    {
        Ok(InjectOutcome::Confirmed { origin, seq }) => accepted(StatusCode::OK, true, origin, seq),
        Ok(InjectOutcome::ConfirmTimeout { origin, seq }) => {
            accepted(StatusCode::ACCEPTED, false, origin, seq)
        }
        Ok(InjectOutcome::Refused { reason }) if reason == STALE => {
            // The head the node holds now; it may have moved on again since the refusal.
            let head = match app.node.network_head().await {
                Ok(head) => head.map(|h| h.head),
                Err(e) => return stopped(e),
            };
            let body = json!({
                "accepted": false,
                "error": reason,
                "head": head.map(|h| hex::encode(h.0)),
            });
            with_etag(
                (StatusCode::PRECONDITION_FAILED, axum::Json(body)).into_response(),
                head,
            )
        }
        Ok(InjectOutcome::Refused { reason }) => (
            StatusCode::CONFLICT,
            axum::Json(json!({ "accepted": false, "error": reason })),
        )
            .into_response(),
        Err(e) => stopped(e),
    }
}

/// The node's refusal of a proposal whose expected chain head is not the head.
const STALE: &str = "stale";

pub(crate) async fn not_found() -> Response {
    error(StatusCode::NOT_FOUND, "not found")
}

pub(crate) async fn method_not_allowed() -> Response {
    error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
}

/// `POST /upgrade` and `GET /upgrade/status` (hot reload), to merge into [`router`] before [`with_tokens`].
pub fn upgrade_routes(upgrades: Upgrades) -> Router {
    Router::new()
        .route("/upgrade", post(upgrade_start))
        .route("/upgrade/status", get(upgrade_status))
        .method_not_allowed_fallback(method_not_allowed)
        .with_state(upgrades)
}

async fn upgrade_start(State(upgrades): State<Upgrades>, body: axum::body::Bytes) -> Response {
    let options: UpgradeOptions = if body.is_empty() {
        UpgradeOptions::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(o) => o,
            Err(e) => return error(StatusCode::BAD_REQUEST, e),
        }
    };
    #[cfg(feature = "test-control")]
    let answer_after = options.answer_after_ms.map(Duration::from_millis);
    match upgrades.request(options) {
        Ok(id) => {
            #[cfg(feature = "test-control")]
            if let Some(delay) = answer_after {
                tokio::time::sleep(delay).await;
            }
            (StatusCode::ACCEPTED, axum::Json(json!({ "id": id }))).into_response()
        }
        Err(busy) => (
            StatusCode::CONFLICT,
            axum::Json(json!({ "error": busy.to_string(), "id": busy.0 })),
        )
            .into_response(),
    }
}

async fn upgrade_status(State(upgrades): State<Upgrades>) -> Response {
    axum::Json(upgrades.status()).into_response()
}

/// The running node's handle, replaceable: a hot-reload rollback after the export resumes on a new runtime, and the
/// admin API carries on with it.
#[derive(Clone)]
pub struct LiveNode(Arc<RwLock<RuntimeHandle>>);

impl LiveNode {
    pub fn new(handle: RuntimeHandle) -> LiveNode {
        LiveNode(Arc::new(RwLock::new(handle)))
    }

    pub fn set(&self, handle: RuntimeHandle) {
        *self.0.write().unwrap_or_else(|p| p.into_inner()) = handle;
    }

    fn get(&self) -> RuntimeHandle {
        self.0.read().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

impl NodeApi for LiveNode {
    fn snapshot(&self) -> impl Future<Output = Result<NodeSnapshot, RuntimeStopped>> + Send {
        let h = self.get();
        async move { h.snapshot().await }
    }

    fn overview(
        &self,
        lists: bool,
    ) -> impl Future<Output = Result<Overview, RuntimeStopped>> + Send {
        let h = self.get();
        async move { h.overview(lists).await }
    }

    fn dial_failures(&self) -> Vec<ircu3_node::summary::SummaryDial> {
        self.get().dial_failures()
    }

    fn network_chain(
        &self,
    ) -> impl Future<Output = Result<Vec<ChainEntry>, RuntimeStopped>> + Send {
        let h = self.get();
        async move { h.network_chain().await }
    }

    fn network_head(
        &self,
    ) -> impl Future<Output = Result<Option<NetworkHead>, RuntimeStopped>> + Send {
        let h = self.get();
        async move { h.network_head().await }
    }

    fn lusers(&self) -> impl Future<Output = Result<Lusers, RuntimeStopped>> + Send {
        let h = self.get();
        async move { h.lusers().await }
    }

    fn lookup(
        &self,
        query: Lookup,
    ) -> impl Future<Output = Result<LookupAnswer, RuntimeStopped>> + Send {
        let h = self.get();
        async move { h.lookup(query).await }
    }

    fn propose_network(
        &self,
        config: NetConfig,
        signature: Vec<u8>,
        expect_head: Option<ExpectHead>,
        wait: Duration,
    ) -> impl Future<Output = Result<InjectOutcome, RuntimeStopped>> + Send {
        let h = self.get();
        async move {
            h.propose_network_expecting(config, signature, expect_head, wait)
                .await
        }
    }

    #[cfg(feature = "test-control")]
    fn audit(&self, since: u64) -> impl Future<Output = Result<AuditPage, RuntimeStopped>> + Send {
        let h = self.get();
        async move { h.audit(since).await }
    }

    #[cfg(feature = "test-control")]
    fn inject(
        &self,
        op: InjectOp,
        wait: Duration,
    ) -> impl Future<Output = Result<InjectOutcome, RuntimeStopped>> + Send {
        let h = self.get();
        async move { h.inject_within(op, wait).await }
    }

    #[cfg(feature = "test-control")]
    fn set_clock_offset_ms(&self, offset_ms: i64) {
        self.get().set_clock_offset_ms(offset_ms);
    }

    #[cfg(feature = "test-control")]
    fn clients(&self) -> impl Future<Output = Result<Vec<ClientInfo>, RuntimeStopped>> + Send {
        let h = self.get();
        async move { h.clients().await }
    }

    #[cfg(feature = "test-control")]
    fn trace(&self) -> TraceSettings {
        self.get().trace()
    }

    #[cfg(feature = "test-control")]
    fn set_trace(&self, settings: TraceSettings) {
        self.get().set_trace(settings);
    }

    #[cfg(feature = "test-control")]
    fn drop_links(
        &self,
        peer: Option<String>,
    ) -> impl Future<Output = Result<Vec<DroppedLink>, RuntimeStopped>> + Send {
        let h = self.get();
        async move { h.drop_links(peer).await }
    }
}

#[cfg(feature = "test-control")]
mod control {
    use axum::body::Bytes;
    use axum::extract::rejection::QueryRejection;
    use axum::extract::{Query, State};
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct AuditQuery {
        #[serde(default)]
        since: u64,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ClockBody {
        offset_ms: i64,
    }

    fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, Response> {
        serde_json::from_slice(body).map_err(|e| error(StatusCode::BAD_REQUEST, e))
    }

    pub(super) async fn audit<N: NodeApi>(
        State(app): State<AppState<N>>,
        query: Result<Query<AuditQuery>, QueryRejection>,
    ) -> Response {
        let Query(q) = match query {
            Ok(q) => q,
            Err(e) => return error(StatusCode::BAD_REQUEST, e.body_text()),
        };
        match app.node.audit(q.since).await {
            Ok(page) => axum::Json(page).into_response(),
            Err(e) => stopped(e),
        }
    }

    pub(super) async fn inject<N: NodeApi>(
        State(app): State<AppState<N>>,
        body: Bytes,
    ) -> Response {
        let op: InjectOp = match parse(&body) {
            Ok(op) => op,
            Err(r) => return r,
        };
        match app.node.inject(op, app.inject_wait).await {
            Ok(InjectOutcome::Confirmed { origin, seq }) => (
                StatusCode::OK,
                axum::Json(json!({ "confirmed": true, "origin": origin, "seq": seq })),
            )
                .into_response(),
            Ok(InjectOutcome::ConfirmTimeout { origin, seq }) => (
                StatusCode::ACCEPTED,
                axum::Json(json!({ "confirmed": false, "origin": origin, "seq": seq })),
            )
                .into_response(),
            Ok(InjectOutcome::Refused { reason }) => error(StatusCode::SERVICE_UNAVAILABLE, reason),
            Err(e) => stopped(e),
        }
    }

    pub(super) async fn clients<N: NodeApi>(State(app): State<AppState<N>>) -> Response {
        match app.node.clients().await {
            Ok(clients) => axum::Json(clients).into_response(),
            Err(e) => stopped(e),
        }
    }

    /// `POST /trace` body; a key left out keeps its value.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct TraceBody {
        frames: Option<bool>,
        full: Option<bool>,
    }

    pub(super) async fn trace<N: NodeApi>(State(app): State<AppState<N>>) -> Response {
        axum::Json(app.node.trace()).into_response()
    }

    pub(super) async fn set_trace<N: NodeApi>(
        State(app): State<AppState<N>>,
        body: Bytes,
    ) -> Response {
        let b: TraceBody = match parse(&body) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let now = app.node.trace();
        let settings = TraceSettings {
            frames: b.frames.unwrap_or(now.frames),
            full: b.full.unwrap_or(now.full),
        };
        app.node.set_trace(settings);
        tracing::info!(
            frames = settings.frames,
            full = settings.full,
            "mesh frame tracing switched"
        );
        axum::Json(settings).into_response()
    }

    /// `POST /links/drop` body; no peer drops every link.
    #[derive(Deserialize, Default)]
    #[serde(deny_unknown_fields)]
    struct DropBody {
        peer: Option<String>,
    }

    pub(super) async fn drop_links<N: NodeApi>(
        State(app): State<AppState<N>>,
        body: Bytes,
    ) -> Response {
        let b: DropBody = if body.iter().all(u8::is_ascii_whitespace) {
            DropBody::default()
        } else {
            match parse(&body) {
                Ok(b) => b,
                Err(r) => return r,
            }
        };
        match app.node.drop_links(b.peer).await {
            Ok(dropped) => axum::Json(json!({ "dropped": dropped })).into_response(),
            Err(e) => stopped(e),
        }
    }

    pub(super) async fn clock<N: NodeApi>(State(app): State<AppState<N>>, body: Bytes) -> Response {
        match parse::<ClockBody>(&body) {
            Ok(b) => {
                app.node.set_clock_offset_ms(b.offset_ms);
                axum::Json(json!({})).into_response()
            }
            Err(r) => r,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, header};
    use ircu3_core::ids::{Incarnation, ServerId, Time};
    use ircu3_node::config::{Member, NetworkConfig, NodeConfig, Role};
    use ircu3_node::node::Node;
    use serde_json::Value;
    use tower::ServiceExt;

    use super::*;

    fn network() -> NetworkConfig {
        NetworkConfig {
            name: "testnet".into(),
            casemapping: "rfc1459".into(),
            members: vec![Member {
                name: "hub1".into(),
                id: ServerId(1),
                role: Role::Hub,
                address: Some("hub1:7000".into()),
                cert_sha256: vec!["ab".repeat(32)],
                key_sha256: Vec::new(),
                votes: None,
                client_address: None,
            }],
            links: vec![],
        }
    }

    fn snapshot() -> NodeSnapshot {
        let cfg = NodeConfig::with_defaults("hub1", ServerId(1), network());
        let now = Time {
            wall_ms: 1_000,
            mono_ns: 0,
        };
        Node::new(cfg, Incarnation(1_000), now).0.snapshot()
    }

    const CHAIN_SECRET: [u8; 32] = [7; 32];

    /// `network()` signed as v1 and, with a second hub, v2.
    fn signed_chain() -> Vec<ChainEntry> {
        let key = ircu3_core::netconfig::public_key(&CHAIN_SECRET);
        let mut two = network();
        two.members.push(Member {
            name: "hub2".into(),
            id: ServerId(2),
            role: Role::Hub,
            address: None,
            cert_sha256: vec!["cd".repeat(32)],
            key_sha256: Vec::new(),
            votes: None,
            client_address: None,
        });
        let links = [network(), two]
            .iter()
            .enumerate()
            .map(|(i, net)| {
                let config = net.to_net_config(i as u64 + 1, key);
                ircu3_core::netconfig::SignedNetConfig {
                    signature: config.sign(&CHAIN_SECRET),
                    config,
                    votes: 1,
                }
            })
            .collect();
        ircu3_core::netconfig::linear_chain(links)
    }

    /// A node stub with scripted answers.
    #[derive(Clone)]
    struct Stub {
        snapshot: Option<NodeSnapshot>,
        /// `None`: a stopped node.
        chain: Option<Vec<ChainEntry>>,
        #[cfg_attr(not(feature = "test-control"), allow(dead_code))]
        inject: Option<crate::runtime::InjectOutcome>,
        propose: Option<crate::runtime::InjectOutcome>,
        dials: Vec<ircu3_node::summary::SummaryDial>,
        seen: Arc<std::sync::Mutex<Vec<String>>>,
        #[cfg(feature = "test-control")]
        trace: Arc<std::sync::Mutex<TraceSettings>>,
    }

    impl Stub {
        fn new() -> Stub {
            Stub {
                snapshot: Some(snapshot()),
                chain: Some(signed_chain()),
                inject: None,
                propose: None,
                dials: Vec::new(),
                seen: Arc::default(),
                #[cfg(feature = "test-control")]
                trace: Arc::default(),
            }
        }
    }

    impl NodeApi for Stub {
        async fn snapshot(&self) -> Result<NodeSnapshot, RuntimeStopped> {
            self.snapshot.clone().ok_or(RuntimeStopped)
        }

        async fn overview(&self, lists: bool) -> Result<Overview, RuntimeStopped> {
            let snap = self.snapshot.as_ref().ok_or(RuntimeStopped)?;
            Ok(Overview::of_snapshot(snap, lists))
        }

        fn dial_failures(&self) -> Vec<ircu3_node::summary::SummaryDial> {
            self.dials.clone()
        }

        async fn network_chain(&self) -> Result<Vec<ChainEntry>, RuntimeStopped> {
            self.chain.clone().ok_or(RuntimeStopped)
        }

        async fn lookup(&self, query: Lookup) -> Result<LookupAnswer, RuntimeStopped> {
            let snap = self.snapshot.as_ref().ok_or(RuntimeStopped)?;
            Ok(lookup::answer(
                &snap.state,
                snap.server_id,
                &snap.server_name,
                &query,
            ))
        }

        async fn lusers(&self) -> Result<Lusers, RuntimeStopped> {
            self.snapshot.as_ref().ok_or(RuntimeStopped)?;
            Ok(Lusers {
                local_clients: 3,
                ..Lusers::default()
            })
        }

        async fn network_head(&self) -> Result<Option<NetworkHead>, RuntimeStopped> {
            let chain = self.chain.clone().ok_or(RuntimeStopped)?;
            let config = netconfig::verify_chain(&chain, ircu3_core::rules::INITIAL_RULES)
                .expect("stub chain verifies");
            Ok(netconfig::chain_head_id(&chain)
                .zip(config)
                .map(|(head, config)| NetworkHead { head, config }))
        }

        async fn propose_network(
            &self,
            config: NetConfig,
            signature: Vec<u8>,
            expect_head: Option<ExpectHead>,
            wait: Duration,
        ) -> Result<crate::runtime::InjectOutcome, RuntimeStopped> {
            let expect = match expect_head {
                None => String::new(),
                Some(ExpectHead::NoConfig) => " if none".into(),
                Some(ExpectHead::Entry(id)) => format!(" if {}", hex::encode(id.0)),
            };
            self.seen.lock().expect("lock").push(format!(
                "propose v{} sig {} {}{expect}",
                config.version,
                signature.len(),
                wait.as_millis()
            ));
            self.propose.clone().ok_or(RuntimeStopped)
        }

        #[cfg(feature = "test-control")]
        async fn audit(&self, since: u64) -> Result<AuditPage, RuntimeStopped> {
            self.seen
                .lock()
                .expect("lock")
                .push(format!("audit {since}"));
            Ok(AuditPage {
                next: since,
                events: vec![],
            })
        }

        #[cfg(feature = "test-control")]
        async fn inject(
            &self,
            op: InjectOp,
            wait: Duration,
        ) -> Result<InjectOutcome, RuntimeStopped> {
            self.seen
                .lock()
                .expect("lock")
                .push(format!("inject {op:?} {}", wait.as_millis()));
            self.inject.clone().ok_or(RuntimeStopped)
        }

        #[cfg(feature = "test-control")]
        fn set_clock_offset_ms(&self, offset_ms: i64) {
            self.seen
                .lock()
                .expect("lock")
                .push(format!("clock {offset_ms}"));
        }

        #[cfg(feature = "test-control")]
        async fn clients(&self) -> Result<Vec<ClientInfo>, RuntimeStopped> {
            self.seen.lock().expect("lock").push("clients".into());
            // A stopped node has no snapshot either.
            self.snapshot.as_ref().ok_or(RuntimeStopped)?;
            Ok(vec![ClientInfo {
                conn: ircu3_irc::server::ConnId(7),
                registered: true,
                nick: Some("alice".into()),
                session: None,
                ip: "192.0.2.1".into(),
                tls: true,
                account: Some("alice".into()),
                channels: vec!["#ircu3".into()],
                ghost: false,
                hydra_role: None,
                hydra_generation: None,
                read_paused: false,
            }])
        }

        #[cfg(feature = "test-control")]
        fn trace(&self) -> TraceSettings {
            *self.trace.lock().expect("lock")
        }

        #[cfg(feature = "test-control")]
        fn set_trace(&self, settings: TraceSettings) {
            self.seen
                .lock()
                .expect("lock")
                .push(format!("trace {} {}", settings.frames, settings.full));
            *self.trace.lock().expect("lock") = settings;
        }

        #[cfg(feature = "test-control")]
        async fn drop_links(
            &self,
            peer: Option<String>,
        ) -> Result<Vec<DroppedLink>, RuntimeStopped> {
            self.seen
                .lock()
                .expect("lock")
                .push(format!("drop {peer:?}"));
            self.snapshot.as_ref().ok_or(RuntimeStopped)?;
            let links = [(1, "hub2"), (2, "hub3")];
            Ok(links
                .into_iter()
                .filter(|(_, p)| peer.as_deref().is_none_or(|want| want == *p))
                .map(|(link, p)| DroppedLink {
                    link,
                    peer: p.into(),
                })
                .collect())
        }
    }

    async fn call(app: Router, method: &str, uri: &str, body: &str) -> (StatusCode, Value) {
        call_auth(app, method, uri, body, None).await
    }

    async fn call_auth(
        app: Router,
        method: &str,
        uri: &str,
        body: &str,
        authorization: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(a) = authorization {
            req = req.header(header::AUTHORIZATION, a);
        }
        let req = req.body(Body::from(body.to_string())).expect("request");
        let resp = app.oneshot(req).await.expect("infallible");
        let status = resp.status();
        let ctype = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert_eq!(ctype, "application/json", "{method} {uri}");
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 24)
            .await
            .expect("body");
        let json = serde_json::from_slice(&bytes).expect("JSON body");
        (status, json)
    }

    #[tokio::test]
    async fn state_shape_has_all_fields() {
        let (status, body) = call(router(Stub::new(), 2_000), "GET", "/state", "").await;
        assert_eq!(status, StatusCode::OK);
        let obj = body.as_object().expect("object");
        for key in [
            "server_name",
            "server_id",
            "incarnation",
            "ready",
            "halted",
            "rules_version",
            "max_rules_version",
            "state_hash",
            "state",
            "seq_vector",
            "watermark",
            "frontier",
            "reachable",
            "links",
            "counters",
            "phase",
            "base_frontier",
            "stalled",
            "unplaced",
            "log_len",
            "archive_len",
        ] {
            assert!(obj.contains_key(key), "missing {key}: {body}");
        }
        for key in [
            "rewinds",
            "rewound_events",
            "events_applied",
            "duplicates_dropped",
            "bytes_sent",
            "bytes_received",
            "compactions",
        ] {
            assert!(body["counters"].get(key).is_some(), "counters.{key}");
        }
        assert_eq!(body["server_name"], "hub1");
        assert_eq!(body["server_id"], 1);
        // The JSON is exactly the snapshot's serde form.
        let back: NodeSnapshot = serde_json::from_value(body).expect("round trip");
        assert_eq!(back, snapshot());
    }

    const TOKEN: &str = "s3cr3t-t0ken-0123456789";

    fn guarded() -> Router {
        with_tokens(
            router(Stub::new(), 2_000),
            Some(&AdminToken(TOKEN.into())),
            None,
        )
    }

    #[tokio::test]
    async fn admin_token_is_required_on_every_endpoint() {
        let wrong = format!("Bearer {TOKEN}x");
        let short = format!("Bearer {}", &TOKEN[..TOKEN.len() - 1]);
        let basic = format!("Basic {TOKEN}");
        for (method, uri) in [
            ("GET", "/state"),
            ("GET", "/summary"),
            ("GET", "/lookup/users?q=a"),
            ("GET", "/lookup/channels?q=*"),
            ("GET", "/lookup/channel?name=%23chat"),
            ("POST", "/network-config"),
            ("GET", "/nope"),
            ("POST", "/state"),
            ("GET", "/audit?since=0"),
            ("POST", "/inject"),
            ("GET", "/clients"),
        ] {
            for auth in [
                None,
                Some(""),
                Some("Bearer"),
                Some("Bearer "),
                Some(wrong.as_str()),
                Some(short.as_str()),
                Some(basic.as_str()),
                Some(TOKEN),
            ] {
                let (status, body) = call_auth(guarded(), method, uri, "{}", auth).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri} {auth:?}");
                assert_eq!(body, json!({"error": "unauthorized"}));
            }
        }
    }

    #[tokio::test]
    async fn admin_token_lets_the_right_bearer_through() {
        for auth in [format!("Bearer {TOKEN}"), format!("bearer {TOKEN}")] {
            let (status, body) = call_auth(guarded(), "GET", "/state", "", Some(&auth)).await;
            assert_eq!(status, StatusCode::OK, "{auth}");
            assert_eq!(body["server_name"], "hub1");
        }
        let auth = format!("Bearer {TOKEN}");
        let (status, _) = call_auth(guarded(), "GET", "/nope", "", Some(&auth)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    const CHAIN_TOKEN: &str = "chain-only-t0ken-9876543210";

    fn chain_guarded() -> Router {
        with_tokens(
            router(Stub::new(), 2_000),
            Some(&AdminToken(TOKEN.into())),
            Some(&AdminToken(CHAIN_TOKEN.into())),
        )
    }

    /// `GET /network-chain` answers `{"chain": [..]}` with exactly the node's chain, entries as the node holds them.
    /// A stub whose state holds the lookup module's test users and channels.
    fn populated() -> Stub {
        let mut stub = Stub::new();
        if let Some(snap) = &mut stub.snapshot {
            snap.state = lookup::tests::state();
        }
        stub
    }

    #[tokio::test]
    async fn lookup_users_matches_masks_with_real_hosts_on_request() {
        let app = || router(populated(), 2_000);
        let (status, body) = call(app(), "GET", "/lookup/users?q=BOB", "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["users"][0]["nick"], "Bob");
        assert_eq!(body["users"][0]["host"], "bob.users.undernet.org");
        assert_eq!(body["users"][0]["real_host"], "real.example.net");
        assert_eq!(body["users"][0]["ip"], "198.51.100.7");
        assert_eq!(body["users"][0]["channels"]["first"][0], "#Chat");
        assert_eq!(body["next"], Value::Null);
        let (_, body) = call(app(), "GET", "/lookup/users?q=*%40198.51.100.*", "").await;
        assert_eq!(body["users"][0]["nick"], "Bob");
        let (_, body) = call(
            app(),
            "GET",
            "/lookup/users?q=*%40198.51.100.*&real=false",
            "",
        )
        .await;
        assert_eq!(body["users"], json!([]));
    }

    #[tokio::test]
    async fn lookup_users_pages_with_an_opaque_cursor() {
        let mut seen = Vec::new();
        let mut uri = "/lookup/users?q=n1*&limit=4".to_string();
        loop {
            let (status, body) = call(router(populated(), 2_000), "GET", &uri, "").await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let page = body["users"].as_array().expect("users");
            assert!(page.len() <= 4);
            seen.extend(
                page.iter()
                    .map(|u| u["nick"].as_str().expect("nick").to_string()),
            );
            match body["next"].as_str() {
                Some(c) => {
                    assert!(c.bytes().all(|b| b.is_ascii_hexdigit()), "{c}");
                    uri = format!("/lookup/users?q=n1*&limit=4&cursor={c}");
                }
                None => break,
            }
        }
        // n1, n10..n19, n100..n199.
        assert_eq!(seen.len(), 111);
        let unique: std::collections::BTreeSet<_> = seen.iter().collect();
        assert_eq!(unique.len(), 111);
    }

    #[tokio::test]
    async fn lookup_requests_are_validated() {
        for uri in [
            "/lookup/users",
            "/lookup/users?q=",
            "/lookup/users?q=a&limit=0",
            "/lookup/users?q=a&limit=201",
            "/lookup/users?q=a&limit=x",
            "/lookup/users?q=a&cursor=zz",
            "/lookup/users?q=a&nope=1",
            "/lookup/channel?q=%23chat",
        ] {
            let (status, body) = call(router(populated(), 2_000), "GET", uri, "").await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
            assert!(body["error"].is_string(), "{uri}");
        }
        let long = format!("/lookup/users?q={}", "a".repeat(lookup::MAX_QUERY + 1));
        let (status, _) = call(router(populated(), 2_000), "GET", &long, "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, body) = call(
            router(populated(), 2_000),
            "GET",
            "/lookup/users?q=a&limit=200",
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let mut stopped = Stub::new();
        stopped.snapshot = None;
        let (status, _) = call(router(stopped, 2_000), "GET", "/lookup/users?q=a", "").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn lookup_channels_and_one_channel_with_members() {
        let (status, body) = call(
            router(populated(), 2_000),
            "GET",
            "/lookup/channels?q=%23*",
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let names: Vec<_> = body["channels"]
            .as_array()
            .expect("channels")
            .iter()
            .map(|c| c["name"].as_str().expect("name"))
            .collect();
        assert_eq!(names, ["#Chat", "#other"]);
        assert_eq!(body["channels"][0]["modes"], "+tnlk 10 *");
        assert_eq!(
            body["channels"][0]["topic"]["set_by"],
            "alice!~alice@home.example.org"
        );

        let (status, body) = call(
            router(populated(), 2_000),
            "GET",
            "/lookup/channel?name=%23CHAT&limit=1",
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["channel"]["members"], 2);
        assert_eq!(
            body["members"],
            json!([{"nick": "alice", "prefixes": "@", "delayed": false,
                    "user": "~alice", "host": "home.example.org", "account": null}])
        );
        let cursor = body["next"].as_str().expect("next").to_string();
        let (_, body) = call(
            router(populated(), 2_000),
            "GET",
            &format!("/lookup/channel?name=%23chat&limit=1&cursor={cursor}"),
            "",
        )
        .await;
        assert_eq!(body["members"][0]["nick"], "Bob");
        assert_eq!(body["members"][0]["prefixes"], "+");
        assert_eq!(body["next"], Value::Null);

        let (status, body) = call(
            router(populated(), 2_000),
            "GET",
            "/lookup/channel?name=%23nope",
            "",
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"], "no such channel");
    }

    #[tokio::test]
    async fn brief_summary_leaves_out_users_and_channels() {
        let (status, full) = call(router(populated(), 2_000), "GET", "/summary", "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(full["users"].as_array().map(Vec::len), Some(303));
        let (status, brief) =
            call(router(populated(), 2_000), "GET", "/summary?brief=true", "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(brief["users"], json!([]));
        assert_eq!(brief["channels"], json!([]));
        assert_eq!(brief["user_count"], 303);
        assert_eq!(brief["channel_count"], 2);
        let (status, _) = call(
            router(populated(), 2_000),
            "GET",
            "/summary?brief=maybe",
            "",
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn network_chain_serves_the_nodes_chain_verbatim() {
        let (status, body) = call(router(Stub::new(), 2_000), "GET", "/network-chain", "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.as_object().map(|o| o.len()), Some(1), "{body}");
        let chain: Vec<ChainEntry> = serde_json::from_value(body["chain"].clone()).expect("chain");
        assert_eq!(chain, signed_chain());
        // What a service does with it: verify under the root key.
        let root = ircu3_core::netconfig::public_key(&CHAIN_SECRET);
        let bytes = serde_json::to_vec(&body).expect("bytes");
        let report =
            crate::netverify::run(&bytes, &root, None).expect("verifies under the root key");
        assert!(report.stdout.contains("head: version 2"), "{report:?}");
        // No signed config yet: an empty chain.
        let mut empty = Stub::new();
        empty.chain = Some(Vec::new());
        let (status, body) = call(router(empty, 2_000), "GET", "/network-chain", "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({"chain": []}));
        let mut stopped = Stub::new();
        stopped.chain = None;
        let (status, _) = call(router(stopped, 2_000), "GET", "/network-chain", "").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let (status, _) = call(router(Stub::new(), 2_000), "POST", "/network-chain", "{}").await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    }

    /// The admin token reaches `/network-chain` like every endpoint; the chain token reaches only it.
    #[tokio::test]
    async fn the_chain_token_reaches_only_the_network_chain() {
        let admin = format!("Bearer {TOKEN}");
        let chain = format!("Bearer {CHAIN_TOKEN}");
        for auth in [&admin, &chain] {
            let (status, body) =
                call_auth(chain_guarded(), "GET", "/network-chain", "", Some(auth)).await;
            assert_eq!(status, StatusCode::OK, "{auth}");
            assert!(body["chain"].is_array());
        }
        for auth in [None, Some("Bearer nope-nope-nope-nope"), Some(CHAIN_TOKEN)] {
            let (status, _) = call_auth(chain_guarded(), "GET", "/network-chain", "", auth).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{auth:?}");
        }
        for (method, uri) in [
            ("GET", "/state"),
            ("GET", "/summary"),
            ("GET", "/lookup/users?q=a"),
            ("GET", "/lookup/channels?q=*"),
            ("GET", "/lookup/channel?name=%23chat"),
            ("POST", "/network-config"),
            ("GET", "/nope"),
            ("GET", "/network-chain/x"),
            ("GET", "/upgrade/status"),
        ] {
            let (status, _) = call_auth(chain_guarded(), method, uri, "{}", Some(&chain)).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        }
        // The chain token with the wrong method is refused too, not merely 405.
        let (status, _) = call_auth(
            chain_guarded(),
            "POST",
            "/network-chain",
            "{}",
            Some(&chain),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = call_auth(chain_guarded(), "GET", "/state", "", Some(&admin)).await;
        assert_eq!(status, StatusCode::OK);
        // Without the admin token the chain is reachable like the rest (loopback only, see config).
        let (status, _) = call(
            with_tokens(router(Stub::new(), 2_000), None, None),
            "GET",
            "/network-chain",
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        // The admin token alone still guards it.
        let (status, _) = call(guarded(), "GET", "/network-chain", "").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn without_admin_token_nothing_is_required() {
        let app = with_tokens(router(Stub::new(), 2_000), None, None);
        let (status, _) = call(app, "GET", "/state", "").await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn unauthorized_answer_names_the_bearer_scheme() {
        let req = Request::builder()
            .uri("/state")
            .body(Body::empty())
            .expect("request");
        let resp = guarded().oneshot(req).await.expect("infallible");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers().get(header::WWW_AUTHENTICATE),
            Some(&HeaderValue::from_static("Bearer"))
        );
    }

    #[tokio::test]
    async fn state_on_stopped_node_is_503() {
        let mut stub = Stub::new();
        stub.snapshot = None;
        let (status, body) = call(router(stub, 2_000), "GET", "/state", "").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["error"], "runtime stopped");
    }

    #[tokio::test]
    async fn summary_is_the_compact_view_of_the_snapshot() {
        let (status, body) = call(router(Stub::new(), 2_000), "GET", "/summary", "").await;
        assert_eq!(status, StatusCode::OK);
        for key in [
            "server_name",
            "server_id",
            "incarnation",
            "version",
            "ready",
            "halted",
            "stalled",
            "phase",
            "rules_version",
            "net_version",
            "net_members",
            "state_hash",
            "log_len",
            "links",
            "reachable",
            "user_count",
            "channel_count",
            "servers",
            "users",
            "channels",
        ] {
            assert!(body.get(key).is_some(), "missing {key}: {body}");
        }
        for heavy in ["state", "seq_vector", "frontier", "watermark", "counters"] {
            assert!(body.get(heavy).is_none(), "{heavy} in /summary: {body}");
        }
        let back: ircu3_node::summary::Summary = serde_json::from_value(body).expect("summary");
        assert_eq!(back, ircu3_node::summary::summarize(&snapshot()));
    }

    #[tokio::test]
    async fn summary_carries_the_hosts_failing_dials() {
        let dial = ircu3_node::summary::SummaryDial {
            peer: ServerId(2),
            failures: 3,
            error: "connect: Connection refused (os error 61)".into(),
            failing_since_ms: 1_000,
            last_failure_ms: 4_000,
        };
        let mut stub = Stub::new();
        stub.dials = vec![dial.clone()];
        let (status, body) = call(router(stub, 2_000), "GET", "/summary", "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["dials"][0]["peer"], 2);
        assert_eq!(body["dials"][0]["failures"], 3);
        let back: ircu3_node::summary::Summary = serde_json::from_value(body).expect("summary");
        assert_eq!(back.dials, [dial]);
    }

    #[tokio::test]
    async fn summary_on_stopped_node_is_503() {
        let mut stub = Stub::new();
        stub.snapshot = None;
        let (status, body) = call(router(stub, 2_000), "GET", "/summary", "").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["error"], "runtime stopped");
    }

    #[tokio::test]
    async fn summary_with_the_right_bearer() {
        let auth = format!("Bearer {TOKEN}");
        let (status, body) = call_auth(guarded(), "GET", "/summary", "", Some(&auth)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["server_name"], "hub1");
    }

    #[tokio::test]
    async fn unknown_path_404() {
        for (method, uri) in [("GET", "/"), ("GET", "/nope"), ("POST", "/state/x")] {
            let (status, body) = call(router(Stub::new(), 2_000), method, uri, "").await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {uri}");
            assert_eq!(body, json!({"error": "not found"}));
        }
        let (status, body) = call(router(Stub::new(), 2_000), "POST", "/state", "{}").await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert!(body["error"].is_string());
    }

    /// A signed v1 config for `network()`, as `ircd network sign` writes it.
    fn signed_body() -> String {
        let secret = [3u8; 32];
        let config = network().to_net_config(1, ircu3_core::netconfig::public_key(&secret));
        let signed = crate::netadmin::sign(config, &secret).expect("sign");
        serde_json::to_string(&signed).expect("json")
    }

    fn proposing(outcome: crate::runtime::InjectOutcome) -> Stub {
        let mut s = Stub::new();
        s.propose = Some(outcome);
        s
    }

    #[tokio::test]
    async fn network_config_accepted_confirmed_or_not() {
        use crate::runtime::InjectOutcome;
        let origin: ircu3_core::ids::OriginId = "1:1000".parse().expect("origin");
        let stub = proposing(InjectOutcome::Confirmed { origin, seq: 5 });
        let seen = stub.seen.clone();
        let (status, body) = call(
            router(stub, 2_000),
            "POST",
            "/network-config",
            &signed_body(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body,
            json!({"accepted": true, "confirmed": true, "origin": "1:1000", "seq": 5})
        );
        assert_eq!(*seen.lock().expect("lock"), ["propose v1 sig 64 2500"]);

        let stub = proposing(InjectOutcome::ConfirmTimeout { origin, seq: 6 });
        let (status, body) = call(
            router(stub, 2_000),
            "POST",
            "/network-config",
            &signed_body(),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(
            body,
            json!({"accepted": true, "confirmed": false, "origin": "1:1000", "seq": 6})
        );
    }

    #[tokio::test]
    async fn network_config_refused_is_409_and_stopped_503() {
        use crate::runtime::InjectOutcome;
        let stub = proposing(InjectOutcome::Refused {
            reason: "no majority".into(),
        });
        let (status, body) = call(
            router(stub, 2_000),
            "POST",
            "/network-config",
            &signed_body(),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body, json!({"accepted": false, "error": "no majority"}));

        let (status, body) = call(
            router(Stub::new(), 2_000),
            "POST",
            "/network-config",
            &signed_body(),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["error"], "runtime stopped");
    }

    #[tokio::test]
    async fn malformed_network_config_is_400() {
        let good: Value = serde_json::from_str(&signed_body()).expect("json");
        let mut short_sig = good.clone();
        short_sig["signature"] = json!("abcd");
        let mut not_hex = good.clone();
        not_hex["signature"] = json!("zz".repeat(64));
        let mut extra = good.clone();
        extra["votes"] = json!(3);
        for body in [
            "".to_string(),
            "{".to_string(),
            "{}".to_string(),
            short_sig.to_string(),
            not_hex.to_string(),
            extra.to_string(),
        ] {
            let stub = proposing(crate::runtime::InjectOutcome::Refused {
                reason: "unreachable".into(),
            });
            let seen = stub.seen.clone();
            let (status, resp) = call(router(stub, 2_000), "POST", "/network-config", &body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {resp}");
            assert!(resp["error"].as_str().is_some_and(|e| !e.is_empty()));
            assert!(seen.lock().expect("lock").is_empty(), "node was called");
        }
        let (status, _) = call(router(Stub::new(), 2_000), "PUT", "/network-config", "").await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    }

    /// [`call`] with extra request headers, answering the response headers too.
    async fn call_headers(
        app: Router,
        method: &str,
        uri: &str,
        body: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let req = req.body(Body::from(body.to_string())).expect("request");
        let resp = app.oneshot(req).await.expect("infallible");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 24)
            .await
            .expect("body");
        let json = serde_json::from_slice(&bytes).expect("JSON body");
        (status, headers, json)
    }

    fn etag_of(headers: &axum::http::HeaderMap) -> Option<String> {
        headers
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    }

    fn stub_head() -> String {
        hex::encode(netconfig::chain_head_id(&signed_chain()).expect("head").0)
    }

    /// `GET /network-config`: the running config, its version and chain head, the head also as a strong `ETag`;
    /// `404` before any config, `503` on a stopped node. `GET /network-chain` carries the same `ETag`.
    #[tokio::test]
    async fn network_config_get_serves_the_running_config_and_its_head() {
        let head = stub_head();
        let app = router(Stub::new(), 2_000);
        let (status, headers, body) = call_headers(app, "GET", "/network-config", "", &[]).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(etag_of(&headers), Some(format!("\"{head}\"")));
        assert_eq!(body["head"], head.as_str());
        assert_eq!(body["version"], 2);
        let config: NetConfig = serde_json::from_value(body["config"].clone()).expect("config");
        assert_eq!(
            Some(config),
            netconfig::verify_chain(&signed_chain(), ircu3_core::rules::INITIAL_RULES)
                .expect("verifies")
        );
        assert_eq!(body.as_object().map(|o| o.len()), Some(3), "{body}");

        let app = router(Stub::new(), 2_000);
        let (status, headers, _) = call_headers(app, "GET", "/network-chain", "", &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(etag_of(&headers), Some(format!("\"{head}\"")));

        let mut empty = Stub::new();
        empty.chain = Some(Vec::new());
        let app = router(empty.clone(), 2_000);
        let (status, headers, body) = call_headers(app, "GET", "/network-config", "", &[]).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, json!({"error": "no signed network config"}));
        assert_eq!(etag_of(&headers), None);
        let app = router(empty, 2_000);
        let (_, headers, _) = call_headers(app, "GET", "/network-chain", "", &[]).await;
        assert_eq!(etag_of(&headers), None, "no head, no ETag");

        let mut stopped = Stub::new();
        stopped.chain = None;
        let (status, _) = call(router(stopped, 2_000), "GET", "/network-config", "").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// `If-Match: "<head>"` and `If-None-Match: *` reach the node as its expected chain head.
    #[tokio::test]
    async fn network_config_post_carries_the_precondition_to_the_node() {
        use crate::runtime::InjectOutcome;
        let origin: ircu3_core::ids::OriginId = "1:1000".parse().expect("origin");
        let head = stub_head();
        let quoted = format!("\"{head}\"");
        for (headers, want) in [
            (vec![], "propose v1 sig 64 2500".to_string()),
            (
                vec![("if-match", quoted.as_str())],
                format!("propose v1 sig 64 2500 if {head}"),
            ),
            (
                vec![("if-none-match", "*")],
                "propose v1 sig 64 2500 if none".to_string(),
            ),
        ] {
            let stub = proposing(InjectOutcome::Confirmed { origin, seq: 5 });
            let seen = stub.seen.clone();
            let app = router(stub, 2_000);
            let (status, _, body) =
                call_headers(app, "POST", "/network-config", &signed_body(), &headers).await;
            assert_eq!(status, StatusCode::OK, "{headers:?}: {body}");
            assert_eq!(*seen.lock().expect("lock"), [want]);
        }
    }

    /// A stale precondition is `412` with the head the node holds now (also as `ETag`); `null` with no config.
    #[tokio::test]
    async fn stale_network_config_is_412_with_the_current_head() {
        use crate::runtime::InjectOutcome;
        let stale = || InjectOutcome::Refused {
            reason: "stale".into(),
        };
        let old = format!("\"{}\"", "ab".repeat(32));
        let precondition = [("if-match", old.as_str())];
        let app = router(proposing(stale()), 2_000);
        let (status, headers, body) = call_headers(
            app,
            "POST",
            "/network-config",
            &signed_body(),
            &precondition,
        )
        .await;
        assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{body}");
        let head = stub_head();
        assert_eq!(
            body,
            json!({"accepted": false, "error": "stale", "head": head})
        );
        assert_eq!(etag_of(&headers), Some(format!("\"{head}\"")));

        let mut empty = proposing(stale());
        empty.chain = Some(Vec::new());
        let app = router(empty, 2_000);
        let (status, headers, body) = call_headers(
            app,
            "POST",
            "/network-config",
            &signed_body(),
            &precondition,
        )
        .await;
        assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{body}");
        assert_eq!(
            body,
            json!({"accepted": false, "error": "stale", "head": null})
        );
        assert_eq!(etag_of(&headers), None);
    }

    /// A malformed precondition is `400` and never reaches the node.
    #[tokio::test]
    async fn malformed_preconditions_are_400() {
        let head = stub_head();
        let quoted = format!("\"{head}\"");
        let upper = format!("\"{}\"", head.to_ascii_uppercase());
        let weak = format!("W/{quoted}");
        let two = format!("{quoted}, {quoted}");
        for headers in [
            vec![("if-match", head.as_str())],
            vec![("if-match", upper.as_str())],
            vec![("if-match", weak.as_str())],
            vec![("if-match", two.as_str())],
            vec![("if-match", "*")],
            vec![("if-match", "\"abcd\"")],
            vec![("if-none-match", quoted.as_str())],
            vec![("if-match", quoted.as_str()), ("if-none-match", "*")],
            vec![("if-match", quoted.as_str()), ("if-match", quoted.as_str())],
        ] {
            let stub = proposing(crate::runtime::InjectOutcome::Refused {
                reason: "unreachable".into(),
            });
            let seen = stub.seen.clone();
            let app = router(stub, 2_000);
            let (status, _, body) =
                call_headers(app, "POST", "/network-config", &signed_body(), &headers).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{headers:?}: {body}");
            assert!(body["error"].as_str().is_some_and(|e| !e.is_empty()));
            assert!(seen.lock().expect("lock").is_empty(), "node was called");
        }
    }

    #[cfg(not(feature = "test-control"))]
    #[tokio::test]
    async fn inject_absent_without_test_control() {
        let probe = r#"{"op":"probe","value":1}"#;
        for (method, uri, body) in [
            ("POST", "/inject", probe),
            ("GET", "/audit?since=0", ""),
            ("POST", "/clock", r#"{"offset_ms":5}"#),
            ("GET", "/clients", ""),
            ("GET", "/trace", ""),
            ("POST", "/trace", r#"{"frames":true}"#),
            ("POST", "/links/drop", r#"{"peer":"hub2"}"#),
            ("POST", "/links/drop", ""),
        ] {
            let (status, resp) = call(router(Stub::new(), 2_000), method, uri, body).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
            assert_eq!(resp, json!({"error": "not found"}));
        }
    }

    /// A single-node config with short join grace and settle windows, so a real runtime goes
    /// Ready (no peer: `JoinGrace` expires) and activates the network's rules
    /// quickly.
    #[cfg(feature = "test-control")]
    fn quick_cfg() -> NodeConfig {
        let mut cfg = NodeConfig::with_defaults("hub1", ServerId(1), network());
        cfg.join_grace_ms = 100;
        cfg.reachability_timeout_ms = 200;
        cfg
    }

    /// Polls `/state` until the node is Ready and has activated its highest rules version
    /// (the node-internal `ActivateRules` event exists by then), and returns the `/audit`
    /// cursor at that point: the number of events the node has created on its own.
    #[cfg(feature = "test-control")]
    async fn wait_settled(app: &Router) -> u64 {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let (status, st) = call(app.clone(), "GET", "/state", "").await;
            assert_eq!(status, StatusCode::OK, "{st}");
            if st["ready"] == true && st["rules_version"] == st["max_rules_version"] {
                let (_, page) = call(app.clone(), "GET", "/audit?since=0", "").await;
                return page["next"].as_u64().expect("next");
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "never settled: {st}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[cfg(feature = "test-control")]
    mod control {
        use ircu3_core::ids::OriginId;

        use super::*;

        fn origin() -> OriginId {
            OriginId {
                server: ServerId(1),
                incarnation: Incarnation(1_000),
            }
        }

        fn with_outcome(outcome: InjectOutcome) -> Stub {
            let mut s = Stub::new();
            s.inject = Some(outcome);
            s
        }

        const PROBE: &str = r#"{"op":"probe","value":7}"#;

        #[tokio::test]
        async fn inject_probe_returns_confirmed() {
            let stub = with_outcome(InjectOutcome::Confirmed {
                origin: origin(),
                seq: 3,
            });
            let seen = stub.seen.clone();
            let (status, body) = call(router(stub, 2_000), "POST", "/inject", PROBE).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                body,
                json!({"confirmed": true, "origin": "1:1000", "seq": 3})
            );
            // Waits ack_timeout_ms + 500 ms.
            assert_eq!(
                *seen.lock().expect("lock"),
                ["inject Probe { value: 7 } 2500"]
            );
        }

        #[tokio::test]
        async fn inject_ack_timeout_is_202() {
            let stub = with_outcome(InjectOutcome::ConfirmTimeout {
                origin: origin(),
                seq: 4,
            });
            let (status, body) = call(router(stub, 100), "POST", "/inject", PROBE).await;
            assert_eq!(status, StatusCode::ACCEPTED);
            assert_eq!(
                body,
                json!({"confirmed": false, "origin": "1:1000", "seq": 4})
            );
        }

        /// A real, isolated node: no peer can ack the event, so the node itself reports the
        /// ack timeout after `ack_timeout_ms` and `/inject` answers 202. The node starts
        /// Joining and refuses injections until it is Ready, so the test waits for that first.
        #[tokio::test]
        async fn inject_returns_202_on_timeout() {
            use crate::runtime::{PlainTcp, Runtime};

            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let mut cfg = quick_cfg();
            cfg.ack_timeout_ms = 100;
            let transport = Arc::new(PlainTcp::new(cfg.server_id, cfg.network.clone()));
            let rt = Runtime::start(cfg, listener, transport).expect("start runtime");
            let app = router(rt.handle(), 100);
            let created = wait_settled(&app).await;
            let began = std::time::Instant::now();
            let (status, body) = call(app, "POST", "/inject", PROBE).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(body["confirmed"], false);
            assert_eq!(body["seq"], created + 1);
            assert!(
                body["origin"].as_str().is_some_and(|o| o.starts_with("1:")),
                "{body}"
            );
            assert!(began.elapsed() >= Duration::from_millis(100));
            rt.shutdown().await;
        }

        #[tokio::test]
        async fn inject_refused_or_stopped_is_503() {
            let stub = with_outcome(InjectOutcome::Refused {
                reason: "not ready".into(),
            });
            let (status, body) = call(router(stub, 100), "POST", "/inject", PROBE).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(body, json!({"error": "not ready"}));

            let (status, body) = call(router(Stub::new(), 100), "POST", "/inject", PROBE).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(body, json!({"error": "runtime stopped"}));
        }

        #[tokio::test]
        async fn malformed_bodies_are_400() {
            for (uri, body) in [
                ("/inject", "{not json"),
                ("/inject", r#"{"op":"teleport"}"#),
                ("/inject", r#"{"op":"probe"}"#),
                ("/inject", ""),
                ("/clock", r#"{"offset_ms":"soon"}"#),
                ("/clock", r#"{"offset":5}"#),
                ("/clock", "[]"),
            ] {
                let stub = Stub::new();
                let seen = stub.seen.clone();
                let (status, resp) = call(router(stub, 100), "POST", uri, body).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{uri} {body}");
                assert!(resp["error"].as_str().is_some_and(|e| !e.is_empty()));
                assert!(seen.lock().expect("lock").is_empty(), "node was called");
            }
        }

        #[tokio::test]
        async fn clock_sets_offset() {
            let stub = Stub::new();
            let seen = stub.seen.clone();
            let (status, body) = call(
                router(stub, 100),
                "POST",
                "/clock",
                r#"{"offset_ms":-1500}"#,
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body, json!({}));
            assert_eq!(*seen.lock().expect("lock"), ["clock -1500"]);
        }

        #[tokio::test]
        async fn trace_reports_and_switches_settings() {
            let stub = Stub::new();
            let seen = stub.seen.clone();
            let app = router(stub, 100);
            let (status, body) = call(app.clone(), "GET", "/trace", "").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body, json!({"frames": false, "full": false}));

            let on = r#"{"frames":true}"#;
            let (status, body) = call(app.clone(), "POST", "/trace", on).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body, json!({"frames": true, "full": false}));
            // A key left out keeps its value.
            let full = r#"{"full":true}"#;
            let (_, body) = call(app.clone(), "POST", "/trace", full).await;
            assert_eq!(body, json!({"frames": true, "full": true}));
            let off = r#"{"frames":false,"full":false}"#;
            let (_, body) = call(app.clone(), "POST", "/trace", off).await;
            assert_eq!(body, json!({"frames": false, "full": false}));
            let (_, body) = call(app.clone(), "GET", "/trace", "").await;
            assert_eq!(body, json!({"frames": false, "full": false}));
            assert_eq!(
                *seen.lock().expect("lock"),
                ["trace true false", "trace true true", "trace false false"]
            );
        }

        #[tokio::test]
        async fn trace_rejects_malformed_bodies() {
            let stub = Stub::new();
            let seen = stub.seen.clone();
            let app = router(stub, 100);
            for body in ["", "{", r#"{"frames":1}"#, r#"{"frames":true,"x":1}"#] {
                let (status, resp) = call(app.clone(), "POST", "/trace", body).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {resp}");
                assert!(resp["error"].is_string());
            }
            assert!(seen.lock().expect("lock").is_empty(), "node was called");
            let (status, _) = call(app, "DELETE", "/trace", "").await;
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        }

        #[tokio::test]
        async fn links_drop_closes_one_peer_or_every_link() {
            let stub = Stub::new();
            let seen = stub.seen.clone();
            let app = router(stub, 100);
            let one = r#"{"peer":"hub2"}"#;
            let (status, body) = call(app.clone(), "POST", "/links/drop", one).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body, json!({"dropped": [{"link": 1, "peer": "hub2"}]}));
            for all in ["", "{}", r#"{"peer":null}"#] {
                let (status, body) = call(app.clone(), "POST", "/links/drop", all).await;
                assert_eq!(status, StatusCode::OK, "{all:?}");
                assert_eq!(
                    body,
                    json!({"dropped": [{"link": 1, "peer": "hub2"}, {"link": 2, "peer": "hub3"}]}),
                    "{all:?}"
                );
            }
            let none = r#"{"peer":"hub9"}"#;
            let (_, body) = call(app.clone(), "POST", "/links/drop", none).await;
            assert_eq!(body, json!({"dropped": []}));
            assert_eq!(
                *seen.lock().expect("lock"),
                [
                    r#"drop Some("hub2")"#,
                    "drop None",
                    "drop None",
                    "drop None",
                    r#"drop Some("hub9")"#
                ]
            );
        }

        #[tokio::test]
        async fn links_drop_rejects_malformed_bodies_and_other_methods() {
            let stub = Stub::new();
            let seen = stub.seen.clone();
            let app = router(stub, 100);
            for body in ["{", r#"{"peer":1}"#, r#"{"peer":"hub2","x":1}"#] {
                let (status, resp) = call(app.clone(), "POST", "/links/drop", body).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {resp}");
                assert!(resp["error"].is_string());
            }
            assert!(seen.lock().expect("lock").is_empty(), "node was called");
            let (status, _) = call(app, "GET", "/links/drop", "").await;
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
            let mut stopped = Stub::new();
            stopped.snapshot = None;
            let (status, body) = call(router(stopped, 100), "POST", "/links/drop", "{}").await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(body["error"], "runtime stopped");
        }

        #[tokio::test]
        async fn clients_lists_client_info() {
            let stub = Stub::new();
            let seen = stub.seen.clone();
            let app = router(stub, 100);
            let (status, body) = call(app.clone(), "GET", "/clients", "").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                body,
                json!([{
                    "conn": 7,
                    "registered": true,
                    "nick": "alice",
                    "session": null,
                    "ip": "192.0.2.1",
                    "tls": true,
                    "account": "alice",
                    "channels": ["#ircu3"],
                    "ghost": false,
                }])
            );
            assert_eq!(*seen.lock().expect("lock"), ["clients"]);
            let (status, _) = call(app, "POST", "/clients", "{}").await;
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

            let mut stopped = Stub::new();
            stopped.snapshot = None;
            let (status, body) = call(router(stopped, 100), "GET", "/clients", "").await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(body["error"], "runtime stopped");
        }

        #[tokio::test]
        async fn audit_since_parameter() {
            let stub = Stub::new();
            let seen = stub.seen.clone();
            let app = router(stub, 100);
            let (status, body) = call(app.clone(), "GET", "/audit?since=5", "").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body, json!({"next": 5, "events": []}));
            let (status, _) = call(app.clone(), "GET", "/audit", "").await;
            assert_eq!(status, StatusCode::OK);
            let (status, body) = call(app, "GET", "/audit?since=-1", "").await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(body["error"].is_string());
            assert_eq!(*seen.lock().expect("lock"), ["audit 5", "audit 0"]);
        }
    }

    /// End to end against a real runtime (plain TCP transport, single node).
    #[cfg(feature = "test-control")]
    mod live {
        use tokio::net::TcpListener;

        use super::*;
        use crate::runtime::{PlainTcp, Runtime};

        async fn node() -> Runtime {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let cfg = quick_cfg();
            let transport = Arc::new(PlainTcp::new(cfg.server_id, cfg.network.clone()));
            Runtime::start(cfg, listener, transport).expect("start")
        }

        /// Injects probes until one is accepted (the node may not be ready at first).
        async fn inject_ok(app: &Router, value: u64) -> Value {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let body = format!(r#"{{"op":"probe","value":{value}}}"#);
                let (status, resp) = call(app.clone(), "POST", "/inject", &body).await;
                if status == StatusCode::OK || status == StatusCode::ACCEPTED {
                    return resp;
                }
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{resp}");
                assert!(tokio::time::Instant::now() < deadline, "never accepted");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        #[tokio::test]
        async fn malformed_json_leaves_node_running() {
            let r = node().await;
            let app = router(r.handle(), 2_000);
            let (status, _) = call(app.clone(), "POST", "/inject", "{\"op\":").await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            let (status, _) = call(app.clone(), "POST", "/clock", "nope").await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            let (status, _) = call(app.clone(), "GET", "/state", "").await;
            assert_eq!(status, StatusCode::OK);
            let base = wait_settled(&app).await;
            let resp = inject_ok(&app, 1).await;
            assert_eq!(resp["seq"], base + 1);
            r.shutdown().await;
        }

        #[tokio::test]
        async fn clock_changes_subsequent_stamps() {
            let r = node().await;
            let app = router(r.handle(), 2_000);
            let base = wait_settled(&app).await;
            inject_ok(&app, 1).await;
            let day: i64 = 86_400_000;
            let (status, _) = call(
                app.clone(),
                "POST",
                "/clock",
                &format!(r#"{{"offset_ms":{day}}}"#),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            inject_ok(&app, 2).await;
            // Only the probes: skip the node-internal events created before them.
            let (_, page) = call(app.clone(), "GET", &format!("/audit?since={base}"), "").await;
            let events = page["events"].as_array().expect("events");
            assert_eq!(events.len(), 2, "{page}");
            let wall = |i: usize| events[i]["stamp"]["wall_ms"].as_u64().expect("wall_ms");
            assert!(wall(1) >= wall(0) + 86_000_000, "{page}");
            r.shutdown().await;
        }

        #[tokio::test]
        async fn audit_pages_through_created_events() {
            let r = node().await;
            let app = router(r.handle(), 2_000);
            // Node-internal events (the rules activation) come first; the probes follow.
            let base = wait_settled(&app).await;
            for v in 1..=3 {
                inject_ok(&app, v).await;
            }
            let end = base + 3;
            let (_, all) = call(app.clone(), "GET", "/audit?since=0", "").await;
            assert_eq!(all["next"], end);
            let all_events = all["events"].as_array().expect("events");
            assert_eq!(all_events.len() as u64, end, "{all}");
            let probes = all_events
                .iter()
                .filter(|e| e["payload"].get("Probe").is_some())
                .count();
            assert_eq!(probes, 3, "{all}");
            let since = end - 1;
            let (_, tail) = call(app.clone(), "GET", &format!("/audit?since={since}"), "").await;
            assert_eq!(tail["next"], end);
            let tail_events = tail["events"].as_array().expect("events");
            assert_eq!(tail_events.len(), 1);
            assert_eq!(tail_events[0]["seq"], end);
            let (_, none) = call(app.clone(), "GET", &format!("/audit?since={end}"), "").await;
            assert_eq!(none, json!({"next": end, "events": []}));
            let (status, beyond) = call(app, "GET", "/audit?since=99", "").await;
            assert_eq!(status, StatusCode::OK, "{beyond}");
            r.shutdown().await;
        }

        #[tokio::test]
        async fn trace_switches_a_live_node() {
            use crate::runtime::Setup;

            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let cfg = quick_cfg();
            let transport = Arc::new(PlainTcp::new(cfg.server_id, cfg.network.clone()));
            let mut setup = Setup::new(cfg, listener, transport);
            setup.trace = TraceSettings {
                frames: true,
                full: false,
            };
            let r = Runtime::launch(setup).expect("launch");
            let app = router(r.handle(), 2_000);
            let (status, body) = call(app.clone(), "GET", "/trace", "").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body, json!({"frames": true, "full": false}));
            let (status, _) = call(app.clone(), "POST", "/trace", r#"{"frames":false}"#).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(r.handle().trace(), TraceSettings::default());
            r.shutdown().await;
        }

        #[tokio::test]
        async fn links_drop_on_a_live_node_without_links() {
            let r = node().await;
            let app = router(r.handle(), 2_000);
            let (status, body) = call(app, "POST", "/links/drop", "").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body, json!({"dropped": []}));
            r.shutdown().await;
        }

        #[tokio::test]
        async fn clients_lists_a_live_client() {
            use crate::runtime::test_client::TestClient;
            use crate::runtime::{ClientListener, Setup};

            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let client_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let client_addr = client_listener.local_addr().expect("addr");
            let cfg = quick_cfg();
            let transport = Arc::new(PlainTcp::new(cfg.server_id, cfg.network.clone()));
            let mut setup = Setup::new(cfg, listener, transport);
            setup.client_listeners = vec![ClientListener::new(client_listener, None)];
            let r = Runtime::launch(setup).expect("launch");
            let app = router(r.handle(), 2_000);
            let (status, body) = call(app.clone(), "GET", "/clients", "").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body, json!([]));
            let mut c = TestClient::plain(client_addr).await;
            c.register("alice").await;
            let (status, body) = call(app, "GET", "/clients", "").await;
            assert_eq!(status, StatusCode::OK);
            let list = body.as_array().expect("array");
            assert_eq!(list.len(), 1, "{body}");
            assert_eq!(list[0]["conn"], 1);
            assert_eq!(list[0]["nick"], "alice");
            assert_eq!(list[0]["registered"], true);
            assert_eq!(list[0]["tls"], false);
            assert_eq!(list[0]["ip"], "127.0.0.1");
            assert!(list[0]["session"].is_string(), "{body}");
            r.shutdown().await;
        }

        #[tokio::test]
        async fn network_config_reaches_a_live_node() {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let mut cfg = quick_cfg();
            cfg.ack_timeout_ms = 100;
            cfg.admin_key = Some(ircu3_core::netconfig::public_key(&[3; 32]));
            let transport = Arc::new(PlainTcp::new(cfg.server_id, cfg.network.clone()));
            let r = Runtime::start(cfg, listener, transport).expect("start");
            let app = router(r.handle(), 100);
            wait_settled(&app).await;
            // Alone: nobody acks it, but the node applies it.
            let (status, body) = call(app.clone(), "POST", "/network-config", &signed_body()).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(body["accepted"], true);
            let (_, st) = call(app.clone(), "GET", "/state", "").await;
            assert_eq!(st["state"]["network"]["version"], 1, "{st}");
            // The same version again is not newer.
            let (status, body) = call(app, "POST", "/network-config", &signed_body()).await;
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert_eq!(body["error"], "not newer");
            r.shutdown().await;
        }

        #[tokio::test]
        async fn stopped_node_answers_503() {
            let r = node().await;
            let app = router(r.handle(), 2_000);
            r.shutdown().await;
            let (status, body) = call(app.clone(), "GET", "/state", "").await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(body["error"], "runtime stopped");
            let (status, _) = call(app, "POST", "/inject", r#"{"op":"probe","value":1}"#).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        }
    }

    fn upgrade_app() -> (
        Router,
        crate::handover::upgrade::Upgrades,
        tokio::sync::mpsc::Receiver<crate::handover::upgrade::UpgradeRequest>,
    ) {
        use crate::handover::upgrade::{UpgradeStatus, Upgrades};
        let (upgrades, rx) = Upgrades::new(UpgradeStatus::idle(None));
        let app = router(Stub::new(), 2_000).merge(upgrade_routes(upgrades.clone()));
        (app, upgrades, rx)
    }

    #[tokio::test]
    async fn upgrade_is_started_once_and_reported() {
        let (app, _upgrades, mut rx) = upgrade_app();
        let (status, body) = call(app.clone(), "GET", "/upgrade/status", "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["state"], "idle");
        assert_eq!(body["pid"], std::process::id());
        assert!(
            body["build"]
                .as_str()
                .is_some_and(|b| b.starts_with("ircd "))
        );
        assert_eq!(body["version"], ircu3_version::VERSION);
        assert!(body["last_upgrade"].is_null());

        let (status, body) = call(app.clone(), "POST", "/upgrade", "").await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let id = body["id"].as_str().expect("id").to_string();
        let (status, body) = call(app.clone(), "POST", "/upgrade", "{}").await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["id"], id.as_str());
        let (_, body) = call(app.clone(), "GET", "/upgrade/status", "").await;
        assert_eq!(body["state"], "running");
        assert_eq!(body["id"], id.as_str());
        let req = rx.recv().await.expect("request");
        assert_eq!(req.id, id);
        assert!(!req.allow_rules_downgrade);
    }

    #[tokio::test]
    async fn upgrade_options_are_checked() {
        let (app, _upgrades, mut rx) = upgrade_app();
        let (status, _) = call(app.clone(), "POST", "/upgrade", "{\"frob\":1}").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = call(app.clone(), "POST", "/upgrade", "not json").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = call(
            app.clone(),
            "POST",
            "/upgrade",
            "{\"allow_rules_downgrade\":true}",
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert!(rx.recv().await.expect("request").allow_rules_downgrade);
        let (status, _) = call(app, "GET", "/upgrade", "").await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn upgrade_fault_is_a_test_control_option() {
        let (app, _upgrades, mut rx) = upgrade_app();
        let (status, _) = call(app, "POST", "/upgrade", "{\"fault\":\"decline\"}").await;
        if cfg!(feature = "test-control") {
            assert_eq!(status, StatusCode::ACCEPTED);
            assert_eq!(
                rx.recv().await.expect("request").fault.as_deref(),
                Some("decline")
            );
        } else {
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
    }

    // ---- Metrics (`crate::metrics`) ----

    fn metrics_source() -> crate::metrics::Source<Stub> {
        let (upgrades, _requests) =
            Upgrades::new(crate::handover::upgrade::UpgradeStatus::idle(None));
        crate::metrics::Source {
            node: Stub::new(),
            upgrades,
            profile: crate::launch::Profile::Server,
            started_unix_ms: 1_700_000_000_000,
        }
    }

    /// `method uri` on `app` with `headers`: the status, the `Content-Type` and the body as text.
    async fn text(
        app: Router,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, String, String) {
        let mut req = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let resp = app
            .oneshot(req.body(Body::empty()).expect("request"))
            .await
            .expect("infallible");
        let status = resp.status();
        let ctype = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 24)
            .await
            .expect("body");
        (
            status,
            ctype,
            String::from_utf8(bytes.to_vec()).expect("UTF-8"),
        )
    }

    /// Without `on_admin` the admin API has no `/metrics`.
    #[tokio::test]
    async fn the_admin_api_has_no_metrics_unless_enabled() {
        let (status, body) = call(router(Stub::new(), 2_000), "GET", "/metrics", "").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, json!({"error": "not found"}));
    }

    /// With `on_admin`: `GET /metrics` in the text format, behind the admin token like every endpoint.
    #[tokio::test]
    async fn metrics_on_the_admin_api_need_the_admin_token() {
        let app = || {
            with_tokens(
                router(Stub::new(), 2_000).merge(crate::metrics::routes(metrics_source())),
                Some(&AdminToken(TOKEN.into())),
                None,
            )
        };
        let (status, _, _) = text(app(), "GET", "/metrics", &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let auth = format!("Bearer {TOKEN}");
        let (status, ctype, body) =
            text(app(), "GET", "/metrics", &[("authorization", &auth)]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ctype, crate::metrics::CONTENT_TYPE);
        for want in [
            "# TYPE ircu3_up gauge\nircu3_up 1\n",
            "ircu3_local_clients 3\n",
            "ircu3_process_start_time_seconds 1700000000\n",
            "ircu3_upgrades_total{outcome=\"failed\"} 0\n",
        ] {
            assert!(body.contains(want), "missing {want:?} in\n{body}");
        }
        // The rest of the admin API is unchanged.
        let (status, _) = call_auth(app(), "GET", "/summary", "", Some(&auth)).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call_auth(app(), "POST", "/metrics", "{}", Some(&auth)).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    }

    /// The metrics listener serves `GET /metrics` and nothing else; without a token, behind the browser guard.
    #[tokio::test]
    async fn the_metrics_listener_serves_only_metrics() {
        let app = || crate::metrics::listener_router(metrics_source(), None);
        let local = [("host", "127.0.0.1:9615")];
        let (status, ctype, body) = text(app(), "GET", "/metrics", &local).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ctype, crate::metrics::CONTENT_TYPE);
        assert!(body.contains("\nircu3_ready "), "{body}");
        for uri in [
            "/state",
            "/summary",
            "/network-chain",
            "/upgrade/status",
            "/",
        ] {
            let (status, _, _) = text(app(), "GET", uri, &local).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        }
        let json_post = [local[0], ("content-type", "application/json")];
        let (status, _, _) = text(app(), "POST", "/metrics", &json_post).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        // DNS rebinding: a name for a Host, or a cross-origin request, is refused.
        let (status, _, _) = text(app(), "GET", "/metrics", &[("host", "evil.example:9615")]).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = text(
            app(),
            "GET",
            "/metrics",
            &[
                ("host", "127.0.0.1:9615"),
                ("origin", "http://evil.example"),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    /// With `token`, the metrics listener needs it, and takes any `Host` (a scraper may name the server).
    #[tokio::test]
    async fn the_metrics_token_guards_the_metrics_listener() {
        const METRICS_TOKEN: &str = "metrics-t0ken-0123456789";
        let app = || {
            crate::metrics::listener_router(
                metrics_source(),
                Some(&AdminToken(METRICS_TOKEN.into())),
            )
        };
        let host = ("host", "hub1.example.net:9615");
        let admin = format!("Bearer {TOKEN}");
        for auth in [None, Some(admin.as_str()), Some("Bearer")] {
            let mut headers = vec![host];
            if let Some(a) = auth {
                headers.push(("authorization", a));
            }
            let (status, _, _) = text(app(), "GET", "/metrics", &headers).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{auth:?}");
        }
        let auth = format!("Bearer {METRICS_TOKEN}");
        let (status, _, body) =
            text(app(), "GET", "/metrics", &[host, ("authorization", &auth)]).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.starts_with("# HELP ircu3_up "), "{body}");
        let (status, _, _) = text(app(), "GET", "/state", &[host, ("authorization", &auth)]).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// A stopped node: `503`, as on every endpoint.
    #[tokio::test]
    async fn metrics_of_a_stopped_node_are_unavailable() {
        let mut source = metrics_source();
        source.node.snapshot = None;
        let (status, _, _) = text(
            crate::metrics::listener_router(source, None),
            "GET",
            "/metrics",
            &[("host", "127.0.0.1")],
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    // ---- Hardening (DNS rebinding, CSRF, slow headers, /state load) ----

    /// `method uri` through [`harden`] with `headers`; the status.
    async fn hardened(method: &str, uri: &str, headers: &[(&str, &str)]) -> StatusCode {
        let app = harden(router(Stub::new(), 2_000));
        let mut req = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let req = req.body(Body::from("{}")).expect("request");
        app.oneshot(req).await.expect("infallible").status()
    }

    #[tokio::test]
    async fn only_ip_literal_or_localhost_hosts_are_served() {
        for host in [
            "127.0.0.1:8080",
            "127.0.0.1",
            "[::1]:8080",
            "[::1]",
            "192.0.2.7:18080",
            "localhost:8080",
            "LOCALHOST",
        ] {
            assert_eq!(
                hardened("GET", "/state", &[("host", host)]).await,
                StatusCode::OK,
                "{host}"
            );
        }
        for host in [
            "evil.example",
            "evil.example:8080",
            "127.0.0.1.nip.io:8080",
            "localhost.evil.example",
            "[::1",
            "127.0.0.1:port",
            "",
        ] {
            assert_eq!(
                hardened("GET", "/state", &[("host", host)]).await,
                StatusCode::FORBIDDEN,
                "{host:?}"
            );
        }
        assert_eq!(
            hardened("GET", "/state", &[]).await,
            StatusCode::FORBIDDEN,
            "no Host"
        );
    }

    #[tokio::test]
    async fn requests_with_an_origin_are_refused() {
        let host = ("host", "127.0.0.1:8080");
        for origin in ["http://evil.example", "null", "http://127.0.0.1:8080"] {
            assert_eq!(
                hardened("GET", "/state", &[host, ("origin", origin)]).await,
                StatusCode::FORBIDDEN,
                "{origin}"
            );
        }
    }

    #[tokio::test]
    async fn posts_need_a_json_content_type() {
        let host = ("host", "127.0.0.1:8080");
        assert_eq!(
            hardened("POST", "/network-config", &[host]).await,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        for ctype in [
            "text/plain",
            "application/x-www-form-urlencoded",
            "multipart/form-data; boundary=x",
        ] {
            assert_eq!(
                hardened("POST", "/network-config", &[host, ("content-type", ctype)]).await,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "{ctype}"
            );
        }
        for ctype in ["application/json", "Application/JSON; charset=utf-8"] {
            // Past the check: the stub's body is not a signed config.
            assert_eq!(
                hardened("POST", "/network-config", &[host, ("content-type", ctype)]).await,
                StatusCode::BAD_REQUEST,
                "{ctype}"
            );
        }
        // GETs need none.
        assert_eq!(hardened("GET", "/state", &[host]).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn concurrent_state_requests_are_limited() {
        let release = Arc::new(tokio::sync::Notify::new());
        let entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let slow = {
            let (release, entered) = (release.clone(), entered.clone());
            move || {
                let (release, entered) = (release.clone(), entered.clone());
                async move {
                    entered.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    release.notified().await;
                    "done"
                }
            }
        };
        let app: Router = Router::new().route("/state", get(slow)).route_layer(
            axum::middleware::from_fn_with_state(
                Limit::new(2, Duration::from_millis(200)),
                limited,
            ),
        );
        let req = || {
            Request::builder()
                .uri("/state")
                .body(Body::empty())
                .expect("request")
        };
        let a = tokio::spawn(app.clone().oneshot(req()));
        let b = tokio::spawn(app.clone().oneshot(req()));
        while entered.load(std::sync::atomic::Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
        let third = app.clone().oneshot(req()).await.expect("infallible");
        assert_eq!(third.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(entered.load(std::sync::atomic::Ordering::SeqCst), 2);
        release.notify_waiters();
        for r in [a, b] {
            assert_eq!(r.await.expect("task").expect("ok").status(), StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn slow_request_headers_are_cut_off() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve_with(
            listener,
            router(Stub::new(), 2_000),
            async {
                let _ = stopped.await;
            },
            Duration::from_millis(300),
        ));
        let mut slow = tokio::net::TcpStream::connect(addr).await.expect("connect");
        slow.write_all(b"GET /state HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            .await
            .expect("write");
        let mut sink = Vec::new();
        let closed =
            tokio::time::timeout(Duration::from_secs(3), slow.read_to_end(&mut sink)).await;
        assert!(
            closed.is_ok(),
            "the server waited for the rest of the headers"
        );
        // A complete request is still served.
        let mut ok = tokio::net::TcpStream::connect(addr).await.expect("connect");
        ok.write_all(b"GET /state HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .expect("write");
        let mut resp = String::new();
        ok.read_to_string(&mut resp).await.expect("read");
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        let _ = stop.send(());
        server.await.expect("task").expect("serve");
    }
}
