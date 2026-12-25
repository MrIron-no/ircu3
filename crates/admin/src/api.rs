//! The HTTP side: [`App`] (state and router) and [`run`] (the binary's main loop).
//!
//! | Path | |
//! | --- | --- |
//! | `GET /`, `GET /assets/*` | the app ([`crate::assets`]) |
//! | `POST /api/login` | `{name, password}` → session (cookie) |
//! | `POST /api/logout`, `GET /api/session` | end the session; who is logged in, role, CSRF token |
//! | `GET /api/map` | `{status, map}`: the mesh map ([`crate::links::MapView`]) and the poll status |
//! | `GET /api/mesh` | the diagnostics view ([`crate::meshview::MeshView`]) |
//! | `GET /api/compare` | every node's own view, when the harness polls them all (else 404) |
//! | `GET`/`POST /api/layout` | the user's map positions |
//! | `GET /api/audit`, `GET /api/users` | the audit log's newest records, the users (admins only) |
//! | `GET /api/lookup/*` | user and channel lookups through the hub ([`lookup`]) |
//! | `/api/network/*` | the config editor and the history ([`network`]) |
//!
//! Every request passes [`session::check_request`] (`Host`, and for `POST` a same-origin `Origin` and
//! `Content-Type: application/json`) and gets the security headers ([`SECURITY_HEADERS`]). Every `/api` request but
//! the login needs a session; every `POST` but the login also needs the session's CSRF token in `X-CSRF-Token`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use anyhow::Context;
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::assets;
use crate::audit::{self, Audit};
use crate::config::{AppConfig, ServeConfig};
use crate::draft::Drafts;
use crate::hub::HubClient;
use crate::layout::{Layouts, Positions};
use crate::meshview::MeshView;
use crate::poller::{self, Live, PollStatus, SharedLive};
use crate::serve::ClientAddr;
use crate::session::{self, LoginLimiter, Role, Session, Sessions};
use crate::unix_ms;

/// The strict content security policy: nothing inline, nothing from elsewhere.
pub const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
                       connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// Headers on every response.
pub const SECURITY_HEADERS: [(&str, &str); 5] = [
    ("content-security-policy", CSP),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("x-frame-options", "DENY"),
    ("cross-origin-opener-policy", "same-origin"),
];

/// Largest request body (`/api` takes small JSON documents).
pub const MAX_BODY: usize = 256 * 1024;
/// Audit records `GET /api/audit` returns.
pub const AUDIT_PAGE: usize = 200;
/// The user name of the open mode (no `[[user]]`).
pub const OPEN_USER: &str = "local";

/// The app: its config, the hub client, the latest poll, sessions, layouts and the audit log.
#[derive(Clone)]
pub struct App {
    inner: Arc<Inner>,
}

struct Inner {
    cfg: AppConfig,
    hub: HubClient,
    live: SharedLive,
    sessions: Sessions,
    limiter: LoginLimiter,
    layouts: Layouts,
    audit: Audit,
    drafts: Drafts,
    lookups: lookup::LookupLimiter,
    /// The CSRF token of the open mode (no logins): one for every browser.
    open_csrf: String,
}

impl App {
    pub fn new(cfg: AppConfig) -> anyhow::Result<App> {
        let hub = HubClient::new(&cfg.hub_url, cfg.hub_token.clone())?;
        let layouts = Layouts::load(cfg.layout_file.clone())?;
        Ok(App {
            inner: Arc::new(Inner {
                hub,
                live: Arc::new(RwLock::new(Live::default())),
                sessions: Sessions::new(cfg.session_idle),
                limiter: LoginLimiter::default(),
                layouts,
                audit: Audit::new(cfg.audit_log.clone()),
                drafts: Drafts::default(),
                lookups: lookup::LookupLimiter::default(),
                open_csrf: session::random_token(),
                cfg,
            }),
        })
    }

    /// The hub client (the harness repoints it when a container's port changes).
    pub fn hub(&self) -> &HubClient {
        &self.inner.hub
    }

    /// Polls the hub every second, for ever.
    pub fn spawn_poller(&self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(poller::run(self.inner.hub.clone(), self.inner.live.clone()))
    }

    /// One poll of the hub.
    pub async fn poll_once(&self) {
        poller::poll_once(&self.inner.hub, &self.inner.live).await;
    }

    /// Publishes every node's own view (the test harness polls each node directly to compare them during a
    /// split); `None` removes it.
    pub fn set_compare(&self, view: Option<MeshView>) {
        self.live().compare = view;
    }

    /// The rules version the network runs, as the hub's latest poll shows it: what a posted config is checked
    /// at. The initial rules version before the first good poll.
    fn network_rules(&self) -> u16 {
        let l = self.inner.live.read().unwrap_or_else(|e| e.into_inner());
        l.map
            .as_ref()
            .map_or(ircu3_core::rules::INITIAL_RULES, |m| m.hub.rules_version)
    }

    fn live(&self) -> std::sync::RwLockWriteGuard<'_, Live> {
        self.inner.live.write().unwrap_or_else(|e| e.into_inner())
    }

    /// The routes, behind the request guard and the security headers.
    pub fn router(&self) -> Router {
        let api = Router::new()
            .route("/api/login", post(login))
            .route("/api/logout", post(logout))
            .route("/api/session", get(session_info))
            .route("/api/map", get(map))
            .route("/api/mesh", get(mesh))
            .route("/api/compare", get(compare))
            .route("/api/layout", get(layout_get).post(layout_set))
            .route("/api/audit", get(audit_tail))
            .route("/api/users", get(users))
            .merge(network::routes())
            .merge(lookup::routes())
            .fallback(api_not_found)
            .route_layer(axum::middleware::from_fn_with_state(
                self.clone(),
                authenticate,
            ))
            .layer(DefaultBodyLimit::max(MAX_BODY));
        Router::new()
            .route("/", get(page))
            .route("/assets/{*path}", get(asset))
            .merge(api)
            .with_state(self.clone())
            .layer(axum::middleware::from_fn_with_state(self.clone(), guard))
    }

    /// The session of a request: its cookie's, or in the open mode the one implicit session.
    fn session_of(&self, headers: &HeaderMap) -> Option<Session> {
        let i = &self.inner;
        if i.cfg.users.is_empty() {
            let role = if i.cfg.read_only {
                Role::Viewer
            } else {
                Role::Admin
            };
            return Some(Session::detached(OPEN_USER, role, &i.open_csrf));
        }
        let token = session::cookie(headers, session::COOKIE)?;
        i.sessions.get(token)
    }

    fn record(&self, user: &str, action: &str, result: &str, addr: Option<IpAddr>) {
        self.inner.audit.record(&audit::Entry {
            unix_ms: unix_ms(),
            user: user.to_string(),
            action: action.to_string(),
            result: result.to_string(),
            address: addr.map(|a| a.to_string()),
            detail: None,
            base_head: None,
            new_head: None,
        });
    }
}

fn error(status: StatusCode, message: impl std::fmt::Display) -> Response {
    (status, Json(json!({ "error": message.to_string() }))).into_response()
}

/// Every request: the `Host`/`Origin`/content-type checks, then the security headers on the answer.
async fn guard(State(app): State<App>, req: Request, next: Next) -> Response {
    let cfg = &app.inner.cfg;
    let api = req.uri().path().starts_with("/api/");
    let mut resp =
        match session::check_request(req.method(), req.headers(), &cfg.public_names, cfg.tls) {
            Ok(()) => next.run(req).await,
            Err(refusal) => {
                let status = match refusal {
                    session::Refusal::ContentType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    _ => StatusCode::FORBIDDEN,
                };
                error(status, refusal.message())
            }
        };
    let h = resp.headers_mut();
    for (k, v) in SECURITY_HEADERS {
        h.insert(k, HeaderValue::from_static(v));
    }
    if api {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

/// `/api`: a session for everything but the login, and its CSRF token on every `POST`.
async fn authenticate(State(app): State<App>, mut req: Request, next: Next) -> Response {
    if req.uri().path() == "/api/login" {
        return next.run(req).await;
    }
    let Some(session) = app.session_of(req.headers()) else {
        return error(StatusCode::UNAUTHORIZED, "login required");
    };
    if req.method() != Method::GET && req.method() != Method::HEAD {
        let presented = req
            .headers()
            .get(session::CSRF_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if !session::tokens_match(presented, &session.csrf) {
            return error(StatusCode::FORBIDDEN, "missing or wrong CSRF token");
        }
    }
    req.extensions_mut().insert(session);
    next.run(req).await
}

fn require_admin(session: &Session) -> Result<(), Response> {
    if session.role == Role::Admin {
        Ok(())
    } else {
        Err(error(StatusCode::FORBIDDEN, "admins only"))
    }
}

fn client_ip(addr: Option<Extension<ClientAddr>>) -> IpAddr {
    addr.map_or(
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        |Extension(ClientAddr(a))| a.ip(),
    )
}

fn static_file(path: &str, headers: &HeaderMap) -> Response {
    let Some((asset, etag)) = assets::find(path) else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let fresh = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|t| t.trim() == etag));
    let common = [(header::ETAG, etag), (header::CACHE_CONTROL, "no-cache")];
    if fresh {
        return (StatusCode::NOT_MODIFIED, common).into_response();
    }
    (
        common,
        [(header::CONTENT_TYPE, asset.content_type)],
        asset.body,
    )
        .into_response()
}

async fn page(headers: HeaderMap) -> Response {
    static_file("/", &headers)
}

async fn asset(Path(path): Path<String>, headers: HeaderMap) -> Response {
    static_file(&format!("/assets/{path}"), &headers)
}

async fn api_not_found() -> Response {
    error(StatusCode::NOT_FOUND, "not found")
}

#[derive(Deserialize)]
struct LoginBody {
    name: String,
    password: String,
}

async fn login(
    State(app): State<App>,
    addr: Option<Extension<ClientAddr>>,
    body: axum::body::Bytes,
) -> Response {
    let cfg = &app.inner.cfg;
    if cfg.users.is_empty() {
        return error(StatusCode::BAD_REQUEST, "this ircu3-admin has no logins");
    }
    let Ok(LoginBody { name, password }) = serde_json::from_slice::<LoginBody>(&body) else {
        return error(
            StatusCode::BAD_REQUEST,
            "expected {\"name\": ..., \"password\": ...}",
        );
    };
    let ip = client_ip(addr);
    let tried: String = name.chars().take(64).collect();
    if !app.inner.limiter.allowed(ip) {
        app.record(&tried, "login", "rate_limited", Some(ip));
        return error(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed logins; wait a minute",
        );
    }
    let Some(role) = session::verify(&cfg.users, &name, &password).await else {
        app.inner.limiter.failed(ip);
        app.record(&tried, "login", "denied", Some(ip));
        return error(StatusCode::UNAUTHORIZED, "wrong name or password");
    };
    let (token, session) = app.inner.sessions.create(&name, role);
    app.record(&name, "login", "ok", Some(ip));
    let mut resp = Json(session_json(&app, &session)).into_response();
    if let Ok(v) = HeaderValue::from_str(&session::set_cookie(&token, cfg.tls)) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp
}

async fn logout(
    State(app): State<App>,
    Extension(session): Extension<Session>,
    addr: Option<Extension<ClientAddr>>,
    headers: HeaderMap,
) -> Response {
    if let Some(token) = session::cookie(&headers, session::COOKIE) {
        app.inner.sessions.remove(token);
    }
    if !app.inner.cfg.users.is_empty() {
        app.record(&session.user, "logout", "ok", Some(client_ip(addr)));
    }
    let mut resp = Json(json!({ "ok": true })).into_response();
    if let Ok(v) = HeaderValue::from_str(&session::set_cookie("", app.inner.cfg.tls)) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp
}

fn session_json(app: &App, s: &Session) -> serde_json::Value {
    let cfg = &app.inner.cfg;
    json!({
        "user": s.user,
        "role": s.role,
        "csrf": s.csrf,
        "logins": !cfg.users.is_empty(),
        "read_only": cfg.read_only,
        "can_edit": network::edit_refusal(app, s).is_none(),
        "hub_url": app.inner.hub.base(),
        "audit": app.inner.audit.enabled(),
        "network_admin_key": cfg.network_admin_key.is_some(),
    })
}

async fn session_info(State(app): State<App>, Extension(s): Extension<Session>) -> Response {
    Json(session_json(&app, &s)).into_response()
}

async fn map(State(app): State<App>) -> Response {
    let l = app.inner.live.read().unwrap_or_else(|e| e.into_inner());
    let status = PollStatus {
        hub_url: app.inner.hub.base(),
        hub_error: l.hub_error.clone(),
        updated_ms: l.updated_ms,
        now_ms: unix_ms(),
    };
    Json(json!({ "status": status, "map": l.map, "compare": l.compare.is_some() })).into_response()
}

async fn mesh(State(app): State<App>) -> Response {
    let l = app.inner.live.read().unwrap_or_else(|e| e.into_inner());
    match &l.mesh {
        Some(v) => Json(v).into_response(),
        None => error(StatusCode::SERVICE_UNAVAILABLE, "no poll yet"),
    }
}

async fn compare(State(app): State<App>) -> Response {
    let l = app.inner.live.read().unwrap_or_else(|e| e.into_inner());
    match &l.compare {
        Some(v) => Json(v).into_response(),
        None => error(
            StatusCode::NOT_FOUND,
            "no comparison: ircu3-admin talks to one hub",
        ),
    }
}

async fn layout_get(State(app): State<App>, Extension(s): Extension<Session>) -> Response {
    Json(json!({ "positions": app.inner.layouts.get(&s.user) })).into_response()
}

#[derive(Deserialize)]
struct LayoutBody {
    positions: Positions,
}

async fn layout_set(
    State(app): State<App>,
    Extension(s): Extension<Session>,
    body: axum::body::Bytes,
) -> Response {
    let Ok(LayoutBody { positions }) = serde_json::from_slice::<LayoutBody>(&body) else {
        return error(
            StatusCode::BAD_REQUEST,
            "expected {\"positions\": {name: [x, y]}}",
        );
    };
    match app.inner.layouts.set(&s.user, positions) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => error(StatusCode::BAD_REQUEST, format!("{e:#}")),
    }
}

async fn audit_tail(State(app): State<App>, Extension(s): Extension<Session>) -> Response {
    if let Err(r) = require_admin(&s) {
        return r;
    }
    match app.inner.audit.tail(AUDIT_PAGE) {
        Ok(entries) => Json(json!({
            "enabled": app.inner.audit.enabled(),
            "entries": entries,
        }))
        .into_response(),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
    }
}

async fn users(State(app): State<App>, Extension(s): Extension<Session>) -> Response {
    if let Err(r) = require_admin(&s) {
        return r;
    }
    let users: Vec<_> = app
        .inner
        .cfg
        .users
        .iter()
        .map(|u| json!({ "name": u.name, "role": u.role }))
        .collect();
    Json(json!({ "users": users })).into_response()
}

/// The binary's main loop: polls the hub and serves the app on `serve.listen` (TLS when configured).
pub async fn run(serve: ServeConfig, cfg: AppConfig) -> anyhow::Result<()> {
    let tls = match &serve.tls {
        Some((cert, key)) => Some(ircu3_host::tls::load_client_acceptor(cert, key)?),
        None => None,
    };
    let app = App::new(cfg)?;
    let listener = tokio::net::TcpListener::bind(serve.listen)
        .await
        .with_context(|| format!("listen {}", serve.listen))?;
    let addr: SocketAddr = listener.local_addr()?;
    let scheme = if tls.is_some() { "https" } else { "http" };
    tracing::info!(url = %format!("{scheme}://{addr}/"), hub = %app.hub().base(), "ircu3-admin up");
    app.spawn_poller();
    crate::serve::serve(listener, app.router(), tls).await;
    Ok(())
}

mod lookup;
mod network;

#[cfg(test)]
mod tests;
