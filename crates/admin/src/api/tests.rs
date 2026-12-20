//! The router over a real listener: logins, sessions, CSRF, `Origin`/`Host` checks, roles, the open mode, static
//! files, and the map from a stub hub.

use std::time::Duration;

use axum::routing::get;
use reqwest::StatusCode;
use serde_json::{Value, json};

use super::*;
use crate::session::tests::users;

async fn listen(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(crate::serve::serve(listener, router, None));
    format!("http://{addr}")
}

/// A hub stub: `/summary` answers `summary`, `/network-config` 404 (no signed config yet).
async fn stub_hub(summary: Value) -> String {
    let router = Router::new()
        .route(
            "/summary",
            get(move || {
                let s = summary.clone();
                async move { Json(s) }
            }),
        )
        .route(
            "/network-config",
            get(|| async {
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({"error": "no signed network config"})),
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, router).await });
    format!("http://{addr}")
}

fn summary_json() -> Value {
    json!({
        "server_name": "hub1", "server_id": 1, "incarnation": 5, "ready": true,
        "halted": null, "stalled": false, "phase": "ready", "rules_version": 1,
        "majority": true, "net_version": null,
        "net_members": [
            {"id": 1, "name": "hub1", "role": "hub", "votes": 1},
            {"id": 2, "name": "hub2", "role": "hub", "votes": 1}
        ],
        "net_links": [["hub1", "hub2"]],
        "state_hash": "ab", "log_len": 0,
        "links": [{"peer": 2, "peer_incarnation": 7, "state": "established", "protocol": 3}],
        "reachable": [1, 2], "visible": [1, 2],
        "user_count": 0, "channel_count": 0, "servers": [], "users": [], "channels": [],
        "mesh": [
            {"id": 1, "name": "hub1", "incarnation": 5, "reachable": true, "heard_ms_ago": null,
             "interval_ms": 500, "branch": null, "max_rules_version": 1, "rules_version": 1,
             "state_digest": "d1", "applied": 3, "links": [{"peer": 2, "state": "established"}], "hears": [2]},
            {"id": 2, "name": "hub2", "incarnation": 7, "reachable": true, "heard_ms_ago": 100,
             "interval_ms": 500, "branch": null, "max_rules_version": 1, "rules_version": 1,
             "state_digest": "d1", "applied": 3, "links": [{"peer": 1, "state": "established"}], "hears": [1]}
        ]
    })
}

fn config_with_users() -> AppConfig {
    let mut cfg = AppConfig::local("http://127.0.0.1:1", None);
    cfg.read_only = false;
    cfg.users = users();
    cfg
}

async fn app_url(cfg: AppConfig) -> (App, String) {
    let app = App::new(cfg).expect("app");
    let url = listen(app.router()).await;
    (app, url)
}

fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client")
}

/// Logs in; the cookie header value and the CSRF token.
async fn login(url: &str, name: &str, password: &str) -> (String, String) {
    let resp = http()
        .post(format!("{url}/api/login"))
        .json(&json!({"name": name, "password": password}))
        .send()
        .await
        .expect("login");
    assert_eq!(resp.status(), StatusCode::OK);
    let set = resp.headers()[header::SET_COOKIE]
        .to_str()
        .expect("cookie")
        .to_string();
    let body: Value = resp.json().await.expect("json");
    let cookie = set.split(';').next().expect("pair").to_string();
    (cookie, body["csrf"].as_str().expect("csrf").to_string())
}

#[tokio::test]
async fn login_sets_a_strict_http_only_cookie_and_the_session_follows_it() {
    let (_app, url) = app_url(config_with_users()).await;
    let resp = http()
        .post(format!("{url}/api/login"))
        .json(&json!({"name": "alice", "password": "wrong"}))
        .send()
        .await
        .expect("login");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(resp.headers().get(header::SET_COOKIE).is_none());

    let resp = http()
        .post(format!("{url}/api/login"))
        .json(&json!({"name": "alice", "password": "alice-pw"}))
        .send()
        .await
        .expect("login");
    assert_eq!(resp.status(), StatusCode::OK);
    let set = resp.headers()[header::SET_COOKIE].to_str().expect("cookie");
    for part in ["ircu3_admin=", "HttpOnly", "SameSite=Strict", "Path=/"] {
        assert!(set.contains(part), "{set}");
    }
    assert!(!set.contains("Secure"), "plain HTTP: no Secure flag: {set}");
    let body: Value = resp.json().await.expect("json");
    assert_eq!(body["user"], "alice");
    assert_eq!(body["role"], "admin");
    assert_eq!(body["can_edit"], false, "no network admin key: read-only");

    let (cookie, _) = login(&url, "alice", "alice-pw").await;
    let resp = http()
        .get(format!("{url}/api/session"))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .expect("session");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    let s: Value = resp.json().await.expect("json");
    assert_eq!(s["user"], "alice");

    for path in ["/api/session", "/api/map", "/api/mesh", "/api/layout"] {
        let resp = http()
            .get(format!("{url}{path}"))
            .send()
            .await
            .expect("get");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{path}");
    }
    let resp = http()
        .get(format!("{url}/api/session"))
        .header(header::COOKIE, "ircu3_admin=0000")
        .send()
        .await
        .expect("session");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn posts_need_the_csrf_token_a_same_origin_and_json() {
    let (_app, url) = app_url(config_with_users()).await;
    let (cookie, csrf) = login(&url, "alice", "alice-pw").await;
    let layout = json!({"positions": {"hub1": [1.0, 2.0]}});
    let post = |token: Option<&str>| {
        let mut req = http()
            .post(format!("{url}/api/layout"))
            .header(header::COOKIE, &cookie)
            .json(&layout);
        if let Some(t) = token {
            req = req.header(session::CSRF_HEADER, t);
        }
        req
    };
    assert_eq!(
        post(None).send().await.expect("post").status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(Some("0123")).send().await.expect("post").status(),
        StatusCode::FORBIDDEN
    );
    let resp = post(Some(&csrf))
        .header(header::ORIGIN, "http://evil.example")
        .send()
        .await
        .expect("post");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let resp = post(Some(&csrf))
        .header(header::ORIGIN, url.as_str())
        .send()
        .await
        .expect("post");
    assert_eq!(resp.status(), StatusCode::OK);
    // A form post (what a cross-site page can send without CORS) is refused before anything else.
    let resp = http()
        .post(format!("{url}/api/layout"))
        .header(header::COOKIE, &cookie)
        .header(session::CSRF_HEADER, &csrf)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body("positions=1")
        .send()
        .await
        .expect("post");
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    // The login itself is guarded the same way.
    let resp = http()
        .post(format!("{url}/api/login"))
        .header(header::ORIGIN, "http://evil.example")
        .json(&json!({"name": "alice", "password": "alice-pw"}))
        .send()
        .await
        .expect("login");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = http()
        .get(format!("{url}/api/layout"))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .expect("layout");
    let body: Value = resp.json().await.expect("json");
    assert_eq!(body["positions"]["hub1"], json!([1.0, 2.0]));
}

#[tokio::test]
async fn a_foreign_host_is_refused_everywhere() {
    let (_app, url) = app_url(config_with_users()).await;
    for path in ["/", "/assets/app.css", "/api/session"] {
        let resp = http()
            .get(format!("{url}{path}"))
            .header(header::HOST, "evil.example:8091")
            .send()
            .await
            .expect("get");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{path}");
    }
    let resp = http()
        .get(format!("{url}/"))
        .header(header::HOST, "localhost:8091")
        .send()
        .await
        .expect("get");
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn viewers_may_look_but_not_administer() {
    let (_app, url) = app_url(config_with_users()).await;
    let (viewer, _) = login(&url, "victor", "victor-pw").await;
    let (admin, _) = login(&url, "alice", "alice-pw").await;
    for path in ["/api/users", "/api/audit"] {
        let resp = http()
            .get(format!("{url}{path}"))
            .header(header::COOKIE, &viewer)
            .send()
            .await
            .expect("get");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{path}");
        let resp = http()
            .get(format!("{url}{path}"))
            .header(header::COOKIE, &admin)
            .send()
            .await
            .expect("get");
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
    }
    let s: Value = http()
        .get(format!("{url}/api/session"))
        .header(header::COOKIE, &viewer)
        .send()
        .await
        .expect("get")
        .json()
        .await
        .expect("json");
    assert_eq!(s["role"], "viewer");
    assert_eq!(s["can_edit"], false);
    let users: Value = http()
        .get(format!("{url}/api/users"))
        .header(header::COOKIE, &admin)
        .send()
        .await
        .expect("get")
        .json()
        .await
        .expect("json");
    assert_eq!(
        users["users"],
        json!([{"name": "alice", "role": "admin"}, {"name": "victor", "role": "viewer"}])
    );
    assert!(!users.to_string().contains("argon2"), "no hashes: {users}");
}

#[tokio::test]
async fn failed_logins_are_rate_limited_and_audited() {
    let dir = std::env::temp_dir().join(format!("ircu3-admin-api-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let log = dir.join("audit.jsonl");
    let _ = std::fs::remove_file(&log);
    let mut cfg = config_with_users();
    cfg.audit_log = Some(log.clone());
    let (_app, url) = app_url(cfg).await;
    for _ in 0..session::LOGIN_FAILURES {
        let resp = http()
            .post(format!("{url}/api/login"))
            .json(&json!({"name": "alice", "password": "nope"}))
            .send()
            .await
            .expect("login");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    // Even the right password waits now.
    let resp = http()
        .post(format!("{url}/api/login"))
        .json(&json!({"name": "alice", "password": "alice-pw"}))
        .send()
        .await
        .expect("login");
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let text = std::fs::read_to_string(&log).expect("audit log");
    assert_eq!(
        text.matches("\"result\":\"denied\"").count(),
        session::LOGIN_FAILURES
    );
    assert_eq!(text.matches("\"result\":\"rate_limited\"").count(), 1);
    assert!(text.contains("\"address\":\"127.0.0.1\""), "{text}");
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[tokio::test]
async fn logout_ends_the_session() {
    let (_app, url) = app_url(config_with_users()).await;
    let (cookie, csrf) = login(&url, "alice", "alice-pw").await;
    let resp = http()
        .post(format!("{url}/api/logout"))
        .header(header::COOKIE, &cookie)
        .header(session::CSRF_HEADER, &csrf)
        .json(&json!({}))
        .send()
        .await
        .expect("logout");
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers()[header::SET_COOKIE]
            .to_str()
            .expect("cookie")
            .contains("Max-Age=0")
    );
    let resp = http()
        .get(format!("{url}/api/session"))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .expect("session");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn open_mode_has_one_implicit_read_only_session() {
    let (_app, url) = app_url(AppConfig::local("http://127.0.0.1:1", None)).await;
    let s: Value = http()
        .get(format!("{url}/api/session"))
        .send()
        .await
        .expect("session")
        .json()
        .await
        .expect("json");
    assert_eq!(s["user"], OPEN_USER);
    assert_eq!(s["role"], "viewer");
    assert_eq!(s["logins"], false);
    assert_eq!(s["can_edit"], false);
    let resp = http()
        .post(format!("{url}/api/login"))
        .json(&json!({"name": "a", "password": "b"}))
        .send()
        .await
        .expect("login");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    // CSRF still applies to posts.
    let resp = http()
        .post(format!("{url}/api/layout"))
        .json(&json!({"positions": {}}))
        .send()
        .await
        .expect("post");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let resp = http()
        .post(format!("{url}/api/layout"))
        .header(session::CSRF_HEADER, s["csrf"].as_str().expect("csrf"))
        .json(&json!({"positions": {}}))
        .send()
        .await
        .expect("post");
    assert_eq!(resp.status(), StatusCode::OK);

    let mut rw = AppConfig::local("http://127.0.0.1:1", None);
    rw.read_only = false;
    let (_app, url) = app_url(rw).await;
    let s: Value = http()
        .get(format!("{url}/api/session"))
        .send()
        .await
        .expect("session")
        .json()
        .await
        .expect("json");
    assert_eq!(s["role"], "admin");
    assert_eq!(
        s["can_edit"], false,
        "writable, but no network admin key: read-only"
    );
}

#[tokio::test]
async fn static_files_carry_their_type_the_policy_and_an_etag() {
    let (_app, url) = app_url(config_with_users()).await;
    let resp = http().get(format!("{url}/")).send().await.expect("page");
    assert_eq!(resp.status(), StatusCode::OK);
    let h = resp.headers();
    assert!(
        h[header::CONTENT_TYPE]
            .to_str()
            .expect("ct")
            .starts_with("text/html")
    );
    assert_eq!(h["content-security-policy"], CSP);
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["x-frame-options"], "DENY");
    assert_eq!(h["referrer-policy"], "no-referrer");
    let resp = http()
        .get(format!("{url}/assets/js/app.js"))
        .send()
        .await
        .expect("js");
    assert_eq!(resp.headers()[header::CONTENT_TYPE], assets::JAVASCRIPT);
    let etag = resp.headers()[header::ETAG]
        .to_str()
        .expect("etag")
        .to_string();
    let resp = http()
        .get(format!("{url}/assets/js/app.js"))
        .header(header::IF_NONE_MATCH, &etag)
        .send()
        .await
        .expect("js");
    assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
    for missing in ["/assets/nope.js", "/assets/../Cargo.toml", "/index.php"] {
        let resp = http()
            .get(format!("{url}{missing}"))
            .send()
            .await
            .expect("get");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{missing}");
    }
}

#[tokio::test]
async fn the_map_comes_from_the_hubs_summary() {
    let hub = stub_hub(summary_json()).await;
    let app = App::new(AppConfig::local(&hub, Some("token".into()))).expect("app");
    let url = listen(app.router()).await;
    let before: Value = http()
        .get(format!("{url}/api/map"))
        .send()
        .await
        .expect("map")
        .json()
        .await
        .expect("json");
    assert_eq!(before["map"], Value::Null);
    app.poll_once().await;
    let v: Value = http()
        .get(format!("{url}/api/map"))
        .send()
        .await
        .expect("map")
        .json()
        .await
        .expect("json");
    assert_eq!(v["status"]["hub_error"], Value::Null);
    assert!(v["status"]["updated_ms"].as_u64().is_some());
    assert_eq!(v["map"]["hub"]["name"], "hub1");
    assert_eq!(v["map"]["members"].as_array().expect("members").len(), 2);
    assert_eq!(v["map"]["links"][0]["status"], "up");
    assert_eq!(v["map"]["tiles"]["links_up"], 1);
    assert_eq!(v["compare"], false);
    let mesh: Value = http()
        .get(format!("{url}/api/mesh"))
        .send()
        .await
        .expect("mesh")
        .json()
        .await
        .expect("json");
    assert_eq!(mesh["mode"], "one");
    assert_eq!(mesh["source"], "hub1");
    let resp = http()
        .get(format!("{url}/api/compare"))
        .send()
        .await
        .expect("compare");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    app.set_compare(Some(crate::meshview::build(&[])));
    let resp = http()
        .get(format!("{url}/api/compare"))
        .send()
        .await
        .expect("compare");
    assert_eq!(resp.status(), StatusCode::OK);

    // The hub goes away: the last map stays, with the error.
    app.hub().set_base("http://127.0.0.1:1");
    app.poll_once().await;
    let v: Value = http()
        .get(format!("{url}/api/map"))
        .send()
        .await
        .expect("map")
        .json()
        .await
        .expect("json");
    assert!(
        v["status"]["hub_error"]
            .as_str()
            .is_some_and(|e| e.contains("/summary")),
        "{v}"
    );
    assert_eq!(v["map"]["hub"]["name"], "hub1");
}
