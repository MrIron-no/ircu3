//! The admin UI of `just irc-up` and `just hydra-demo`: `ircu3-admin` run in-process on
//! `<IRCU3_UI_BIND>:<IRCU3_UI_PORT>` (default 127.0.0.1:8090), without logins, next to the fault control. Read-only
//! unless `IRCU3_ADMIN=rw`.
//!
//! As in production it talks to one node's admin API (`IRCU3_DASHBOARD_NODE`, default `hub1`), whose beacon digests
//! describe the whole mesh. `IRCU3_DASHBOARD_MODE=all` adds a harness-only hook: every node (and every
//! `IRCU3_EXTRA_NODES` server) is polled directly as well and their own views go to the Diagnostics page
//! ([`App::set_compare`]), to compare both sides of a split.

use std::time::Duration;

use anyhow::Context;
use axum::Router;
use ircu3_admin::meshview::{self, MeshView, Probe};
use ircu3_admin::{App, AppConfig};
use ircu3_node::summary::Summary;

use crate::docker::DockerCluster;

/// Port of the admin UI.
pub const UI_PORT_ENV: &str = "IRCU3_UI_PORT";
/// Address the admin UI listens on (default loopback). It has no logins and shows every nick and channel, so only
/// set it to an address on a trusted network.
pub const UI_BIND_ENV: &str = "IRCU3_UI_BIND";
pub const DEFAULT_UI_BIND: core::net::IpAddr =
    core::net::IpAddr::V4(core::net::Ipv4Addr::LOCALHOST);
pub const DEFAULT_UI_PORT: u16 = 8090;
/// `one` (default: the UI's one node only) or `all` (also poll every node directly, for the comparison).
pub const MODE_ENV: &str = "IRCU3_DASHBOARD_MODE";
/// The node the UI talks to (default [`DEFAULT_DASHBOARD_NODE`]).
pub const NODE_ENV: &str = "IRCU3_DASHBOARD_NODE";
pub const DEFAULT_DASHBOARD_NODE: &str = "hub1";
/// `ro` (default) or `rw`: whether the UI may change anything.
pub const ADMIN_ENV: &str = "IRCU3_ADMIN";
/// Servers outside Docker, as `name=http://host:port[,name=url…]` (their admin API base URL, e.g. through an SSH
/// tunnel): the UI's node may be one of them, and `all` mode polls them too.
pub const EXTRA_NODES_ENV: &str = "IRCU3_EXTRA_NODES";
/// How long one direct `/summary` fetch (`all` mode) may take before the node counts as offline (paused).
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(800);
/// The admin URL the UI starts with when its node has none yet (nothing listens there; the poll fails until
/// [`follow_cluster`] finds the node's real one).
pub const NO_ADMIN_URL: &str = "http://127.0.0.1:1";
/// Interval between two polls.
pub const POLL_INTERVAL: Duration = ircu3_admin::poller::POLL_INTERVAL;

/// How the harness runs the admin UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiSettings {
    /// The node whose admin API the UI uses.
    pub node: String,
    /// Also poll every node directly (`IRCU3_DASHBOARD_MODE=all`).
    pub compare: bool,
    /// Nothing may be changed (`IRCU3_ADMIN` unset or `ro`).
    pub read_only: bool,
    pub extra: Vec<(String, String)>,
}

impl UiSettings {
    /// From the environment.
    pub fn from_env() -> anyhow::Result<UiSettings> {
        let var = |k| std::env::var(k).ok();
        settings_from(
            var(MODE_ENV).as_deref(),
            var(NODE_ENV).as_deref(),
            var(ADMIN_ENV).as_deref(),
            var(EXTRA_NODES_ENV).as_deref(),
        )
    }
}

/// [`UiSettings`] from the values of `IRCU3_DASHBOARD_MODE`, `IRCU3_DASHBOARD_NODE`, `IRCU3_ADMIN` and
/// `IRCU3_EXTRA_NODES`.
pub fn settings_from(
    mode: Option<&str>,
    node: Option<&str>,
    admin: Option<&str>,
    extra: Option<&str>,
) -> anyhow::Result<UiSettings> {
    let node = node
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .unwrap_or(DEFAULT_DASHBOARD_NODE)
        .to_string();
    let compare = match mode.map(str::trim) {
        None | Some("") | Some("one") => false,
        Some("all") => true,
        Some(other) => anyhow::bail!("{MODE_ENV}={other:?}: expected one or all"),
    };
    let read_only = match admin.map(str::trim) {
        None | Some("") | Some("ro") => true,
        Some("rw") => false,
        Some(other) => anyhow::bail!("{ADMIN_ENV}={other:?}: expected ro or rw"),
    };
    Ok(UiSettings {
        node,
        compare,
        read_only,
        extra: extra_nodes_from(extra)?,
    })
}

/// `IRCU3_UI_PORT`'s value, or [`DEFAULT_UI_PORT`] when unset or empty.
pub fn ui_port_from(value: Option<&str>) -> anyhow::Result<u16> {
    match value.map(str::trim) {
        None | Some("") => Ok(DEFAULT_UI_PORT),
        Some(v) => v
            .parse()
            .with_context(|| format!("{UI_PORT_ENV}={v:?} is not a port number")),
    }
}

/// `IRCU3_UI_BIND`'s value, or [`DEFAULT_UI_BIND`] when unset or empty.
pub fn ui_bind_from(value: Option<&str>) -> anyhow::Result<core::net::IpAddr> {
    match value.map(str::trim) {
        None | Some("") => Ok(DEFAULT_UI_BIND),
        Some(v) => v
            .parse()
            .with_context(|| format!("{UI_BIND_ENV}={v:?} is not an IP address")),
    }
}

/// Binds the admin UI's listener from `IRCU3_UI_BIND` and `IRCU3_UI_PORT` (before any container starts, so a busy
/// port fails fast).
pub async fn bind_from_env() -> anyhow::Result<tokio::net::TcpListener> {
    let port = ui_port_from(std::env::var(UI_PORT_ENV).ok().as_deref())?;
    let bind = ui_bind_from(std::env::var(UI_BIND_ENV).ok().as_deref())?;
    tokio::net::TcpListener::bind((bind, port))
        .await
        .with_context(|| {
            format!("binding the admin UI to {bind}:{port} ({UI_BIND_ENV}, {UI_PORT_ENV})")
        })
}

/// `IRCU3_EXTRA_NODES`'s value as `(name, admin base URL)` pairs; empty when unset.
pub fn extra_nodes_from(value: Option<&str>) -> anyhow::Result<Vec<(String, String)>> {
    let Some(value) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(Vec::new());
    };
    value
        .split(',')
        .map(|item| {
            let (name, url) = item
                .trim()
                .split_once('=')
                .with_context(|| format!("{EXTRA_NODES_ENV}: {item:?} is not name=url"))?;
            let (name, url) = (name.trim(), url.trim().trim_end_matches('/'));
            anyhow::ensure!(
                !name.is_empty() && (url.starts_with("http://") || url.starts_with("https://")),
                "{EXTRA_NODES_ENV}: {item:?} is not name=http(s)://host:port"
            );
            Ok((name.to_string(), url.to_string()))
        })
        .collect()
}

/// The in-process admin app for the node at `hub_url`, sending the harness admin token.
pub fn app(hub_url: &str, read_only: bool) -> anyhow::Result<App> {
    let mut cfg = AppConfig::local(hub_url, Some(crate::admin_auth::admin_token()));
    cfg.read_only = read_only;
    App::new(cfg)
}

/// Serves `router` (the app's, with the fault control merged in) on `listener`.
pub async fn serve(listener: tokio::net::TcpListener, router: Router) {
    ircu3_admin::serve::serve(listener, router, None).await;
}

/// A client for [`probe`]: every request times out after [`PROBE_TIMEOUT`] and carries the harness admin token.
pub fn probe_client() -> anyhow::Result<reqwest::Client> {
    crate::admin_auth::admin_client(reqwest::Client::builder().timeout(PROBE_TIMEOUT))
}

/// Fetches `name`'s `/summary` from admin base URL `base` (or the reason there is none).
pub async fn probe(http: &reqwest::Client, name: &str, base: anyhow::Result<String>) -> Probe {
    let result = async {
        let url = format!("{}/summary", base?);
        let resp = http
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .with_context(|| format!("reading {url}"))?;
        anyhow::ensure!(status.is_success(), "GET {url}: {status}: {body}");
        serde_json::from_str::<Summary>(&body).with_context(|| format!("parsing {url}"))
    }
    .await
    .map_err(|e| format!("{e:#}"));
    Probe {
        name: name.to_string(),
        result,
    }
}

/// The admin base URL of `name`: an extra node's, else its container's published admin port (looked up each time: a
/// restarted container may get another port; a stopped one has none).
pub async fn admin_url(
    cluster: &DockerCluster,
    extra: &[(String, String)],
    name: &str,
) -> anyhow::Result<String> {
    match extra.iter().find(|(n, _)| n == name) {
        Some((_, url)) => Ok(url.clone()),
        None => cluster.admin_url(name).await,
    }
}

/// Every node of `cluster` and every extra node, polled directly at once.
pub async fn poll_all(
    cluster: &DockerCluster,
    extra: &[(String, String)],
    http: &reqwest::Client,
) -> MeshView {
    let polls = cluster.names().iter().map(|name| async move {
        let base = cluster.admin_url(name).await;
        probe(http, name, base).await
    });
    let extra_polls = extra
        .iter()
        .map(|(name, url)| probe(http, name, Ok(url.clone())));
    let mut probes = futures::future::join_all(polls).await;
    probes.extend(futures::future::join_all(extra_polls).await);
    meshview::build(&probes)
}

/// Keeps `app` fed for ever: points it at the UI node's current admin URL, polls it, and in `all` mode publishes
/// every node's own view.
pub async fn follow_cluster(
    cluster: &DockerCluster,
    settings: &UiSettings,
    app: &App,
) -> anyhow::Result<()> {
    let http = probe_client()?;
    loop {
        if let Ok(url) = admin_url(cluster, &settings.extra, &settings.node).await {
            app.hub().set_base(&url);
        }
        app.poll_once().await;
        if settings.compare {
            app.set_compare(Some(poll_all(cluster, &settings.extra, &http).await));
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// [`follow_cluster`] over fixed admin URLs `(name, url)` (the demo keeps the backend borrowed).
pub async fn follow_targets(targets: Vec<(String, String)>, settings: UiSettings, app: App) {
    let Ok(http) = probe_client() else {
        return;
    };
    loop {
        app.poll_once().await;
        if settings.compare {
            let probes = targets.iter().map(|(n, u)| probe(&http, n, Ok(u.clone())));
            app.set_compare(Some(meshview::build(
                &futures::future::join_all(probes).await,
            )));
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

#[cfg(test)]
mod tests {
    use axum::routing::get;
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn ui_port_defaults_and_parses() {
        assert_eq!(ui_port_from(None).expect("default"), 8090);
        assert_eq!(ui_port_from(Some("")).expect("empty"), 8090);
        assert_eq!(ui_port_from(Some(" 9001 ")).expect("set"), 9001);
        let err = ui_port_from(Some("http")).expect_err("not a port");
        assert!(format!("{err:#}").contains("IRCU3_UI_PORT"), "{err:#}");
        assert!(ui_port_from(Some("70000")).is_err());
    }

    #[test]
    fn ui_bind_defaults_to_loopback_and_parses_addresses() {
        assert_eq!(ui_bind_from(None).expect("valid"), DEFAULT_UI_BIND);
        assert_eq!(ui_bind_from(Some(" ")).expect("valid"), DEFAULT_UI_BIND);
        assert_eq!(
            ui_bind_from(Some("10.0.2.10")).expect("valid").to_string(),
            "10.0.2.10"
        );
        assert_eq!(ui_bind_from(Some("::1")).expect("valid").to_string(), "::1");
        let err = ui_bind_from(Some("example.com")).expect_err("not an IP");
        assert!(format!("{err:#}").contains("IRCU3_UI_BIND"), "{err:#}");
    }

    #[test]
    fn extra_nodes_parse() {
        assert!(extra_nodes_from(None).expect("unset").is_empty());
        assert_eq!(
            extra_nodes_from(Some("masterbofh=http://127.0.0.1:28080/, b = https://x:1"))
                .expect("valid"),
            vec![
                (
                    "masterbofh".to_string(),
                    "http://127.0.0.1:28080".to_string()
                ),
                ("b".to_string(), "https://x:1".to_string())
            ]
        );
        for bad in ["masterbofh", "=http://x:1", "a=ftp://x"] {
            let err = extra_nodes_from(Some(bad)).expect_err("rejected");
            assert!(format!("{err:#}").contains(EXTRA_NODES_ENV), "{err:#}");
        }
    }

    #[test]
    fn settings_default_to_one_read_only_view_of_hub1() {
        let s = settings_from(None, None, None, None).expect("default");
        assert_eq!(
            s,
            UiSettings {
                node: "hub1".into(),
                compare: false,
                read_only: true,
                extra: Vec::new(),
            }
        );
        let s = settings_from(Some("all"), Some(" leaf1 "), Some("rw"), None).expect("set");
        assert_eq!(
            (s.node.as_str(), s.compare, s.read_only),
            ("leaf1", true, false)
        );
        assert!(
            settings_from(Some("one"), Some(""), Some("ro"), None)
                .expect("one")
                .read_only
        );
        let err = settings_from(Some("some"), None, None, None).expect_err("bad mode");
        assert!(format!("{err:#}").contains(MODE_ENV), "{err:#}");
        let err = settings_from(None, None, Some("yes"), None).expect_err("bad admin");
        assert!(format!("{err:#}").contains(ADMIN_ENV), "{err:#}");
    }

    async fn serve_router(app: Router) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move { axum::serve(listener, app).await });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn probe_reports_unreachable_and_bad_answers() {
        let http = probe_client().expect("client");
        let p = probe(&http, "hub1", Err(anyhow::anyhow!("not published"))).await;
        assert_eq!(p.name, "hub1");
        assert_eq!(p.result.expect_err("offline"), "not published");

        // Something that answers, but not with a summary.
        let base = serve_router(Router::new().route("/summary", get(|| async { "nope" }))).await;
        let err = probe(&http, "hub1", Ok(base))
            .await
            .result
            .expect_err("bad body");
        assert!(err.contains("parsing"), "{err}");
    }

    fn summary_json() -> serde_json::Value {
        serde_json::json!({
            "server_name": "hub1", "server_id": 1, "incarnation": 5, "ready": true,
            "halted": null, "stalled": false, "phase": "ready", "rules_version": 3,
            "majority": true, "net_version": null, "net_members": [], "net_links": [],
            "state_hash": "ab", "log_len": 0, "links": [], "reachable": [1], "visible": [1],
            "user_count": 0, "channel_count": 0, "servers": [], "users": [], "channels": []
        })
    }

    #[tokio::test]
    async fn probe_parses_a_summary() {
        let summary = summary_json();
        let base = serve_router(
            Router::new().route("/summary", get(move || async move { axum::Json(summary) })),
        )
        .await;
        let http = probe_client().expect("client");
        let s = probe(&http, "hub1", Ok(base))
            .await
            .result
            .expect("summary");
        assert_eq!(s.server_name, "hub1");
        assert_eq!(s.incarnation.0, 5);
    }

    /// The harness app serves the map of the node it polls and the comparison it is given, next to other routes on
    /// the same port (the fault control's place).
    #[tokio::test]
    async fn the_harness_app_serves_the_map_and_the_comparison() {
        let summary = summary_json();
        let hub = serve_router(
            Router::new()
                .route("/summary", get(move || async move { axum::Json(summary) }))
                .route(
                    "/network-config",
                    get(|| async { (axum::http::StatusCode::NOT_FOUND, "{}") }),
                ),
        )
        .await;
        let app = app(&hub, true).expect("app");
        let router = app
            .router()
            .merge(Router::new().route("/_fault/ping", get(|| async { "pong" })));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        tokio::spawn(serve(listener, router));
        app.poll_once().await;
        app.set_compare(Some(meshview::build(&[Probe {
            name: "hub2".into(),
            result: Err("down".into()),
        }])));
        let http = reqwest::Client::new();
        let map: serde_json::Value = http
            .get(format!("{url}/api/map"))
            .send()
            .await
            .expect("map")
            .json()
            .await
            .expect("json");
        assert_eq!(map["map"]["hub"]["name"], "hub1");
        assert_eq!(map["compare"], true);
        let compare: serde_json::Value = http
            .get(format!("{url}/api/compare"))
            .send()
            .await
            .expect("compare")
            .json()
            .await
            .expect("json");
        assert_eq!(compare["nodes"][0]["name"], "hub2");
        assert_eq!(compare["nodes"][0]["online"], false);
        let session: serde_json::Value = http
            .get(format!("{url}/api/session"))
            .send()
            .await
            .expect("session")
            .json()
            .await
            .expect("json");
        assert_eq!(session["can_edit"], false);
        let pong = http
            .get(format!("{url}/_fault/ping"))
            .send()
            .await
            .expect("fault route")
            .text()
            .await
            .expect("text");
        assert_eq!(pong, "pong");
    }
}
