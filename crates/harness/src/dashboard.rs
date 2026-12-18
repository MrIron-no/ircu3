//! HTTP glue of the mesh debugging dashboard served by `just irc-up`: polls `/summary`, keeps the latest
//! [`MeshView`] and serves it as `GET /api/mesh` next to the static page `GET /` (`dashboard.html`,
//! self-contained). The model lives in [`crate::meshview`].
//!
//! By default it polls one node (`IRCU3_DASHBOARD_NODE`, default `hub1`) and draws the whole mesh from that
//! node's beacon digests; `IRCU3_DASHBOARD_MODE=all` polls every node instead, to compare their own
//! views (e.g. during a split).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use axum::Router;
use axum::extract::State;
use axum::http::header;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use ircu3_node::summary::Summary;

use crate::docker::DockerCluster;
use crate::meshview::{self, MeshView, Probe};

/// Port of the dashboard.
pub const UI_PORT_ENV: &str = "IRCU3_UI_PORT";
/// Address the dashboard listens on (default loopback). The dashboard has no authentication and
/// shows every nick and channel, so only set it to an address on a trusted network.
pub const UI_BIND_ENV: &str = "IRCU3_UI_BIND";
pub const DEFAULT_UI_BIND: core::net::IpAddr =
    core::net::IpAddr::V4(core::net::Ipv4Addr::LOCALHOST);
pub const DEFAULT_UI_PORT: u16 = 8090;
/// How long one `/summary` fetch may take before the node counts as offline (paused).
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(800);
/// Interval between two polls of every node.
pub const POLL_INTERVAL: Duration = Duration::from_secs(1);
/// `one` (default: poll one node, draw the mesh from its beacon digests) or `all` (poll every node).
pub const MODE_ENV: &str = "IRCU3_DASHBOARD_MODE";
/// The node polled in one-server mode (default [`DEFAULT_DASHBOARD_NODE`]).
pub const NODE_ENV: &str = "IRCU3_DASHBOARD_NODE";
pub const DEFAULT_DASHBOARD_NODE: &str = "hub1";

/// What the dashboard polls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DashboardMode {
    /// One node; the mesh comes from its `/summary` mesh section.
    One(String),
    /// Every node (and every extra node).
    All,
}

/// `IRCU3_DASHBOARD_MODE` and `IRCU3_DASHBOARD_NODE`: one-server mode on `hub1` unless set.
pub fn mode_from(mode: Option<&str>, node: Option<&str>) -> anyhow::Result<DashboardMode> {
    let node = node
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .unwrap_or(DEFAULT_DASHBOARD_NODE);
    match mode.map(str::trim) {
        None | Some("") | Some("one") => Ok(DashboardMode::One(node.to_string())),
        Some("all") => Ok(DashboardMode::All),
        Some(other) => anyhow::bail!("{MODE_ENV}={other:?}: expected one or all"),
    }
}

const PAGE: &str = include_str!("dashboard.html");

/// The latest view, shared between the poller and the HTTP handlers.
pub type SharedView = Arc<Mutex<MeshView>>;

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

pub fn summary_url(base: &str) -> String {
    format!("{base}/summary")
}

/// An empty view, before the first poll.
pub fn shared_view() -> SharedView {
    Arc::new(Mutex::new(meshview::build(&[])))
}

/// `GET /` (the page) and `GET /api/mesh` (the latest view as JSON).
pub fn router(view: SharedView) -> Router {
    Router::new()
        .route("/", get(page))
        .route("/api/mesh", get(mesh))
        .with_state(view)
}

async fn page() -> Html<&'static str> {
    Html(PAGE)
}

async fn mesh(State(view): State<SharedView>) -> Response {
    let body = serde_json::to_string(&*view.lock().expect("view lock")).expect("view serializes");
    (
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

/// A client for [`probe`]: every request times out after [`PROBE_TIMEOUT`] and carries the harness admin token
/// (a node without a token ignores it).
pub fn probe_client() -> anyhow::Result<reqwest::Client> {
    crate::admin_auth::admin_client(reqwest::Client::builder().timeout(PROBE_TIMEOUT))
}

/// Fetches `name`'s `/summary` from admin base URL `base` (or the reason there is none).
pub async fn probe(http: &reqwest::Client, name: &str, base: anyhow::Result<String>) -> Probe {
    let result = async {
        let url = summary_url(&base?);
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

/// Env var: servers outside Docker for the dashboard to poll as well, as
/// `name=http://host:port[,name=url…]` (their admin API base URL, e.g. through an SSH tunnel).
pub const EXTRA_NODES_ENV: &str = "IRCU3_EXTRA_NODES";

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

/// Polls every node of `cluster`, and every extra node, at once. A stopped container has no admin
/// URL and a paused one does not answer within [`PROBE_TIMEOUT`]: both come back as errors
/// (offline).
pub async fn poll(
    cluster: &DockerCluster,
    extra: &[(String, String)],
    http: &reqwest::Client,
) -> Vec<Probe> {
    let polls = cluster.names().iter().map(|name| async move {
        let base = cluster.admin_url(name).await;
        probe(http, name, base).await
    });
    let extra_polls = extra
        .iter()
        .map(|(name, url)| probe(http, name, Ok(url.clone())));
    let mut probes = futures::future::join_all(polls).await;
    probes.extend(futures::future::join_all(extra_polls).await);
    probes
}

/// Polls node `name` (an extra node's URL if it is one, else its container's admin port).
pub async fn poll_one(
    cluster: &DockerCluster,
    extra: &[(String, String)],
    name: &str,
    http: &reqwest::Client,
) -> Probe {
    let base = match extra.iter().find(|(n, _)| n == name) {
        Some((_, url)) => Ok(url.clone()),
        None => cluster.admin_url(name).await,
    };
    probe(http, name, base).await
}

/// Polls every [`POLL_INTERVAL`] forever as `mode` says, storing each view in `view`.
pub async fn poll_forever(
    cluster: &DockerCluster,
    extra: &[(String, String)],
    mode: &DashboardMode,
    view: SharedView,
) -> anyhow::Result<()> {
    let http = probe_client()?;
    loop {
        let next = match mode {
            DashboardMode::One(name) => {
                meshview::build_one(&poll_one(cluster, extra, name, &http).await)
            }
            DashboardMode::All => meshview::build(&poll(cluster, extra, &http).await),
        };
        *view.lock().expect("view lock") = next;
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn ui_port_defaults_and_parses() {
        assert_eq!(ui_port_from(None).expect("default"), 8090);
        assert_eq!(ui_port_from(Some("")).expect("empty"), 8090);
        assert_eq!(ui_port_from(Some(" 9001 ")).expect("set"), 9001);
        let err = ui_port_from(Some("http")).expect_err("not a port");
        assert!(format!("{err:#}").contains("IRCU3_UI_PORT"), "{err:#}");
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
        assert!(ui_port_from(Some("70000")).is_err());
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
    fn mode_defaults_to_one_server_on_hub1() {
        assert_eq!(
            mode_from(None, None).expect("default"),
            DashboardMode::One("hub1".into())
        );
        assert_eq!(
            mode_from(Some("one"), Some(" leaf1 ")).expect("one"),
            DashboardMode::One("leaf1".into())
        );
        assert_eq!(
            mode_from(Some(""), Some("")).expect("empty"),
            DashboardMode::One("hub1".into())
        );
        assert_eq!(
            mode_from(Some("all"), Some("hub2")).expect("all"),
            DashboardMode::All
        );
        let err = mode_from(Some("some"), None).expect_err("bad mode");
        assert!(format!("{err:#}").contains(MODE_ENV), "{err:#}");
    }

    #[test]
    fn summary_url_appends_the_path() {
        assert_eq!(
            summary_url("http://127.0.0.1:5000"),
            "http://127.0.0.1:5000/summary"
        );
    }

    #[test]
    fn page_is_self_contained() {
        assert!(PAGE.contains("/api/mesh"));
        for external in ["http://", "https://", "//cdn", "<link "] {
            assert!(!PAGE.contains(external), "page references {external}");
        }
    }

    async fn serve(app: Router) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move { axum::serve(listener, app).await });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn serves_the_page_and_the_latest_view() {
        let view = shared_view();
        let base = serve(router(view.clone())).await;
        let http = reqwest::Client::new();

        let resp = http.get(format!("{base}/")).send().await.expect("GET /");
        assert!(resp.status().is_success());
        let ctype = resp.headers()[header::CONTENT_TYPE]
            .to_str()
            .expect("ctype");
        assert!(ctype.starts_with("text/html"), "{ctype}");
        assert_eq!(resp.text().await.expect("body"), PAGE);

        let probes = [Probe {
            name: "hub1".into(),
            result: Err("down".into()),
        }];
        *view.lock().expect("lock") = meshview::build(&probes);
        let resp = http
            .get(format!("{base}/api/mesh"))
            .send()
            .await
            .expect("GET /api/mesh");
        assert_eq!(
            resp.headers()[header::CONTENT_TYPE],
            "application/json",
            "content type"
        );
        let json: serde_json::Value = resp.json().await.expect("json");
        assert_eq!(json["nodes"][0]["name"], "hub1");
        assert_eq!(json["nodes"][0]["online"], false);
        assert_eq!(json["nodes"][0]["error"], "down");
    }

    #[tokio::test]
    async fn probe_reports_unreachable_and_bad_answers() {
        let http = probe_client().expect("client");
        let p = probe(&http, "hub1", Err(anyhow::anyhow!("not published"))).await;
        assert_eq!(p.name, "hub1");
        assert_eq!(p.result.expect_err("offline"), "not published");

        // Something that answers, but not with a summary.
        let base = serve(Router::new().route("/summary", get(|| async { "nope" }))).await;
        let err = probe(&http, "hub1", Ok(base))
            .await
            .result
            .expect_err("bad body");
        assert!(err.contains("parsing"), "{err}");
    }

    #[tokio::test]
    async fn probe_parses_a_summary() {
        let summary = serde_json::json!({
            "server_name": "hub1", "server_id": 1, "incarnation": 5, "ready": true,
            "halted": null, "stalled": false, "phase": "ready", "rules_version": 3,
            "majority": true, "net_version": null, "net_members": [], "net_links": [],
            "state_hash": "ab", "log_len": 0, "links": [], "reachable": [1], "visible": [1],
            "user_count": 0, "channel_count": 0, "servers": [], "users": [], "channels": []
        });
        let base =
            serve(Router::new().route("/summary", get(move || async move { axum::Json(summary) })))
                .await;
        let http = probe_client().expect("client");
        let s = probe(&http, "hub1", Ok(base))
            .await
            .result
            .expect("summary");
        assert_eq!(s.server_name, "hub1");
        assert_eq!(s.incarnation.0, 5);
    }
}
