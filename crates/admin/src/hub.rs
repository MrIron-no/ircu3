//! The client of the one hub's admin API (`crates/host/src/admin.rs`). `ircu3-admin` talks to nothing else: what it
//! knows about the other members comes over the mesh through this hub.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::Context;
use ircu3_core::netconfig::{ChainEntry, NetConfig};
use ircu3_host::netadmin::SignedConfig;
use ircu3_node::summary::Summary;
use serde::Deserialize;

/// How long one request to the hub may take.
pub const REQUEST_TIMEOUT: Duration = Duration::from_millis(1_500);
/// How long `POST /network-config` may take: the hub waits for the event's acknowledgements (`ack_timeout_ms`).
pub const POST_TIMEOUT: Duration = Duration::from_secs(20);

/// The hub's running network config (`GET /network-config`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RunningConfig {
    /// The chain head's id, 64 hex digits (also the `ETag`).
    pub head: String,
    pub version: u64,
    pub config: NetConfig,
}

/// A cloneable client of the hub's admin API.
#[derive(Debug, Clone)]
pub struct HubClient {
    http: reqwest::Client,
    base: Arc<RwLock<String>>,
    token: Option<Arc<str>>,
}

impl HubClient {
    pub fn new(base: &str, token: Option<String>) -> anyhow::Result<HubClient> {
        let http = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            // The hub closes idle admin connections after a few seconds; do not reuse stale ones for long.
            .pool_idle_timeout(Duration::from_secs(2))
            .build()
            .context("HTTP client")?;
        Ok(HubClient {
            http,
            base: Arc::new(RwLock::new(base.trim_end_matches('/').to_string())),
            token: token.map(Into::into),
        })
    }

    /// The admin API base URL.
    pub fn base(&self) -> String {
        self.base.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Points the client at another base URL (the test harness, when a container's published port changes).
    pub fn set_base(&self, base: &str) {
        *self.base.write().unwrap_or_else(|e| e.into_inner()) =
            base.trim_end_matches('/').to_string();
    }

    async fn get(&self, path: &str) -> anyhow::Result<(reqwest::StatusCode, String)> {
        let url = format!("{}{path}", self.base());
        let mut req = self.http.get(&url);
        if let Some(t) = &self.token {
            req = req.bearer_auth(t);
        }
        let resp = req.send().await.with_context(|| format!("GET {url}"))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .with_context(|| format!("reading {url}"))?;
        Ok((status, body))
    }

    /// `GET /summary?brief=true`: the summary without the user and channel lists, which grow with the network
    /// (users and channels are looked up on demand: [`HubClient::lookup`]).
    pub async fn summary(&self) -> anyhow::Result<Summary> {
        let (status, body) = self.get("/summary?brief=true").await?;
        anyhow::ensure!(
            status.is_success(),
            "GET /summary: {status}: {}",
            body.trim()
        );
        serde_json::from_str(&body).context("parsing /summary")
    }

    /// `GET <path>?<query>` of a `/lookup/*` endpoint: the status and the JSON answer (`{"error"}` when the hub sent
    /// none).
    pub async fn lookup(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> anyhow::Result<(reqwest::StatusCode, serde_json::Value)> {
        let url = format!("{}{path}", self.base());
        let mut req = self.http.get(&url).query(query);
        if let Some(t) = &self.token {
            req = req.bearer_auth(t);
        }
        let resp = req.send().await.with_context(|| format!("GET {url}"))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .with_context(|| format!("reading {url}"))?;
        let json = serde_json::from_str(&body)
            .unwrap_or_else(|_| serde_json::json!({ "error": body.trim() }));
        Ok((status, json))
    }

    /// `GET /network-config`; `None` before the network's first signed config.
    pub async fn network_config(&self) -> anyhow::Result<Option<RunningConfig>> {
        let (status, body) = self.get("/network-config").await?;
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        anyhow::ensure!(
            status.is_success(),
            "GET /network-config: {status}: {}",
            body.trim()
        );
        serde_json::from_str(&body)
            .map(Some)
            .context("parsing /network-config")
    }

    /// `GET /network-chain`: the signed config chain as the hub holds it (not verified here).
    pub async fn network_chain(&self) -> anyhow::Result<Vec<ChainEntry>> {
        let (status, body) = self.get("/network-chain").await?;
        anyhow::ensure!(
            status.is_success(),
            "GET /network-chain: {status}: {}",
            body.trim()
        );
        ircu3_host::netverify::parse_chain(body.as_bytes()).context("parsing /network-chain")
    }

    /// `POST /network-config` of `signed` with `If-Match: "<if_match>"`: the status and the JSON answer
    /// (`{"accepted", "confirmed", ...}`, `{"error", "head"}` on 412, `{"error"}` on 409).
    pub async fn post_network_config(
        &self,
        signed: &SignedConfig,
        if_match: &str,
    ) -> anyhow::Result<(reqwest::StatusCode, serde_json::Value)> {
        let url = format!("{}/network-config", self.base());
        let mut req = self
            .http
            .post(&url)
            .timeout(POST_TIMEOUT)
            .header(reqwest::header::IF_MATCH, format!("\"{if_match}\""))
            .json(signed);
        if let Some(t) = &self.token {
            req = req.bearer_auth(t);
        }
        let resp = req.send().await.with_context(|| format!("POST {url}"))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .with_context(|| format!("reading {url}"))?;
        let json = serde_json::from_str(&body)
            .unwrap_or_else(|_| serde_json::json!({ "error": body.trim() }));
        Ok((status, json))
    }
}
