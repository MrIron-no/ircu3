//! `DockerBackend`: the `Network` trait over real `ircd` containers.
//!
//! Built on [`DockerCluster`] (containers, certs, rendered configs), [`crate::faults`]
//! (iptables partitions, netem delay) and `reqwest` calls to each node's admin API.
//!
//! Semantics match [`SimBackend`](crate::sim_backend::SimBackend) (see the `sim_backend` module
//! docs): partitions, delays and clock offsets are remembered and re-applied after a restart or
//! resume, because a container's network namespace and the ircd process' clock offset do not
//! survive a restart, and a paused container cannot be `exec`ed into or answer HTTP.
//!
//! A restarted node gets its partition rules and delay right after its container starts and
//! before its admin API is awaited; only its own rules and its peers' rules for its IP change.
//!
//! A background task polls `/audit` of every live node every 200 ms and keeps every created
//! event, deduplicated by `(origin, seq)`, ignoring failures (it retries next round). `kill` and
//! `pause` poll the node one last time first, so events of killed incarnations are retained for
//! the oracle. `audit_all` polls every live node with retries and fails, naming the node, if any
//! node's events could not all be collected (including a killed node's final poll).
//!
//! Signed network configs: `start` draws a fresh admin key per cluster
//! from the OS random number generator and pins its public key in every `node.toml`;
//! [`Network::network_admin`] signs with it and the cluster's real certificate fingerprints, and
//! `propose_network_config` posts to `/network-config`. Spares and the idle tap
//! (`Topology::is_idle`) are created but not started (they count as killed) until `restart`
//! starts them.
//!
//! IRC clients ([`IrcClient`]) connect from the host to a node's published client port
//! (`DockerCluster::client_addr`). `irc_connect` retries connecting and registering until
//! `IrcConnectOpts::timeout` while the server sent nothing (Docker's port proxy accepts
//! connections before ircd listens); once a server answered, its refusal is final. Teardown
//! closes every client first.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, anyhow, bail, ensure};
use futures::FutureExt;
use futures::future::BoxFuture;
use ircu3_core::event::Event;
use ircu3_core::ids::{OriginId, ServerId};
use serde::Deserialize;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::backend_common::{
    ConvergeTracker, NodeStatus, REFUSED_DOWN, REFUSED_PAUSED, complete_groups, converge_gap_ms,
    converged_report, converged_view, describe_nodes, node_configs, with_overrides, zero_certs,
};
use crate::docker::{DEFAULT_IMAGE, DockerCluster, RunState, new_run_id};
use crate::faults;
use crate::irc_client::{ClientId, IrcClient, IrcConnectOpts, REGISTER_TIMEOUT};
use crate::netconfig::{NetworkAdmin, SignedNetConfig, admin_secret_from_env};
use crate::network::{
    AuditPage, ConvergedReport, InjectOp, InjectResult, Network, NodeState, UpgradeOpts,
    UpgradeOutcome, UpgradeProgress, UpgradeReport, UpgradeTicket,
};
use crate::preflight;
use crate::topology::{
    IMAGE_GATEWAY, IMAGE_GATEWAY_NEXT, IMAGE_IRCD, IMAGE_IRCD_NEXT, NodeOverrides, Topology,
};

/// Env var naming the image to run; default [`DEFAULT_IMAGE`].
pub const IMAGE_ENV: &str = "IRCU3_IMAGE";
/// Env var overriding where failure artifacts go; default `<workspace>/tests-output`.
pub const ARTIFACTS_ENV: &str = "IRCU3_ARTIFACTS_DIR";
/// Audit poll cadence of the background poller.
pub const AUDIT_POLL: Duration = Duration::from_millis(200);
/// `/state` poll cadence of `wait_converged`.
pub const STATE_POLL: Duration = Duration::from_millis(100);
/// Timeout of `/state`, `/audit` and `/clock` calls.
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);
/// Timeout of `/inject` (ircd waits `ack_timeout_ms` + 500 ms itself).
const INJECT_TIMEOUT: Duration = Duration::from_secs(15);
/// How long `start`/`restart` wait for a node's admin API to answer.
const ADMIN_READY_TIMEOUT: Duration = Duration::from_secs(60);
/// Pause between `irc_connect` attempts.
const IRC_RETRY: Duration = Duration::from_millis(500);
/// Attempts per node when audit collection must be complete (`audit_all`, kill, teardown).
const AUDIT_ATTEMPTS: u32 = 3;
/// Pause between those attempts.
const AUDIT_RETRY: Duration = Duration::from_millis(200);

// ---------------------------------------------------------------------------------------------
// Pure helpers (unit tested)
// ---------------------------------------------------------------------------------------------

/// The image to run from the value of `IRCU3_IMAGE`: trimmed, or `ircu3:test` when unset/blank.
pub fn image_from(value: Option<&str>) -> String {
    match value.map(str::trim) {
        Some(v) if !v.is_empty() => v.to_string(),
        _ => DEFAULT_IMAGE.to_string(),
    }
}

/// Failure artifact directory from the value of `IRCU3_ARTIFACTS_DIR`, else
/// `<workspace>/tests-output`.
pub fn artifacts_dir_from(value: Option<&str>) -> PathBuf {
    match value.map(str::trim) {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests-output"),
    }
}

pub fn state_url(base: &str) -> String {
    format!("{}/state", base.trim_end_matches('/'))
}

pub fn audit_url(base: &str, since: u64) -> String {
    format!("{}/audit?since={since}", base.trim_end_matches('/'))
}

pub fn inject_url(base: &str) -> String {
    format!("{}/inject", base.trim_end_matches('/'))
}

pub fn network_config_url(base: &str) -> String {
    format!("{}/network-config", base.trim_end_matches('/'))
}

pub fn clock_url(base: &str) -> String {
    format!("{}/clock", base.trim_end_matches('/'))
}

/// `{"offset_ms": n}`.
pub fn clock_body(ms: i64) -> serde_json::Value {
    serde_json::json!({ "offset_ms": ms })
}

/// Parses a `GET /state` body.
pub fn parse_state(body: &str) -> anyhow::Result<NodeState> {
    serde_json::from_str(body).context("parsing /state JSON")
}

/// Parses a `GET /audit` body.
pub fn parse_audit(body: &str) -> anyhow::Result<AuditPage> {
    serde_json::from_str(body).context("parsing /audit JSON")
}

#[derive(Deserialize)]
struct InjectBody {
    confirmed: bool,
    origin: OriginId,
    seq: u64,
}

#[derive(Deserialize)]
struct ErrorBody {
    error: String,
}

/// Maps a `POST /inject` response: 200 → `Confirmed`, 202 → `Unconfirmed`, 503 → `Refused`;
/// anything else (400, 404 without `test-control`, …) is an infrastructure error.
pub fn parse_inject(status: u16, body: &str) -> anyhow::Result<InjectResult> {
    match status {
        200 | 202 => {
            let b: InjectBody = serde_json::from_str(body)
                .with_context(|| format!("parsing /inject {status} body {body:?}"))?;
            ensure!(
                b.confirmed == (status == 200),
                "/inject {status} with confirmed={}",
                b.confirmed
            );
            Ok(if b.confirmed {
                InjectResult::Confirmed {
                    origin: b.origin,
                    seq: b.seq,
                }
            } else {
                InjectResult::Unconfirmed {
                    origin: b.origin,
                    seq: b.seq,
                }
            })
        }
        503 => {
            let b: ErrorBody = serde_json::from_str(body)
                .with_context(|| format!("parsing /inject 503 body {body:?}"))?;
            Ok(InjectResult::Refused { reason: b.error })
        }
        _ => bail!("/inject returned {status}: {body}"),
    }
}

#[derive(Deserialize)]
struct ProposeBody {
    confirmed: bool,
    origin: OriginId,
    seq: u64,
}

/// Maps a `POST /network-config` response: 200 → `Confirmed`, 202 → `Unconfirmed`, 409 →
/// `Refused` with the node's reason; anything else (400, a stopped node's 503, …) is an error.
pub fn parse_propose(status: u16, body: &str) -> anyhow::Result<InjectResult> {
    match status {
        200 | 202 => {
            let b: ProposeBody = serde_json::from_str(body)
                .with_context(|| format!("parsing /network-config {status} body {body:?}"))?;
            ensure!(
                b.confirmed == (status == 200),
                "/network-config {status} with confirmed={}",
                b.confirmed
            );
            Ok(if b.confirmed {
                InjectResult::Confirmed {
                    origin: b.origin,
                    seq: b.seq,
                }
            } else {
                InjectResult::Unconfirmed {
                    origin: b.origin,
                    seq: b.seq,
                }
            })
        }
        409 => {
            let b: ErrorBody = serde_json::from_str(body)
                .with_context(|| format!("parsing /network-config 409 body {body:?}"))?;
            Ok(InjectResult::Refused { reason: b.error })
        }
        _ => bail!("/network-config returned {status}: {body}"),
    }
}

pub fn upgrade_url(base: &str) -> String {
    format!("{}/upgrade", base.trim_end_matches('/'))
}

pub fn upgrade_status_url(base: &str) -> String {
    format!("{}/upgrade/status", base.trim_end_matches('/'))
}

/// The `POST /upgrade` body: `allow_rules_downgrade`, and `fault` only when set (a release build refuses
/// the field).
pub fn upgrade_body(opts: &UpgradeOpts) -> serde_json::Value {
    let mut body = serde_json::json!({ "allow_rules_downgrade": opts.allow_rules_downgrade });
    if let Some(f) = &opts.fault {
        body["fault"] = serde_json::Value::String(f.clone());
    }
    body
}

#[derive(Deserialize)]
struct UpgradeAccepted {
    id: String,
}

/// The id of a `POST /upgrade` answered `202`; anything else (`409` while one runs, …) is an error naming
/// the node's answer.
pub fn parse_upgrade_accepted(status: u16, body: &str) -> anyhow::Result<String> {
    ensure!(status == 202, "/upgrade returned {status}: {body}");
    let b: UpgradeAccepted = serde_json::from_str(body)
        .with_context(|| format!("parsing /upgrade 202 body {body:?}"))?;
    Ok(b.id)
}

/// `last_upgrade` of `GET /upgrade/status`.
#[derive(Debug, Clone, Deserialize)]
pub struct LastUpgradeBody {
    pub freeze_ms: u64,
}

/// The fields of `GET /upgrade/status` the harness reads.
#[derive(Debug, Clone, Deserialize)]
pub struct UpgradeStatusBody {
    /// `idle`, `running`, `succeeded` or `failed`.
    pub state: String,
    pub id: Option<String>,
    pub phase: Option<String>,
    pub error: Option<String>,
    pub pid: u32,
    pub build: String,
    pub last_upgrade: Option<LastUpgradeBody>,
}

impl UpgradeStatusBody {
    /// How upgrade `id` ended, with the successor's `freeze_ms`, once this status reports it done.
    pub fn outcome_of(&self, id: &str) -> Option<(UpgradeOutcome, Option<u64>)> {
        if self.id.as_deref() != Some(id) {
            return None;
        }
        match self.state.as_str() {
            "succeeded" => Some((
                UpgradeOutcome::Succeeded,
                self.last_upgrade.as_ref().map(|u| u.freeze_ms),
            )),
            "failed" => Some((
                UpgradeOutcome::Failed {
                    phase: self.phase.clone(),
                    error: self.error.clone(),
                },
                None,
            )),
            _ => None,
        }
    }
}

/// Parses a `GET /upgrade/status` body.
pub fn parse_upgrade_status(body: &str) -> anyhow::Result<UpgradeStatusBody> {
    serde_json::from_str(body).context("parsing /upgrade/status JSON")
}

/// The image's other build of `binary` (`IMAGE_IRCD` ↔ `IMAGE_IRCD_NEXT`, `IMAGE_GATEWAY` ↔ `IMAGE_GATEWAY_NEXT`).
pub fn other_binary(binary: &str) -> &'static str {
    match binary {
        IMAGE_IRCD => IMAGE_IRCD_NEXT,
        IMAGE_GATEWAY => IMAGE_GATEWAY_NEXT,
        IMAGE_GATEWAY_NEXT => IMAGE_GATEWAY,
        _ => IMAGE_IRCD,
    }
}

/// The binary the entrypoint starts in member `node`'s container: `ircu3-gateway` for a gateway member, else `ircd`.
fn boot_binary(topology: &Topology, node: &str) -> &'static str {
    if topology.is_gateway(node) {
        IMAGE_GATEWAY
    } else {
        IMAGE_IRCD
    }
}

/// `node_toml` with `[upgrade] binary = <binary>`.
pub fn with_upgrade_binary(node_toml: &str, binary: &str) -> anyhow::Result<String> {
    let mut table: toml::Table = toml::from_str(node_toml).context("parsing node.toml")?;
    let upgrade = table
        .entry("upgrade")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()))
        .as_table_mut()
        .context("node.toml: [upgrade] is not a table")?;
    upgrade.insert("binary".into(), toml::Value::String(binary.to_string()));
    toml::to_string(&table).context("serializing node.toml")
}

/// The partition commands to run now: groups minus killed nodes, rules only on nodes that can
/// be `exec`ed into (not paused). `ips` must hold every non-killed node of `groups`.
pub fn partition_plan(
    groups: &[Vec<String>],
    killed: &BTreeSet<String>,
    paused: &BTreeSet<String>,
    ips: &BTreeMap<String, String>,
) -> anyhow::Result<Vec<(String, Vec<String>)>> {
    let live: Vec<Vec<String>> = groups
        .iter()
        .map(|g| g.iter().filter(|n| !killed.contains(*n)).cloned().collect())
        .filter(|g: &Vec<String>| !g.is_empty())
        .collect();
    Ok(faults::partition_commands(&live, ips)?
        .into_iter()
        .filter(|(node, _)| !paused.contains(node))
        .collect())
}

/// The iptables changes that put a just-restarted `node` back into the current partition
/// without flushing any other node, so no other pair is ever briefly connected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartPlan {
    /// Rules on the restarted node itself (its network namespace is fresh).
    pub own: Vec<Vec<String>>,
    /// Best-effort removals of peers' rules for the node's previous IP (absent if the node was
    /// killed when the partition was installed, so a failure here is not an error).
    pub peers_delete: Vec<(String, Vec<String>)>,
    /// Peers' rules for the node's current IP.
    pub peers_add: Vec<(String, Vec<String>)>,
}

/// Plans [`RestartPlan`] for `node` (not in `killed`), whose current IP is `ips[node]` and whose
/// IP when peers' rules were last installed was `old_ip`. Paused peers are skipped: they are
/// flushed and rebuilt on resume.
pub fn restart_partition_plan(
    groups: &[Vec<String>],
    node: &str,
    old_ip: Option<&str>,
    killed: &BTreeSet<String>,
    paused: &BTreeSet<String>,
    ips: &BTreeMap<String, String>,
) -> anyhow::Result<RestartPlan> {
    let new_ip = ips
        .get(node)
        .with_context(|| format!("no IP address known for {node:?}"))?;
    let mut plan = RestartPlan {
        own: Vec::new(),
        peers_delete: Vec::new(),
        peers_add: Vec::new(),
    };
    for (n, cmd) in partition_plan(groups, killed, paused, ips)? {
        if n == node {
            plan.own.push(cmd);
        } else if cmd.contains(new_ip) {
            if let Some(old) = old_ip {
                let del = cmd
                    .iter()
                    .map(|a| match a.as_str() {
                        "-A" => "-D".to_string(),
                        a if a == new_ip => old.to_string(),
                        a => a.to_string(),
                    })
                    .collect();
                plan.peers_delete.push((n.clone(), del));
            }
            plan.peers_add.push((n, cmd));
        }
    }
    Ok(plan)
}

/// Lists a container's processes (pid, state, parent, command line) without `ps`.
const PROCESSES_CMD: &str = r#"for d in /proc/[0-9]*; do
  [ -r "$d/stat" ] || continue
  st=$(cut -d' ' -f3,4 "$d/stat" 2>/dev/null)
  cmd=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null)
  echo "${d#/proc/} $st $cmd"
done"#;

/// How a failure message refers to captured artifacts.
pub fn artifact_note(captured: anyhow::Result<PathBuf>) -> String {
    match captured {
        Ok(dir) => format!("artifacts in {}", dir.display()),
        Err(e) => format!("capturing artifacts failed: {e:#}"),
    }
}

/// Every created event seen so far, deduplicated by `(origin, seq)`, plus a per-node cursor.
///
/// Each node's cursor carries a generation, bumped by [`reset`](Self::reset) when the node's
/// process is replaced, so a page fetched from the old process cannot move the new cursor.
#[derive(Debug, Default)]
pub struct AuditStore {
    cursors: BTreeMap<String, (u64, u64)>,
    seen: BTreeSet<(OriginId, u64)>,
    events: Vec<Event>,
}

impl AuditStore {
    /// `(generation, since)` for the next fetch from `node`.
    pub fn cursor(&self, node: &str) -> (u64, u64) {
        self.cursors.get(node).copied().unwrap_or((0, 0))
    }

    /// Adds the page fetched with `cursor(node) == (generation, since)`. Stale pages (generation
    /// changed) only contribute their events. A `next` below `since` means the process was
    /// replaced underneath us: the cursor restarts at 0 and dedup absorbs the overlap.
    pub fn ingest(&mut self, node: &str, generation: u64, since: u64, page: AuditPage) {
        for ev in page.events {
            if self.seen.insert((ev.origin, ev.seq)) {
                self.events.push(ev);
            }
        }
        let entry = self.cursors.entry(node.to_string()).or_insert((0, 0));
        if entry.0 != generation {
            return;
        }
        entry.1 = if page.next < since { 0 } else { page.next };
    }

    /// The node's process was replaced: its next page starts at 0.
    pub fn reset(&mut self, node: &str) {
        let entry = self.cursors.entry(node.to_string()).or_insert((0, 0));
        *entry = (entry.0 + 1, 0);
    }

    /// Every event, in the order first seen.
    pub fn events(&self) -> &[Event] {
        &self.events
    }
}

// ---------------------------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------------------------

/// State shared with the background audit poller.
#[derive(Debug, Default)]
struct Shared {
    /// Admin base URLs of nodes the poller may call (running, not paused).
    poll_urls: BTreeMap<String, String>,
    audit: AuditStore,
    /// Nodes whose last audit page could not be fetched before their process went away (kill
    /// or teardown), with the error: their remaining events are lost to the oracle.
    lost: BTreeMap<String, String>,
}

impl Shared {
    /// Err naming every node whose events could not all be collected.
    fn check_complete(&self) -> anyhow::Result<()> {
        if self.lost.is_empty() {
            return Ok(());
        }
        let parts: Vec<String> = self.lost.iter().map(|(n, e)| format!("{n}: {e}")).collect();
        bail!(
            "audit collection incomplete; events of these nodes were lost: {}",
            parts.join("; ")
        )
    }
}

fn lock(shared: &Mutex<Shared>) -> std::sync::MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(|e| e.into_inner())
}

async fn get_text(http: &reqwest::Client, url: &str) -> anyhow::Result<String> {
    let resp = http
        .get(url)
        .timeout(HTTP_TIMEOUT)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    let status = resp.status();
    let body = resp
        .text()
        .await
        .with_context(|| format!("reading {url}"))?;
    ensure!(status.is_success(), "GET {url}: {status}: {body}");
    Ok(body)
}

async fn fetch_state(http: &reqwest::Client, base: &str) -> anyhow::Result<NodeState> {
    parse_state(&get_text(http, &state_url(base)).await?)
}

/// Fetches the next audit page of `node` (if pollable) into the store.
async fn poll_audit(
    http: &reqwest::Client,
    shared: &Mutex<Shared>,
    node: &str,
) -> anyhow::Result<()> {
    let (base, (generation, since)) = {
        let s = lock(shared);
        let Some(base) = s.poll_urls.get(node).cloned() else {
            return Ok(());
        };
        (base, s.audit.cursor(node))
    };
    let page = parse_audit(&get_text(http, &audit_url(&base, since)).await?)?;
    lock(shared).audit.ingest(node, generation, since, page);
    Ok(())
}

/// One audit poll of every pollable node; per-node failures are ignored (retried next round).
/// Used by the background poller only.
async fn poll_all(http: &reqwest::Client, shared: &Mutex<Shared>) {
    let nodes: Vec<String> = lock(shared).poll_urls.keys().cloned().collect();
    let polls = nodes.iter().map(|n| poll_audit(http, shared, n));
    futures::future::join_all(polls).await;
}

/// [`poll_audit`] with up to `attempts` tries, [`AUDIT_RETRY`] apart.
async fn poll_audit_retrying(
    http: &reqwest::Client,
    shared: &Mutex<Shared>,
    node: &str,
    attempts: u32,
) -> anyhow::Result<()> {
    let mut last = anyhow!("no attempt");
    for i in 0..attempts {
        if i > 0 {
            tokio::time::sleep(AUDIT_RETRY).await;
        }
        match poll_audit(http, shared, node).await {
            Ok(()) => return Ok(()),
            Err(e) => last = e,
        }
    }
    Err(last.context(format!(
        "{node}: audit poll failed after {attempts} attempt(s)"
    )))
}

/// Polls every pollable node, retrying each up to `attempts` times; Err names every node that
/// still failed, because the oracle's input must be complete.
async fn poll_all_complete(
    http: &reqwest::Client,
    shared: &Mutex<Shared>,
    attempts: u32,
) -> anyhow::Result<()> {
    let nodes: Vec<String> = lock(shared).poll_urls.keys().cloned().collect();
    let polls = nodes
        .iter()
        .map(|n| poll_audit_retrying(http, shared, n, attempts));
    let failures: Vec<String> = futures::future::join_all(polls)
        .await
        .into_iter()
        .filter_map(|r| r.err().map(|e| format!("{e:#}")))
        .collect();
    ensure!(
        failures.is_empty(),
        "audit collection incomplete: {}",
        failures.join("; ")
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// DockerBackend
// ---------------------------------------------------------------------------------------------

struct Started {
    cluster: DockerCluster,
    topology: Topology,
    servers: BTreeMap<String, ServerId>,
    gap_ms: u64,
    /// Admin base URLs of running containers.
    urls: BTreeMap<String, String>,
    /// Each container's IP on the run network when its peers' partition rules were last built.
    ips: BTreeMap<String, String>,
    /// Nodes whose process is down: killed, or whose restart failed. Their containers are
    /// stopped (a failed restart stops it best-effort; `kill` stops any that still runs).
    killed: BTreeSet<String>,
    paused: BTreeSet<String>,
    /// Complete groups of the current partition.
    partition: Option<Vec<Vec<String>>>,
    delays: BTreeMap<String, u64>,
    clocks: BTreeMap<String, i64>,
    admin: NetworkAdmin,
    /// The image binary each node's process runs (`IMAGE_IRCD` at boot and after a restart; it switches
    /// with every successful upgrade).
    binaries: BTreeMap<String, &'static str>,
    /// Upgrades requested by `upgrade_start`, by id.
    upgrades: BTreeMap<String, PendingUpgrade>,
}

/// An upgrade requested by `upgrade_start`.
struct PendingUpgrade {
    node: String,
    requested: Instant,
    build_before: String,
    pid_before: u32,
    /// The node's overrides before the request, put back unless the upgrade succeeds.
    previous: NodeOverrides,
    /// Set once `upgrade_poll` saw it end.
    done: Option<UpgradeReport>,
    /// What the `upgrade_poll`s saw (`/upgrade/status` bodies or the requests' errors), in order; for failure
    /// artifacts (`upgrades.log`).
    polls: Vec<PollSeen>,
}

/// One distinct answer `upgrade_poll` got, with when it was first and last seen (ms since the request).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PollSeen {
    pub first_ms: u64,
    pub last_ms: u64,
    pub times: u32,
    pub seen: String,
}

/// Adds a poll that saw `seen` at `at_ms` to `polls`: a repeat of the latest answer only moves its end.
pub fn record_poll_seen(polls: &mut Vec<PollSeen>, at_ms: u64, seen: String) {
    if let Some(last) = polls.last_mut()
        && last.seen == seen
    {
        last.last_ms = at_ms;
        last.times += 1;
        return;
    }
    polls.push(PollSeen {
        first_ms: at_ms,
        last_ms: at_ms,
        times: 1,
        seen,
    });
}

/// The `Network` trait over `ircd` containers; time is real.
pub struct DockerBackend {
    image: String,
    run_id: String,
    artifacts: PathBuf,
    http: reqwest::Client,
    shared: Arc<Mutex<Shared>>,
    poller: Option<JoinHandle<()>>,
    started: Option<Started>,
    irc: BTreeMap<ClientId, IrcClient>,
    next_client: u64,
}

impl DockerBackend {
    /// A backend for image `IRCU3_IMAGE` (default `ircu3:test`) with a fresh run id.
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self {
            image: image_from(std::env::var(IMAGE_ENV).ok().as_deref()),
            run_id: new_run_id(),
            artifacts: artifacts_dir_from(std::env::var(ARTIFACTS_ENV).ok().as_deref()),
            http: crate::admin_auth::admin_client(reqwest::Client::builder())?,
            shared: Arc::default(),
            poller: None,
            started: None,
            irc: BTreeMap::new(),
            next_client: 1,
        })
    }

    /// Writes failure artifacts under `dir` instead of `IRCU3_ARTIFACTS_DIR`.
    pub fn with_artifacts_dir(mut self, dir: PathBuf) -> Self {
        self.artifacts = dir;
        self
    }

    pub fn image(&self) -> &str {
        &self.image
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// Where failure artifacts are written (`<dir>/<run_id>/`).
    pub fn artifacts_dir(&self) -> &std::path::Path {
        &self.artifacts
    }

    /// The cluster, once started.
    pub fn cluster(&self) -> Option<&DockerCluster> {
        self.started.as_ref().map(|s| &s.cluster)
    }

    fn started(&self) -> anyhow::Result<&Started> {
        self.started
            .as_ref()
            .context("docker backend not started; call start first")
    }

    fn started_mut(&mut self) -> anyhow::Result<&mut Started> {
        self.started
            .as_mut()
            .context("docker backend not started; call start first")
    }

    fn check(&self, node: &str) -> anyhow::Result<&Started> {
        let s = self.started()?;
        ensure!(s.servers.contains_key(node), "unknown node {node:?}");
        Ok(s)
    }

    /// The admin URL of a running, unpaused node, or why it has none.
    fn live_url(&self, node: &str) -> anyhow::Result<String> {
        let s = self.check(node)?;
        ensure!(!s.killed.contains(node), "{node} is down");
        ensure!(!s.paused.contains(node), "{node} is paused");
        s.urls
            .get(node)
            .cloned()
            .with_context(|| format!("{node}: no admin URL"))
    }

    fn set_pollable(&self, node: &str, url: Option<String>) {
        let mut sh = lock(&self.shared);
        match url {
            Some(u) => sh.poll_urls.insert(node.to_string(), u),
            None => sh.poll_urls.remove(node),
        };
    }

    /// Waits until `node`'s admin API answers `/state`; returns its base URL. Fails early if
    /// the container exits (e.g. ircd rejected its config).
    async fn wait_admin(&self, cluster: &DockerCluster, node: &str) -> anyhow::Result<String> {
        let deadline = Instant::now() + ADMIN_READY_TIMEOUT;
        let mut last = anyhow!("no attempt");
        while Instant::now() < deadline {
            match cluster.admin_url(node).await {
                Ok(base) => match fetch_state(&self.http, &base).await {
                    Ok(_) => return Ok(base),
                    Err(e) => last = e,
                },
                Err(e) => last = e,
            }
            if cluster.run_state(node).await? == RunState::Stopped {
                return Err(last.context(format!(
                    "{node}: container exited before its admin API answered"
                )));
            }
            tokio::time::sleep(STATE_POLL).await;
        }
        Err(last.context(format!(
            "{node}: admin API not up after {ADMIN_READY_TIMEOUT:?}"
        )))
    }

    /// Captures each member's logs and state, the fault schedule and every retained audit event
    /// (`audit.json`) under the artifacts dir; returns a note naming the directory.
    async fn capture(&self, cluster: &DockerCluster) -> String {
        let captured = async {
            let dir = cluster.capture_artifacts(&self.artifacts).await?;
            let events = lock(&self.shared).audit.events().to_vec();
            let json = serde_json::to_vec_pretty(&events).context("serializing audit events")?;
            let path = dir.join("audit.json");
            std::fs::write(&path, json).with_context(|| format!("writing {}", path.display()))?;
            Ok(dir)
        }
        .await;
        artifact_note(captured)
    }

    async fn do_start(
        &mut self,
        topology: &Topology,
        overrides: BTreeMap<String, NodeOverrides>,
    ) -> anyhow::Result<()> {
        ensure!(self.started.is_none(), "docker backend already started");
        let mut topology = with_overrides(topology, &overrides)?;
        let secret = admin_secret_from_env()?;
        topology.set_admin_key(Some(ircu3_core::netconfig::public_key(&secret)));
        // Hydra's `HYDRA SERVERS` advice names the host's published client ports when they are fixed.
        if let Some(base) = crate::docker::port_base_from(
            std::env::var(crate::docker::PORT_BASE_ENV).ok().as_deref(),
        )? {
            let host = crate::docker::host_ip_from(
                std::env::var(crate::docker::HOST_IP_ENV).ok().as_deref(),
            );
            let addresses = crate::docker::fixed_client_addresses(&topology, &host, base);
            topology.set_client_addresses(addresses);
        }
        let configs = node_configs(&topology)?;
        let cluster = DockerCluster::create(&self.run_id, &topology, &self.image).await?;
        // Restarts and upgrades render node.toml again: with the cluster's policyd as the SASL backend.
        topology.set_policy(cluster.policy());
        let booted = async {
            cluster.start_all().await?;
            let mut urls = BTreeMap::new();
            let mut ips = BTreeMap::new();
            for name in configs.keys().filter(|n| topology.starts_at_boot(n)) {
                urls.insert(name.clone(), self.wait_admin(&cluster, name).await?);
                ips.insert(name.clone(), cluster.container_ip(name).await?);
            }
            anyhow::Ok((urls, ips))
        }
        .await;
        let (urls, ips) = match booted {
            Ok(v) => v,
            Err(e) => {
                // Capture before the containers are removed.
                let note = self.capture(&cluster).await;
                if let Err(d) = cluster.destroy().await {
                    eprintln!("{}: destroying cluster failed: {d:#}", self.label());
                }
                return Err(e.context(format!("{}: start failed; {note}", self.label())));
            }
        };
        lock(&self.shared).poll_urls = urls.clone();
        let admin = NetworkAdmin::new(secret, topology.clone(), cluster.fingerprints().clone());
        // Spares and the idle tap are down until started.
        let killed = topology.not_started().into_iter().collect();
        self.started = Some(Started {
            cluster,
            topology,
            servers: configs
                .iter()
                .map(|(n, c)| (n.clone(), c.server_id))
                .collect(),
            gap_ms: converge_gap_ms(&configs),
            urls,
            ips,
            killed,
            paused: BTreeSet::new(),
            partition: None,
            delays: BTreeMap::new(),
            clocks: BTreeMap::new(),
            admin,
            binaries: BTreeMap::new(),
            upgrades: BTreeMap::new(),
        });
        let http = self.http.clone();
        let shared = Arc::clone(&self.shared);
        self.poller = Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(AUDIT_POLL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                poll_all(&http, &shared).await;
            }
        }));
        Ok(())
    }

    /// Flushes partition rules on every running node, then installs the current partition.
    /// Used when the partition itself changes; replacing it necessarily rebuilds every node.
    async fn apply_partition_all(&self) -> anyhow::Result<()> {
        let s = self.started()?;
        let Some(groups) = &s.partition else {
            return Ok(());
        };
        let plan = partition_plan(groups, &s.killed, &s.paused, &s.ips)?;
        s.cluster.record_fault(faults::describe_partition(groups));
        for name in s.servers.keys() {
            if !s.killed.contains(name) && !s.paused.contains(name) {
                self.flush_rules(name).await?;
            }
        }
        for (node, cmd) in &plan {
            run_checked(&s.cluster, node, cmd).await?;
        }
        Ok(())
    }

    /// Re-installs the current partition's rules on one (just resumed) node.
    async fn apply_partition_on(&self, node: &str) -> anyhow::Result<()> {
        let s = self.started()?;
        self.flush_rules(node).await?;
        let Some(groups) = &s.partition else {
            return Ok(());
        };
        for (n, cmd) in partition_plan(groups, &s.killed, &s.paused, &s.ips)? {
            if n == node {
                run_checked(&s.cluster, &n, &cmd).await?;
            }
        }
        Ok(())
    }

    /// Puts a just-started `node` (still in `killed`) into the current partition: its own rules
    /// first, then each running peer swaps its rules for the node's old IP for ones for its new
    /// IP. No other node is flushed, so no other pair is ever reconnected.
    ///
    /// Unavoidable window: `docker exec` needs a running container, so the new process runs for
    /// the few milliseconds before its own rules are in. Peers that already drop its (unchanged)
    /// IP still drop its traffic then; a peer whose rules must change is covered by the node's
    /// own rules, which are installed before any peer rule is touched.
    async fn apply_partition_after_restart(&mut self, node: &str) -> anyhow::Result<()> {
        let s = self.started()?;
        let ip = s.cluster.container_ip(node).await?;
        let old_ip = s.ips.get(node).cloned();
        let s = self.started_mut()?;
        s.ips.insert(node.to_string(), ip);
        let s = self.started()?;
        let Some(groups) = &s.partition else {
            return Ok(());
        };
        let mut killed = s.killed.clone();
        killed.remove(node);
        let plan =
            restart_partition_plan(groups, node, old_ip.as_deref(), &killed, &s.paused, &s.ips)?;
        s.cluster
            .record_fault(format!("partition rules for restarted {node}"));
        self.flush_rules(node).await?;
        for cmd in &plan.own {
            run_checked(&s.cluster, node, cmd).await?;
        }
        for (peer, cmd) in &plan.peers_delete {
            // Exit 1 only means the rule was absent (the node was down when it was installed).
            s.cluster.exec(peer, cmd).await?;
        }
        for (peer, cmd) in &plan.peers_add {
            run_checked(&s.cluster, peer, cmd).await?;
        }
        Ok(())
    }

    async fn flush_rules(&self, node: &str) -> anyhow::Result<()> {
        let s = self.started()?;
        for cmd in faults::heal_commands() {
            run_checked(&s.cluster, node, &cmd).await?;
        }
        Ok(())
    }

    async fn apply_delay(&self, node: &str) -> anyhow::Result<()> {
        let s = self.started()?;
        match s.delays.get(node) {
            Some(&ms) if ms > 0 => faults::delay(&s.cluster, node, ms).await,
            _ => faults::clear_delay(&s.cluster, node).await,
        }
    }

    /// Posts `node`'s remembered clock offset to its admin API at `base`.
    async fn post_clock_at(&self, node: &str, base: &str) -> anyhow::Result<()> {
        let s = self.started()?;
        let ms = s.clocks.get(node).copied().unwrap_or(0);
        let url = clock_url(base);
        let resp = self
            .http
            .post(&url)
            .timeout(HTTP_TIMEOUT)
            .json(&clock_body(ms))
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        ensure!(status.is_success(), "POST {url}: {status}: {body}");
        s.cluster.record_fault(format!("clock {node} {ms}ms"));
        Ok(())
    }

    async fn post_clock(&self, node: &str) -> anyhow::Result<()> {
        let base = self.live_url(node)?;
        self.post_clock_at(node, &base).await
    }

    /// Polls `node`'s audit one last time (if it is pollable) and stops polling it. With
    /// `dying`, the process is about to go away, so a failure means its remaining events are
    /// lost and `audit_all` reports it; otherwise (pause) the poller catches up after resume.
    async fn final_poll(&self, node: &str, dying: bool) {
        let attempts = if dying { AUDIT_ATTEMPTS } else { 1 };
        if let Err(e) = poll_audit_retrying(&self.http, &self.shared, node, attempts).await {
            if dying {
                lock(&self.shared)
                    .lost
                    .insert(node.to_string(), format!("{e:#}"));
            } else {
                eprintln!("{}: final audit poll of {node} failed: {e:#}", self.label());
            }
        }
        self.set_pollable(node, None);
    }

    /// SIGKILLs `node`'s container if it runs (unpausing first if the engine requires) and
    /// waits until it has stopped.
    async fn stop_container(&self, node: &str) -> anyhow::Result<()> {
        let cluster = &self.started()?.cluster;
        match cluster.run_state(node).await? {
            RunState::Stopped => return Ok(()),
            RunState::Running => cluster.kill(node).await?,
            RunState::Paused => {
                if cluster.kill(node).await.is_err() {
                    // Some engines refuse to kill a paused container.
                    cluster.unpause(node).await?;
                    cluster.kill(node).await?;
                }
            }
        }
        // SIGKILL is asynchronous; wait until the container has stopped.
        let deadline = Instant::now() + HTTP_TIMEOUT;
        while cluster.run_state(node).await? != RunState::Stopped {
            ensure!(
                Instant::now() < deadline,
                "{node}: still running after kill"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(())
    }

    async fn do_kill(&mut self, node: &str) -> anyhow::Result<()> {
        let s = self.check(node)?;
        if !s.killed.contains(node) {
            self.final_poll(node, true).await;
        }
        // Also stops a container a failed restart left running.
        self.stop_container(node).await?;
        let s = self.started_mut()?;
        s.killed.insert(node.to_string());
        s.paused.remove(node);
        s.urls.remove(node);
        Ok(())
    }

    async fn do_restart(&mut self, node: &str, overrides: NodeOverrides) -> anyhow::Result<()> {
        self.check(node)?;
        self.do_kill(node).await?;
        let s = self.started_mut()?;
        s.topology.set_overrides(node, overrides)?;
        // node.toml carries no certificate fingerprints, so placeholders suffice here.
        let rendered = s.topology.render(&zero_certs(&s.topology))?;
        let node_toml = rendered
            .node_tomls
            .get(node)
            .with_context(|| format!("no node.toml rendered for {node}"))?;
        s.cluster
            .replace_config(node, rendered.config_file_for(node), node_toml)
            .await?;
        // The entrypoint starts IMAGE_IRCD (IMAGE_GATEWAY) again.
        s.binaries.remove(node);
        lock(&self.shared).audit.reset(node);
        match self.boot_restarted(node).await {
            Ok(url) => {
                self.set_pollable(node, Some(url.clone()));
                let s = self.started_mut()?;
                s.killed.remove(node);
                s.urls.insert(node.to_string(), url);
                Ok(())
            }
            Err(e) => {
                // Capture before stopping, then leave the node consistently down: `killed`
                // stays set and its container is stopped.
                let note = self.capture(&self.started()?.cluster).await;
                if let Err(k) = self.stop_container(node).await {
                    eprintln!("{}: stopping {node} failed: {k:#}", self.label());
                }
                Err(e.context(format!(
                    "{}: restart of {node} failed; {note}",
                    self.label()
                )))
            }
        }
    }

    /// Starts `node`'s container with its faults in place, then waits for its admin API and
    /// re-applies its clock offset. Returns the admin URL; `node` stays in `killed`.
    async fn boot_restarted(&mut self, node: &str) -> anyhow::Result<String> {
        self.started()?.cluster.start(node).await?;
        // Partition and delay before the process can do much (see
        // `apply_partition_after_restart`); the clock needs the admin API.
        self.apply_partition_after_restart(node).await?;
        if self.started()?.delays.contains_key(node) {
            self.apply_delay(node).await?;
        }
        let s = self.started()?;
        let url = self.wait_admin(&s.cluster, node).await?;
        if s.clocks.get(node).is_some_and(|&ms| ms != 0) {
            self.post_clock_at(node, &url).await?;
        }
        Ok(url)
    }

    async fn do_pause(&mut self, node: &str) -> anyhow::Result<()> {
        let s = self.check(node)?;
        if s.killed.contains(node) || s.paused.contains(node) {
            return Ok(());
        }
        self.final_poll(node, false).await;
        self.started()?.cluster.pause(node).await?;
        self.started_mut()?.paused.insert(node.to_string());
        Ok(())
    }

    async fn do_resume(&mut self, node: &str) -> anyhow::Result<()> {
        let s = self.check(node)?;
        if !s.paused.contains(node) {
            return Ok(());
        }
        s.cluster.unpause(node).await?;
        let s = self.started_mut()?;
        s.paused.remove(node);
        let url = s.urls.get(node).cloned();
        let delayed = s.delays.contains_key(node);
        self.set_pollable(node, url);
        // Faults set while the node was frozen could not be applied to it then.
        self.apply_partition_on(node).await?;
        if delayed {
            self.apply_delay(node).await?;
        }
        self.post_clock(node).await
    }

    async fn do_partition(&mut self, groups: Vec<Vec<String>>) -> anyhow::Result<()> {
        let s = self.started_mut()?;
        let members: Vec<String> = s.servers.keys().cloned().collect();
        s.partition = Some(complete_groups(&members, groups)?);
        self.apply_partition_all().await
    }

    async fn do_heal(&mut self) -> anyhow::Result<()> {
        let s = self.started_mut()?;
        s.partition = None;
        faults::heal(&s.cluster).await
    }

    async fn do_delay(&mut self, node: &str, ms: u64) -> anyhow::Result<()> {
        self.check(node)?;
        let s = self.started_mut()?;
        if ms == 0 {
            s.delays.remove(node);
        } else {
            s.delays.insert(node.to_string(), ms);
        }
        if s.killed.contains(node) || s.paused.contains(node) {
            return Ok(()); // applied on restart/resume
        }
        self.apply_delay(node).await
    }

    async fn do_set_clock_offset(&mut self, node: &str, ms: i64) -> anyhow::Result<()> {
        self.check(node)?;
        let s = self.started_mut()?;
        s.clocks.insert(node.to_string(), ms);
        if s.killed.contains(node) || s.paused.contains(node) {
            return Ok(()); // applied on restart/resume
        }
        self.post_clock(node).await
    }

    async fn do_inject(&mut self, node: &str, op: InjectOp) -> anyhow::Result<InjectResult> {
        let s = self.check(node)?;
        if s.killed.contains(node) {
            return Ok(InjectResult::Refused {
                reason: REFUSED_DOWN.into(),
            });
        }
        if s.paused.contains(node) {
            return Ok(InjectResult::Refused {
                reason: REFUSED_PAUSED.into(),
            });
        }
        let url = inject_url(&self.live_url(node)?);
        let resp = self
            .http
            .post(&url)
            .timeout(INJECT_TIMEOUT)
            .json(&op)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        let status = resp.status().as_u16();
        let body = resp
            .text()
            .await
            .with_context(|| format!("reading {url}"))?;
        parse_inject(status, &body).with_context(|| format!("{node}: POST {url}"))
    }

    async fn do_propose(
        &mut self,
        node: &str,
        signed: SignedNetConfig,
    ) -> anyhow::Result<InjectResult> {
        let s = self.check(node)?;
        if s.killed.contains(node) {
            return Ok(InjectResult::Refused {
                reason: REFUSED_DOWN.into(),
            });
        }
        if s.paused.contains(node) {
            return Ok(InjectResult::Refused {
                reason: REFUSED_PAUSED.into(),
            });
        }
        let url = network_config_url(&self.live_url(node)?);
        s.cluster.record_fault(format!(
            "network config v{} on {node}",
            signed.config.version
        ));
        let resp = self
            .http
            .post(&url)
            .timeout(INJECT_TIMEOUT)
            .json(&signed)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        let status = resp.status().as_u16();
        let body = resp
            .text()
            .await
            .with_context(|| format!("reading {url}"))?;
        parse_propose(status, &body).with_context(|| format!("{node}: POST {url}"))
    }

    async fn do_state(&mut self, node: &str) -> anyhow::Result<NodeState> {
        let base = self.live_url(node)?;
        fetch_state(&self.http, &base).await
    }

    async fn do_audit(&mut self, node: &str, since: u64) -> anyhow::Result<AuditPage> {
        let base = self.live_url(node)?;
        parse_audit(&get_text(&self.http, &audit_url(&base, since)).await?)
    }

    /// Every retained event, after one complete poll of every pollable node. Err if any node
    /// cannot be polled or a killed node's last events were lost: the oracle needs them all.
    async fn do_audit_all(&mut self) -> anyhow::Result<Vec<Event>> {
        self.started()?;
        poll_all_complete(&self.http, &self.shared, AUDIT_ATTEMPTS).await?;
        let sh = lock(&self.shared);
        sh.check_complete()?;
        Ok(sh.audit.events().to_vec())
    }

    /// Every node's status for diagnostics.
    async fn statuses(&self) -> anyhow::Result<Vec<(String, NodeStatus)>> {
        let s = self.started()?;
        let polls = s.servers.keys().map(|name| async move {
            let status = if s.killed.contains(name) {
                NodeStatus::Killed
            } else if s.paused.contains(name) {
                NodeStatus::Paused
            } else {
                match fetch_state(&self.http, &s.urls[name]).await {
                    Ok(st) => NodeStatus::Up(Box::new(st)),
                    Err(e) => NodeStatus::Unreachable(format!("{e:#}")),
                }
            };
            (name.clone(), status)
        });
        Ok(futures::future::join_all(polls).await)
    }

    async fn do_wait_converged(&mut self, timeout: Duration) -> anyhow::Result<ConvergedReport> {
        let s = self.started()?;
        let live: Vec<(String, String)> = s
            .urls
            .iter()
            .filter(|(n, _)| !s.killed.contains(*n) && !s.paused.contains(*n))
            .map(|(n, u)| (n.clone(), u.clone()))
            .collect();
        let killed: BTreeSet<ServerId> = s.killed.iter().map(|n| s.servers[n]).collect();
        let mut tracker = ConvergeTracker::new(s.gap_ms);
        let start = Instant::now();
        let mut last_reason = String::from("no poll completed");
        loop {
            let polled = futures::future::join_all(
                live.iter().map(|(_, base)| fetch_state(&self.http, base)),
            )
            .await;
            let elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            let mut states = Vec::new();
            let mut failure = None;
            for ((name, _), r) in live.iter().zip(polled) {
                match r {
                    Ok(st) => states.push((name.clone(), st)),
                    Err(e) => failure = Some(format!("{name}: {e:#}")),
                }
            }
            let poll = match failure {
                Some(f) => Err(f),
                None => converged_view(&states, &killed),
            };
            if let Err(r) = &poll {
                last_reason.clone_from(r);
            }
            if tracker.observe(elapsed, poll.clone())
                && let Ok(agreement) = poll
            {
                return Ok(converged_report(elapsed, agreement, states));
            }
            if start.elapsed() >= timeout {
                break;
            }
            tokio::time::sleep(STATE_POLL).await;
        }
        let nodes = describe_nodes(&self.statuses().await?);
        let artifacts = self.capture(&self.started()?.cluster).await;
        bail!(
            "{}: not converged after {timeout:?} ({last_reason}); {artifacts}\n{nodes}",
            self.label()
        )
    }

    async fn do_irc_connect(
        &mut self,
        node: &str,
        opts: IrcConnectOpts,
    ) -> anyhow::Result<ClientId> {
        let cluster = &self.check(node)?.cluster;
        let deadline = Instant::now() + opts.timeout;
        let tls = opts.tls.then_some(opts.tls_version);
        let mut attempts = 0u32;
        let client = loop {
            attempts += 1;
            let left = deadline.saturating_duration_since(Instant::now());
            let addr = cluster.client_addr(node, opts.tls).await?;
            let attempt = async {
                let c = IrcClient::connect(&addr, tls, &opts.nick).await?;
                let r = c.register(&opts, left.min(REGISTER_TIMEOUT)).await;
                anyhow::Ok((c, r))
            };
            let err = match tokio::time::timeout(left, attempt).await {
                Ok(Ok((c, Ok(_)))) => break c,
                Ok(Ok((c, Err(e)))) if c.received_any() => {
                    return Err(e.context(format!("{node}: registering {}", opts.nick)));
                }
                Ok(Ok((_, Err(e)))) | Ok(Err(e)) => e,
                Err(_) => anyhow!("timed out"),
            };
            if Instant::now() + IRC_RETRY >= deadline {
                return Err(err.context(format!(
                    "{node}: no IRC registration as {} within {:?} ({attempts} attempts, {})",
                    opts.nick,
                    opts.timeout,
                    if opts.tls { "TLS" } else { "plaintext" }
                )));
            }
            tokio::time::sleep(IRC_RETRY).await;
        };
        let id = ClientId(self.next_client);
        self.next_client += 1;
        self.irc.insert(id, client);
        Ok(id)
    }

    fn irc_client(&self, client: ClientId) -> anyhow::Result<&IrcClient> {
        self.irc
            .get(&client)
            .with_context(|| format!("unknown IRC client {client:?}"))
    }

    /// Renders `node`'s overrides (`opts.overrides` from here on) and the binary it runs now into its
    /// `node.toml`, so the successor's next upgrade switches back, then posts `/upgrade`.
    async fn do_upgrade_start(
        &mut self,
        node: &str,
        opts: UpgradeOpts,
    ) -> anyhow::Result<UpgradeTicket> {
        let base = self.live_url(node)?;
        let before = parse_upgrade_status(&get_text(&self.http, &upgrade_status_url(&base)).await?)
            .with_context(|| format!("{node}: upgrade status before the request"))?;
        let s = self.started_mut()?;
        let previous = s.topology.overrides(node);
        if let Some(o) = opts.overrides {
            s.topology.set_overrides(node, o)?;
        }
        let running = s
            .binaries
            .get(node)
            .copied()
            .unwrap_or_else(|| boot_binary(&s.topology, node));
        let s = self.started()?;
        let requested = async {
            // node.toml carries no certificate fingerprints, so placeholders suffice here.
            let rendered = s.topology.render(&zero_certs(&s.topology))?;
            let node_toml = rendered
                .node_tomls
                .get(node)
                .with_context(|| format!("no node.toml rendered for {node}"))?;
            s.cluster
                .replace_config(
                    node,
                    rendered.config_file_for(node),
                    &with_upgrade_binary(node_toml, running)?,
                )
                .await?;
            let url = upgrade_url(&base);
            let resp = self
                .http
                .post(&url)
                .timeout(HTTP_TIMEOUT)
                .json(&upgrade_body(&opts))
                .send()
                .await
                .with_context(|| format!("POST {url}"))?;
            let status = resp.status().as_u16();
            let body = resp
                .text()
                .await
                .with_context(|| format!("reading {url}"))?;
            parse_upgrade_accepted(status, &body)
        }
        .await;
        let label = self.label();
        let s = self.started_mut()?;
        let id = match requested {
            Ok(id) => id,
            Err(e) => {
                s.topology.set_overrides(node, previous)?;
                return Err(e.context(format!("{label}: upgrade of {node}")));
            }
        };
        s.cluster.record_fault(format!(
            "upgrade {node} id={id} fault={}",
            opts.fault.as_deref().unwrap_or("none")
        ));
        s.upgrades.insert(
            id.clone(),
            PendingUpgrade {
                node: node.to_string(),
                requested: Instant::now(),
                build_before: before.build,
                pid_before: before.pid,
                previous,
                done: None,
                polls: Vec::new(),
            },
        );
        Ok(UpgradeTicket {
            node: node.to_string(),
            id,
        })
    }

    /// One look at `GET /upgrade/status`. A failing request is the processes changing hands (`Running`)
    /// unless the container stopped: then the upgrade is `Gone` and the node counts as killed, its events
    /// since the last audit poll lost.
    async fn do_upgrade_poll(&mut self, ticket: &UpgradeTicket) -> anyhow::Result<UpgradeProgress> {
        let s = self.started()?;
        let pending = s
            .upgrades
            .get(&ticket.id)
            .with_context(|| format!("unknown upgrade {:?}", ticket.id))?;
        if let Some(done) = &pending.done {
            return Ok(UpgradeProgress::Done(done.clone()));
        }
        let node = pending.node.clone();
        let base = s
            .urls
            .get(&node)
            .cloned()
            .with_context(|| format!("{node}: no admin URL"))?;
        let text = get_text(&self.http, &upgrade_status_url(&base)).await;
        let seen = match &text {
            Ok(body) => body.clone(),
            Err(e) => format!("error: {e:#}"),
        };
        let s = self.started_mut()?;
        if let Some(p) = s.upgrades.get_mut(&ticket.id) {
            let at = u64::try_from(p.requested.elapsed().as_millis()).unwrap_or(u64::MAX);
            record_poll_seen(&mut p.polls, at, seen);
        }
        let s = self.started()?;
        let polled = text.and_then(|b| parse_upgrade_status(&b));
        let (outcome, freeze_ms, after) = match polled {
            Ok(st) => match st.outcome_of(&ticket.id) {
                Some((outcome, freeze_ms)) => (outcome, freeze_ms, Some(st)),
                None => return Ok(UpgradeProgress::Running),
            },
            Err(e) => {
                if s.cluster.run_state(&node).await? != RunState::Stopped {
                    return Ok(UpgradeProgress::Running);
                }
                let detail = format!("container stopped: {e:#}");
                lock(&self.shared).lost.insert(
                    node.clone(),
                    format!("process gone in upgrade {}", ticket.id),
                );
                self.set_pollable(&node, None);
                let s = self.started_mut()?;
                s.killed.insert(node.clone());
                s.paused.remove(&node);
                s.urls.remove(&node);
                (UpgradeOutcome::Gone { detail }, None, None)
            }
        };
        let s = self.started_mut()?;
        let pending = s
            .upgrades
            .get_mut(&ticket.id)
            .with_context(|| format!("unknown upgrade {:?}", ticket.id))?;
        let report = UpgradeReport {
            node: node.clone(),
            id: ticket.id.clone(),
            freeze_ms,
            build_before: Some(pending.build_before.clone()),
            build_after: after.as_ref().map(|a| a.build.clone()),
            pid_before: Some(pending.pid_before),
            pid_after: after.as_ref().map(|a| a.pid),
            elapsed_ms: u64::try_from(pending.requested.elapsed().as_millis()).unwrap_or(u64::MAX),
            outcome,
        };
        pending.done = Some(report.clone());
        let previous = pending.previous;
        if report.outcome == UpgradeOutcome::Succeeded {
            let running = s
                .binaries
                .get(&node)
                .copied()
                .unwrap_or_else(|| boot_binary(&s.topology, &node));
            s.binaries.insert(node, other_binary(running));
        } else {
            s.topology.set_overrides(&node, previous)?;
        }
        Ok(UpgradeProgress::Done(report))
    }

    /// A scenario failed: captures the artifacts ([`Self::capture`]) plus `upgrades.log`: every node's
    /// `/upgrade/status` now and the processes in its container, and every upgrade's polls. Returns a note naming
    /// the directory.
    async fn do_capture_failure(&self) -> Option<String> {
        let s = self.started.as_ref()?;
        let captured = async {
            let dir = s.cluster.capture_artifacts(&self.artifacts).await?;
            let events = lock(&self.shared).audit.events().to_vec();
            let json = serde_json::to_vec_pretty(&events).context("serializing audit events")?;
            std::fs::write(dir.join("audit.json"), json).context("writing audit.json")?;
            let mut out = String::new();
            for (node, base) in &s.urls {
                let status = match get_text(&self.http, &upgrade_status_url(base)).await {
                    Ok(body) => body,
                    Err(e) => format!("error: {e:#}"),
                };
                out.push_str(&format!("== {node} /upgrade/status: {}\n", status.trim()));
                let ps = s.cluster.exec(node, &["sh", "-c", PROCESSES_CMD]).await;
                match ps {
                    Ok((_, stdout, stderr)) => {
                        out.push_str(&format!("== {node} processes:\n{stdout}{stderr}"));
                    }
                    Err(e) => out.push_str(&format!("== {node} processes: error: {e:#}\n")),
                }
            }
            for (id, p) in &s.upgrades {
                let elapsed = p.requested.elapsed().as_millis();
                out.push_str(&format!(
                    "== upgrade {id} of {} (requested {elapsed} ms ago, pid {} build {:?}): {}\n",
                    p.node,
                    p.pid_before,
                    p.build_before,
                    match &p.done {
                        Some(r) => format!("{r:?}"),
                        None => "not done".into(),
                    }
                ));
                for seen in &p.polls {
                    out.push_str(&format!(
                        "  {}..{} ms x{}: {}\n",
                        seen.first_ms,
                        seen.last_ms,
                        seen.times,
                        seen.seen.trim()
                    ));
                }
            }
            std::fs::write(dir.join("upgrades.log"), out).context("writing upgrades.log")?;
            Ok(dir)
        }
        .await;
        let mut note = artifact_note(captured);
        // An unfinished upgrade's latest answer, so the failure text says where it stood even without the files.
        for (id, p) in s.upgrades.iter().filter(|(_, p)| p.done.is_none()) {
            if let Some(last) = p.polls.last() {
                note.push_str(&format!(
                    "\nupgrade {id} of {}: last poll ({}..{} ms after the request, x{}): {}",
                    p.node,
                    last.first_ms,
                    last.last_ms,
                    last.times,
                    last.seen.trim()
                ));
            }
        }
        Some(note)
    }

    /// Why this host cannot run upgrades (see [`preflight::upgrade_check`]).
    async fn do_upgrade_preflight(&self) -> Option<String> {
        preflight::upgrade_check(&self.image)
            .await
            .err()
            .map(|f| format!("{f} ({})", f.detail))
    }

    async fn do_teardown(&mut self) -> anyhow::Result<()> {
        for (_, c) in std::mem::take(&mut self.irc) {
            c.close().await;
        }
        if self.started.is_none() {
            return Ok(());
        }
        // Keep everything created so far for `audit_all` after teardown; whatever cannot be
        // fetched now is lost, and `audit_all` will say so.
        let nodes: Vec<String> = lock(&self.shared).poll_urls.keys().cloned().collect();
        futures::future::join_all(nodes.iter().map(|n| self.final_poll(n, true))).await;
        if let Some(p) = self.poller.take() {
            p.abort();
        }
        lock(&self.shared).poll_urls.clear();
        self.started()?.cluster.destroy().await
    }
}

async fn run_checked(cluster: &DockerCluster, node: &str, cmd: &[String]) -> anyhow::Result<()> {
    let (code, _, stderr) = cluster.exec(node, cmd).await?;
    ensure!(
        code == 0,
        "{node}: `{}` exited {code}: {}",
        cmd.join(" "),
        stderr.trim()
    );
    Ok(())
}

impl Drop for DockerBackend {
    fn drop(&mut self) {
        if let Some(p) = self.poller.take() {
            p.abort();
        }
        // The cluster's own Drop removes any containers left behind.
    }
}

impl Network for DockerBackend {
    fn label(&self) -> String {
        format!("docker run={}", self.run_id)
    }

    fn nodes(&self) -> Vec<String> {
        self.started
            .as_ref()
            .map(|s| s.servers.keys().cloned().collect())
            .unwrap_or_default()
    }

    fn start<'a>(
        &'a mut self,
        topology: &'a Topology,
        overrides: BTreeMap<String, NodeOverrides>,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        self.do_start(topology, overrides).boxed()
    }

    fn partition(&mut self, groups: Vec<Vec<String>>) -> BoxFuture<'_, anyhow::Result<()>> {
        self.do_partition(groups).boxed()
    }

    fn heal(&mut self) -> BoxFuture<'_, anyhow::Result<()>> {
        self.do_heal().boxed()
    }

    fn delay<'a>(&'a mut self, node: &'a str, ms: u64) -> BoxFuture<'a, anyhow::Result<()>> {
        self.do_delay(node, ms).boxed()
    }

    fn kill<'a>(&'a mut self, node: &'a str) -> BoxFuture<'a, anyhow::Result<()>> {
        self.do_kill(node).boxed()
    }

    fn restart<'a>(
        &'a mut self,
        node: &'a str,
        overrides: NodeOverrides,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        self.do_restart(node, overrides).boxed()
    }

    fn pause<'a>(&'a mut self, node: &'a str) -> BoxFuture<'a, anyhow::Result<()>> {
        self.do_pause(node).boxed()
    }

    fn resume<'a>(&'a mut self, node: &'a str) -> BoxFuture<'a, anyhow::Result<()>> {
        self.do_resume(node).boxed()
    }

    fn inject<'a>(
        &'a mut self,
        node: &'a str,
        op: InjectOp,
    ) -> BoxFuture<'a, anyhow::Result<InjectResult>> {
        self.do_inject(node, op).boxed()
    }

    fn state<'a>(&'a mut self, node: &'a str) -> BoxFuture<'a, anyhow::Result<NodeState>> {
        self.do_state(node).boxed()
    }

    fn audit<'a>(
        &'a mut self,
        node: &'a str,
        since: u64,
    ) -> BoxFuture<'a, anyhow::Result<AuditPage>> {
        self.do_audit(node, since).boxed()
    }

    fn audit_all(&mut self) -> BoxFuture<'_, anyhow::Result<Vec<Event>>> {
        self.do_audit_all().boxed()
    }

    fn set_clock_offset<'a>(
        &'a mut self,
        node: &'a str,
        ms: i64,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        self.do_set_clock_offset(node, ms).boxed()
    }

    fn sleep(&mut self, ms: u64) -> BoxFuture<'_, anyhow::Result<()>> {
        async move {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            Ok(())
        }
        .boxed()
    }

    fn wait_converged(
        &mut self,
        timeout: Duration,
    ) -> BoxFuture<'_, anyhow::Result<ConvergedReport>> {
        self.do_wait_converged(timeout).boxed()
    }

    fn teardown(&mut self) -> BoxFuture<'_, anyhow::Result<()>> {
        self.do_teardown().boxed()
    }

    fn network_admin(&self) -> anyhow::Result<NetworkAdmin> {
        Ok(self.started()?.admin.clone())
    }

    fn propose_network_config<'a>(
        &'a mut self,
        node: &'a str,
        signed: SignedNetConfig,
    ) -> BoxFuture<'a, anyhow::Result<InjectResult>> {
        self.do_propose(node, signed).boxed()
    }

    fn irc_connect<'a>(
        &'a mut self,
        node: &'a str,
        opts: IrcConnectOpts,
    ) -> BoxFuture<'a, anyhow::Result<ClientId>> {
        self.do_irc_connect(node, opts).boxed()
    }

    fn irc_send<'a>(
        &'a mut self,
        client: ClientId,
        line: &'a str,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        let r = self.irc_client(client).and_then(|c| c.send(line));
        async move { r }.boxed()
    }

    fn irc_lines(&mut self, client: ClientId) -> BoxFuture<'_, anyhow::Result<Vec<String>>> {
        let r = self.irc_client(client).map(IrcClient::take_lines);
        async move { r }.boxed()
    }

    fn irc_model(
        &mut self,
        client: ClientId,
    ) -> BoxFuture<'_, anyhow::Result<ircu3_irc::client_model::ComparableView>> {
        let r = self.irc_client(client).map(IrcClient::model);
        async move { r }.boxed()
    }

    fn irc_close(&mut self, client: ClientId) -> BoxFuture<'_, anyhow::Result<()>> {
        async move {
            let c = self
                .irc
                .remove(&client)
                .with_context(|| format!("unknown IRC client {client:?}"))?;
            c.close().await;
            Ok(())
        }
        .boxed()
    }

    fn irc_closed(&mut self, client: ClientId) -> BoxFuture<'_, anyhow::Result<Option<String>>> {
        let r = self.irc_client(client).map(IrcClient::closed_reason);
        async move { r }.boxed()
    }

    fn irc_addr<'a>(&'a self, node: &'a str, tls: bool) -> BoxFuture<'a, anyhow::Result<String>> {
        async move { self.check(node)?.cluster.client_addr(node, tls).await }.boxed()
    }

    fn upgrade_preflight(&mut self) -> BoxFuture<'_, Option<String>> {
        self.do_upgrade_preflight().boxed()
    }

    fn capture_failure(&mut self) -> BoxFuture<'_, Option<String>> {
        self.do_capture_failure().boxed()
    }

    fn upgrade_start<'a>(
        &'a mut self,
        node: &'a str,
        opts: UpgradeOpts,
    ) -> BoxFuture<'a, anyhow::Result<UpgradeTicket>> {
        self.do_upgrade_start(node, opts).boxed()
    }

    fn upgrade_poll<'a>(
        &'a mut self,
        ticket: &'a UpgradeTicket,
    ) -> BoxFuture<'a, anyhow::Result<UpgradeProgress>> {
        self.do_upgrade_poll(ticket).boxed()
    }
}

#[cfg(test)]
mod tests;
