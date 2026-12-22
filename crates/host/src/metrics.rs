//! The Prometheus metrics endpoint (`GET /metrics`, `[metrics]` of `node.toml`): the node's health, the mesh as this
//! node sees it, user and channel counts, the node's counters and upgrades, in the Prometheus text exposition format
//! (version 0.0.4).
//!
//! **Off by default.** Without `[metrics]` nothing serves `/metrics`. `listen` gives it a listener of its own that
//! serves `GET /metrics` only, so a scraper needs no admin token ([`listener_router`]); `on_admin = true` adds it to
//! the admin API behind `admin_token` ([`routes`]). Both may be set.
//!
//! **What is exported.** Labels are kept low-cardinality: member names and fixed reason or outcome words only. No
//! user, channel, address or key pin is ever a label. Everything comes from the node's overview
//! (`ircu3_node::summary::Overview`: the brief `GET /summary`, with the mesh section learnt from beacon digests for
//! the links, plus the counters), built in the node without a copy of its state, plus the server's `LUSERS` counts and
//! the upgrade control. See [`render`] for the families.
//!
//! **Exposure.** The member list and the mesh's links are not public. The own listener refuses to start on a
//! non-loopback address without `token` (config loading); without a token it applies the admin API's browser guard
//! (`Host` an IP literal or `localhost`, no `Origin`) so that a web page cannot read it through DNS rebinding.
//!
//! **Hot reload.** The own listener is not handed over: the old process stops serving it at `Commit`, and the
//! successor binds it again as soon as the address is free ([`bind_retrying`]). A scrape in between fails.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use ircu3_core::ids::ServerId;
use ircu3_core::netconfig::NetRole;
use ircu3_irc::conn::Lusers;
use ircu3_node::io::Counters;
use ircu3_node::node::P10LinkGate;
use ircu3_node::summary::{LinkState, Overview, SummaryMember, SummaryMeshServer};
use tokio::net::TcpListener;
use tracing::{info, warn};

use crate::admin::{self, NodeApi};
use crate::config::AdminToken;
use crate::handover::upgrade::{BUILD, UpgradeOutcomes, Upgrades};
use crate::launch::Profile;

/// The path served.
pub const PATH: &str = "/metrics";

/// The media type of the Prometheus text exposition format.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// A metric family's type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Gauge,
    Counter,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Gauge => "gauge",
            Kind::Counter => "counter",
        }
    }
}

/// A sample value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Value {
    Int(u64),
    Float(f64),
}

impl From<u64> for Value {
    fn from(v: u64) -> Value {
        Value::Int(v)
    }
}

impl From<usize> for Value {
    fn from(v: usize) -> Value {
        Value::Int(v as u64)
    }
}

impl From<bool> for Value {
    fn from(v: bool) -> Value {
        Value::Int(u64::from(v))
    }
}

impl From<f64> for Value {
    fn from(v: f64) -> Value {
        Value::Float(v)
    }
}

/// A Prometheus text exposition being written: families (`# HELP`, `# TYPE`) and their samples.
#[derive(Debug, Default)]
pub struct Exposition {
    out: String,
}

impl Exposition {
    pub fn new() -> Exposition {
        Exposition::default()
    }

    /// Starts the family `name`: its `# HELP` and `# TYPE` lines. Its samples follow.
    pub fn family(&mut self, name: &str, kind: Kind, help: &str) {
        debug_assert!(valid_name(name), "metric name {name:?}");
        let _ = writeln!(self.out, "# HELP {name} {}", escape_help(help));
        let _ = writeln!(self.out, "# TYPE {name} {}", kind.as_str());
    }

    /// One sample of the current family.
    pub fn sample(&mut self, name: &str, labels: &[(&str, &str)], value: impl Into<Value>) {
        self.out.push_str(name);
        if !labels.is_empty() {
            self.out.push('{');
            for (i, (label, v)) in labels.iter().enumerate() {
                debug_assert!(valid_name(label), "label name {label:?}");
                if i > 0 {
                    self.out.push(',');
                }
                let _ = write!(self.out, "{label}=\"{}\"", escape_label(v));
            }
            self.out.push('}');
        }
        self.out.push(' ');
        match value.into() {
            Value::Int(v) => {
                let _ = write!(self.out, "{v}");
            }
            Value::Float(v) if v.is_nan() => self.out.push_str("NaN"),
            Value::Float(v) if v.is_infinite() => {
                self.out.push_str(if v > 0.0 { "+Inf" } else { "-Inf" })
            }
            Value::Float(v) => {
                let _ = write!(self.out, "{v}");
            }
        }
        self.out.push('\n');
    }

    /// A family with one sample without labels.
    pub fn single(&mut self, name: &str, kind: Kind, help: &str, value: impl Into<Value>) {
        self.family(name, kind, help);
        self.sample(name, &[], value);
    }

    pub fn finish(self) -> String {
        self.out
    }
}

/// `[a-zA-Z_:][a-zA-Z0-9_:]*` (label names have no `:`, which the names used here never contain).
fn valid_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b':')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
}

/// A label value as the text format writes it: `\`, `"` and line feed escaped.
pub fn escape_label(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

/// A `# HELP` text as the text format writes it: `\` and line feed escaped.
pub fn escape_help(v: &str) -> String {
    v.replace('\\', "\\\\").replace('\n', "\\n")
}

/// What one exposition is rendered from.
#[derive(Debug, Clone)]
pub struct Inputs {
    /// The node's overview, without the user and channel lists.
    pub overview: Overview,
    /// The server's `LUSERS` counts.
    pub lusers: Lusers,
    pub upgrades: UpgradeOutcomes,
    /// How long clients and links were frozen in the upgrade that started this process, if one did.
    pub upgrade_freeze_ms: Option<u64>,
    pub profile: Profile,
    /// When this process started, in seconds since the Unix epoch.
    pub started_unix_secs: f64,
}

/// The counters of `/state` (`counters.*`) exported as they are: `(metric, help, field)`.
type CounterField = (&'static str, &'static str, fn(&Counters) -> u64);

/// A counter by reason: `(reason, field)`.
type ReasonField = (&'static str, fn(&Counters) -> u64);

const COUNTERS: &[CounterField] = &[
    (
        "ircu3_events_created_total",
        "Events this node created.",
        |c| c.events_created,
    ),
    (
        "ircu3_events_applied_total",
        "Events applied to this node's state.",
        |c| c.events_applied,
    ),
    (
        "ircu3_rewinds_total",
        "Rewinds of this node's state to place an event earlier in the order.",
        |c| c.rewinds,
    ),
    (
        "ircu3_mesh_bytes_sent_total",
        "Bytes sent on mesh links.",
        |c| c.bytes_sent,
    ),
    (
        "ircu3_mesh_bytes_received_total",
        "Bytes received on mesh links.",
        |c| c.bytes_received,
    ),
    (
        "ircu3_partitions_emitted_total",
        "Partitions (splits) this node created as its side's leader.",
        |c| c.partitions_emitted,
    ),
    (
        "ircu3_merges_emitted_total",
        "Merges (heals) this node created as the heal leader.",
        |c| c.merges_emitted,
    ),
    (
        "ircu3_merges_applied_total",
        "Merges applied to this node's state.",
        |c| c.merges_applied,
    ),
    (
        "ircu3_adoptions_total",
        "Times this node adopted a peer's state (divergence, or behind).",
        |c| c.adoptions,
    ),
    ("ircu3_snapshot_joins_total", "Joins by snapshot.", |c| {
        c.snapshot_joins
    }),
    (
        "ircu3_gap_requests_total",
        "Requests for missing events.",
        |c| c.gap_requests,
    ),
    (
        "ircu3_confirm_timeouts_total",
        "Own events not confirmed by the network in time.",
        |c| c.confirm_timeouts,
    ),
    (
        "ircu3_query_timeouts_total",
        "Own queries to other servers that got no answer in time.",
        |c| c.query_timeouts,
    ),
    (
        "ircu3_protocol_mismatches_total",
        "Mesh links closed because the peer speaks no mesh protocol version this build speaks.",
        |c| c.protocol_mismatches,
    ),
    (
        "ircu3_flap_holds_total",
        "Mesh links held down by flap damping.",
        |c| c.flap_holds,
    ),
    (
        "ircu3_links_superseded_total",
        "Silent mesh links closed because a newer link to the same peer came up.",
        |c| c.links_superseded,
    ),
    (
        "ircu3_service_refused_total",
        "Service member events refused by their grant.",
        |c| c.service_refused,
    ),
    (
        "ircu3_network_downgrades_total",
        "Times the network config went to a lower version outside a rewind. Should stay 0.",
        |c| c.network_downgrades,
    ),
    (
        "ircu3_resolution_drift_total",
        "Resolution drift detected by the event log. Must stay 0.",
        |c| c.resolution_drift,
    ),
];

/// Received or own client messages dropped, by reason: `(reason, field)`.
const MESSAGES_DROPPED: &[ReasonField] = &[
    ("duplicate", |c| c.msg_duplicates),
    ("overflow", |c| c.msg_overflow),
    ("out_of_window", |c| c.msg_out_of_window),
    ("stale", |c| c.msg_stale),
    ("too_large", |c| c.msg_local_dropped),
    ("gap_skipped", |c| c.msg_gaps_skipped),
    ("dependency_timeout", |c| c.msg_dep_timeouts),
    ("hidden_timeout", |c| c.msg_hidden_timeouts),
    ("hold_ended", |c| c.msg_hold_dropped),
    ("hold_overflow", |c| c.msg_hold_overflow),
];

/// Received events dropped, by reason: `(reason, field)`.
const EVENTS_DROPPED: &[ReasonField] = &[
    ("duplicate", |c| c.duplicates_dropped),
    ("pending", |c| c.pending_dropped),
    ("pending_expired", |c| c.pending_expired),
    ("incarnation", |c| c.incarnations_dropped),
    ("unknown_origin", |c| c.unknown_origin_dropped),
    ("foreign_hold", |c| c.foreign_dropped),
];

/// The exposition of `i`.
///
/// Families: `ircu3_up`, `ircu3_build_info{version,build}`, `ircu3_process_start_time_seconds`,
/// `ircu3_server_info{member,id,program}`, `ircu3_ready`, `ircu3_halted`, `ircu3_majority`,
/// `ircu3_network_config_version`, `ircu3_member_info{member,id,role}`, `ircu3_member_votes{member}`,
/// `ircu3_member_reachable{member}`, `ircu3_member_on_side{member}`, `ircu3_link_configured{a,b}`,
/// `ircu3_link_up{a,b}`, `ircu3_soft_split_servers`, `ircu3_users{member}`, `ircu3_users_total`,
/// `ircu3_channels_total`, `ircu3_local_clients`, `ircu3_server_links`, the counters of [`COUNTERS`],
/// `ircu3_messages_dropped_total{reason}`, `ircu3_events_dropped_total{reason}`, `ircu3_upgrades_total{outcome}`,
/// `ircu3_upgrade_freeze_seconds`, and on `ircu3-gateway` `ircu3_p10_link_open`, `ircu3_p10_link_up`,
/// `ircu3_p10_servers`, `ircu3_p10_users`.
pub fn render(i: &Inputs) -> String {
    let overview = &i.overview;
    let snap = &overview.summary;
    let members = snap.net_members.as_slice();
    let name_of = |id: ServerId| -> String {
        members
            .iter()
            .find(|m| m.id == id)
            .map(|m| m.name.clone())
            .or_else(|| (id == snap.server_id).then(|| snap.server_name.clone()))
            .unwrap_or_else(|| id.0.to_string())
    };
    let mut e = Exposition::new();

    // The process.
    e.single("ircu3_up", Kind::Gauge, "1 while the node answers.", 1u64);
    e.family(
        "ircu3_build_info",
        Kind::Gauge,
        "The running build: its version string (release tag or git revision) and build id.",
    );
    e.sample(
        "ircu3_build_info",
        &[("version", crate::config::VERSION), ("build", BUILD)],
        1u64,
    );
    e.single(
        "ircu3_process_start_time_seconds",
        Kind::Gauge,
        "When this process started (a hot reload starts a new one), in seconds since the Unix epoch.",
        i.started_unix_secs,
    );
    e.family(
        "ircu3_server_info",
        Kind::Gauge,
        "This server: its member name, id and program (ircd or ircu3-gateway).",
    );
    e.sample(
        "ircu3_server_info",
        &[
            ("member", &snap.server_name),
            ("id", &snap.server_id.0.to_string()),
            ("program", i.profile.program()),
        ],
        1u64,
    );

    // Health.
    e.single(
        "ircu3_ready",
        Kind::Gauge,
        "1 while the node is Ready (joined, serving).",
        snap.ready,
    );
    e.single(
        "ircu3_halted",
        Kind::Gauge,
        "1 if the node halted.",
        snap.halted.is_some(),
    );
    e.single(
        "ircu3_majority",
        Kind::Gauge,
        "1 while the votes this node reaches are a strict majority of all votes.",
        snap.majority,
    );
    if let Some(version) = snap.net_version {
        e.single(
            "ircu3_network_config_version",
            Kind::Gauge,
            "Version of the network config this node runs.",
            version,
        );
    }

    // Members.
    let reachable: BTreeSet<ServerId> = snap
        .reachable
        .iter()
        .copied()
        .chain([snap.server_id])
        .collect();
    let on_side = |id: ServerId| overview.side.as_ref().is_none_or(|side| side.contains(&id));
    e.family(
        "ircu3_member_info",
        Kind::Gauge,
        "Every member of the running network config: name, id and role.",
    );
    for m in members {
        e.sample(
            "ircu3_member_info",
            &[
                ("member", &m.name),
                ("id", &m.id.0.to_string()),
                ("role", role(m.role)),
            ],
            1u64,
        );
    }
    let per_member =
        |e: &mut Exposition, name: &str, help: &str, f: &dyn Fn(&SummaryMember) -> Value| {
            e.family(name, Kind::Gauge, help);
            for m in members {
                e.sample(name, &[("member", &m.name)], f(m));
            }
        };
    per_member(
        &mut e,
        "ircu3_member_votes",
        "A member's vote weight.",
        &|m| u64::from(m.votes).into(),
    );
    per_member(
        &mut e,
        "ircu3_member_reachable",
        "1 if this node reaches the member through the mesh (itself included).",
        &|m| reachable.contains(&m.id).into(),
    );
    per_member(
        &mut e,
        "ircu3_member_on_side",
        "1 if the member is on this node's side of the last split (every member while there was none).",
        &|m| on_side(m.id).into(),
    );

    // Links.
    let pair = |x: String, y: String| if x <= y { (x, y) } else { (y, x) };
    let configured: BTreeSet<(String, String)> = snap
        .net_links
        .iter()
        .map(|(a, b)| pair(a.clone(), b.clone()))
        .collect();
    e.family(
        "ircu3_link_configured",
        Kind::Gauge,
        "Every link of the running network config; a is the name that sorts first.",
    );
    for (a, b) in &configured {
        e.sample("ircu3_link_configured", &[("a", a), ("b", b)], 1u64);
    }
    e.family(
        "ircu3_link_up",
        Kind::Gauge,
        "1 if both ends of the link are reachable and report it established (from beacon digests); every \
         configured or reported link.",
    );
    for ((a, b), up) in links_up(&snap.mesh, &configured, &name_of) {
        e.sample("ircu3_link_up", &[("a", &a), ("b", &b)], up);
    }
    e.single(
        "ircu3_soft_split_servers",
        Kind::Gauge,
        "Servers a split cut off whose users clients still see until a netsplit or a heal.",
        snap.soft_split.len(),
    );

    // Users and channels.
    let users: BTreeMap<ServerId, usize> = snap.servers.iter().map(|s| (s.id, s.users)).collect();
    per_member(
        &mut e,
        "ircu3_users",
        "Users on each member, as this node's state holds them.",
        &|m| users.get(&m.id).copied().unwrap_or(0).into(),
    );
    e.single(
        "ircu3_users_total",
        Kind::Gauge,
        "Users in this node's state.",
        snap.user_count,
    );
    e.single(
        "ircu3_channels_total",
        Kind::Gauge,
        "Channels in this node's state.",
        snap.channel_count,
    );
    e.single(
        "ircu3_local_clients",
        Kind::Gauge,
        "Registered clients connected to this server.",
        i.lusers.local_clients,
    );
    let established: BTreeSet<ServerId> = snap
        .links
        .iter()
        .filter(|l| l.state == LinkState::Established)
        .map(|l| l.peer)
        .collect();
    e.single(
        "ircu3_server_links",
        Kind::Gauge,
        "Members this server has an established mesh link with.",
        established.len(),
    );

    // Counters.
    let c = &overview.counters;
    for (name, help, field) in COUNTERS {
        e.single(name, Kind::Counter, help, field(c));
    }
    e.family(
        "ircu3_messages_dropped_total",
        Kind::Counter,
        "Client messages dropped on the way between servers, by reason.",
    );
    for (reason, field) in MESSAGES_DROPPED {
        e.sample(
            "ircu3_messages_dropped_total",
            &[("reason", reason)],
            field(c),
        );
    }
    e.family(
        "ircu3_events_dropped_total",
        Kind::Counter,
        "Received events dropped, by reason.",
    );
    for (reason, field) in EVENTS_DROPPED {
        e.sample(
            "ircu3_events_dropped_total",
            &[("reason", reason)],
            field(c),
        );
    }

    // Upgrades.
    e.family(
        "ircu3_upgrades_total",
        Kind::Counter,
        "Hot reloads by outcome, as this process saw them: succeeded is 1 in a process an upgrade started, failed \
         counts the upgrades this process rolled back.",
    );
    e.sample(
        "ircu3_upgrades_total",
        &[("outcome", "succeeded")],
        i.upgrades.succeeded,
    );
    e.sample(
        "ircu3_upgrades_total",
        &[("outcome", "failed")],
        i.upgrades.failed,
    );
    if let Some(ms) = i.upgrade_freeze_ms {
        e.single(
            "ircu3_upgrade_freeze_seconds",
            Kind::Gauge,
            "How long clients and links were frozen in the upgrade that started this process.",
            ms as f64 / 1000.0,
        );
    }

    // The P10 border.
    if i.profile == Profile::Gateway {
        e.single(
            "ircu3_p10_link_open",
            Kind::Gauge,
            "1 while this gateway may hold the P10 link (its link gate is open).",
            snap.p10_link == P10LinkGate::Open,
        );
        let holds = overview
            .p10_owner
            .is_some_and(|o| o.server == snap.server_id && o.incarnation == snap.incarnation);
        e.single(
            "ircu3_p10_link_up",
            Kind::Gauge,
            "1 while this gateway holds a registered P10 link (the P10 side in the state is its own).",
            holds,
        );
        e.single(
            "ircu3_p10_servers",
            Kind::Gauge,
            "P10 servers behind the gateway.",
            overview.p10_servers,
        );
        e.single(
            "ircu3_p10_users",
            Kind::Gauge,
            "Users of the P10 side.",
            overview.p10_users,
        );
    }
    e.finish()
}

/// The `role` label of a member.
fn role(r: NetRole) -> &'static str {
    match r {
        NetRole::Hub => "hub",
        NetRole::Leaf => "leaf",
        NetRole::Service => "service",
        NetRole::Gateway => "gateway",
    }
}

/// Every configured or reported link, by name (`a < b`), and whether it is up: both ends reachable and reporting it
/// established, from the mesh section of the summary (the servers' latest beacon digests), as the mesh dashboard
/// draws it.
fn links_up(
    mesh: &[SummaryMeshServer],
    configured: &BTreeSet<(String, String)>,
    name_of: &dyn Fn(ServerId) -> String,
) -> BTreeMap<(String, String), bool> {
    let pair = |x: String, y: String| if x <= y { (x, y) } else { (y, x) };
    let mut out: BTreeMap<(String, String), bool> =
        configured.iter().map(|k| (k.clone(), false)).collect();
    // Per link, which of its ends (by name) report it established while reachable.
    let mut ends: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for m in mesh {
        let me = name_of(m.id);
        for l in m.links.iter().flatten() {
            let key = pair(me.clone(), name_of(l.peer));
            out.entry(key.clone()).or_insert(false);
            if m.reachable && l.state == LinkState::Established {
                ends.entry(key).or_default().insert(me.clone());
            }
        }
    }
    for (key, up) in out.iter_mut() {
        *up = ends
            .get(key)
            .is_some_and(|e| e.contains(&key.0) && e.contains(&key.1));
    }
    out
}

/// What the endpoint reads: the node, the upgrade control, the program and the process start.
#[derive(Clone)]
pub struct Source<N> {
    pub node: N,
    pub upgrades: Upgrades,
    pub profile: Profile,
    /// When this process started, in ms since the Unix epoch.
    pub started_unix_ms: u64,
}

/// `GET /metrics`, to merge into the admin router (before `admin::with_tokens`) or to serve on its own
/// ([`listener_router`]).
pub fn routes<N: NodeApi>(source: Source<N>) -> Router {
    Router::new()
        .route(PATH, get(metrics::<N>))
        .method_not_allowed_fallback(admin::method_not_allowed)
        .with_state(source)
}

/// The router of the metrics listener: `GET /metrics` and nothing else, behind `token` when set, else behind the
/// browser guard (`admin::harden`).
pub fn listener_router<N: NodeApi>(source: Source<N>, token: Option<&AdminToken>) -> Router {
    let router = routes(source).fallback(admin::not_found);
    match token {
        Some(t) => admin::with_tokens(router, Some(t), None),
        None => admin::harden(router),
    }
}

async fn metrics<N: NodeApi>(State(source): State<Source<N>>) -> Response {
    let overview = match source.node.overview(false).await {
        Ok(o) => o,
        Err(e) => return admin::stopped(e),
    };
    let lusers = match source.node.lusers().await {
        Ok(l) => l,
        Err(e) => return admin::stopped(e),
    };
    let status = source.upgrades.status();
    let body = render(&Inputs {
        overview,
        lusers,
        upgrades: source.upgrades.outcomes(),
        upgrade_freeze_ms: status.last_upgrade.map(|u| u.freeze_ms),
        profile: source.profile,
        started_unix_secs: source.started_unix_ms as f64 / 1000.0,
    });
    (
        [(header::CONTENT_TYPE, HeaderValue::from_static(CONTENT_TYPE))],
        body,
    )
        .into_response()
}

/// The metrics listener on `addr`.
pub async fn bind(addr: SocketAddr) -> anyhow::Result<TcpListener> {
    use anyhow::Context as _;
    let l = TcpListener::bind(addr)
        .await
        .with_context(|| format!("cannot listen on metrics address {addr}"))?;
    info!(metrics = %addr, "metrics endpoint listening");
    Ok(l)
}

/// How often [`bind_retrying`] tries again.
pub const BIND_RETRY: Duration = Duration::from_millis(100);

/// The metrics listener on `addr` once it can be bound: after a hot reload the predecessor holds it until it exits.
/// Logs a warning every 30 s while it waits.
pub async fn bind_retrying(addr: SocketAddr) -> TcpListener {
    let mut tries: u64 = 0;
    loop {
        match TcpListener::bind(addr).await {
            Ok(l) => {
                info!(metrics = %addr, "metrics endpoint listening");
                return l;
            }
            Err(e) => {
                if tries.is_multiple_of(300) && tries > 0 {
                    warn!(metrics = %addr, error = %e, "metrics address still in use; retrying");
                }
                tries += 1;
                tokio::time::sleep(BIND_RETRY).await;
            }
        }
    }
}

#[cfg(test)]
mod tests;
