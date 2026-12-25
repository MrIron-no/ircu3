//! Node and network configuration (`NodeConfig`, `NetworkConfig`) as passed into the node.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::ids::ServerId;
use ircu3_core::netconfig::{NetConfig, NetFeatures, NetLink, NetMember, NetRole};
use ircu3_core::rules;
use serde::{Deserialize, Serialize};

pub const DEFAULT_REPLAY_BUFFER_MAX_EVENTS: u64 = 100_000;
pub const DEFAULT_ACK_TIMEOUT_MS: u64 = 2_000;
pub const DEFAULT_HEARTBEAT_INTERVAL_MS: u64 = 500;
pub const DEFAULT_REACHABILITY_TIMEOUT_MS: u64 = 2_000;
pub const DEFAULT_GAP_RETRY_MS: u64 = 1_000;
pub const DEFAULT_SNAPSHOT_TIMEOUT_MS: u64 = 2_000;
pub const DEFAULT_JOIN_GRACE_MS: u64 = 2_000;
/// The highest rules version this build releases. A rules version activates only once every member advertises it.
pub const DEFAULT_MAX_RULES_VERSION: u16 = rules::SUPPORTED_MAX_RULES;
pub const SNAPSHOT_CHUNK_BYTES: usize = 512 * 1024;
/// Largest snapshot a node reassembles: 256 MiB.
pub const DEFAULT_MAX_SNAPSHOT_BYTES: u64 = 256 * 1024 * 1024;

/// A message gap is skipped after this long.
pub const DEFAULT_MSG_GAP_TIMEOUT_MS: u64 = 2_000;
/// A message whose dependency is still not applied after this long is dropped.
pub const DEFAULT_MSG_DEP_TIMEOUT_MS: u64 = 10_000;
/// Most bytes of client messages held for one server whose users clients are shown but that this node does not show
/// itself, such as one cut off by a soft split (`msgbuf.rs`, "Holds"): 256 MiB.
pub const DEFAULT_MSG_HOLD_MAX_BYTES: u64 = crate::msgbuf::MSG_HOLD_BYTES as u64;
/// IRCu's server `pingfreq` (ircu2 `doc/example.conf`, class `Server`): a link that carries no byte for twice
/// this is closed with "Ping timeout", and a server this node has not heard for twice this is split off for the
/// clients (the `Netsplit` of a soft split, split-semantics.md "Soft split"). node.toml and gateway.toml:
/// `ping_freq_secs`.
pub const DEFAULT_PING_FREQ_MS: u64 = 90_000;
/// The smallest `ping_freq_secs` node.toml takes.
pub const MIN_PING_FREQ_MS: u64 = 10_000;
/// How long a shrunken visible set must stay stable before its leader emits a `Partition`.
pub const DEFAULT_PARTITION_SETTLE_MS: u64 = rules::PARTITION_SETTLE_MS;
/// How long the reachable servers must stay on the same set of branches before their leader merges them.
pub const DEFAULT_MERGE_SETTLE_MS: u64 = rules::PARTITION_SETTLE_MS;

/// Addendum B idle back-off: a node without activity for `DEFAULT_BEACON_IDLE_AFTER_MS` beacons every
/// `DEFAULT_BEACON_IDLE_INTERVAL_MS`; receivers stretch its reachability timeout by the same factor (4: 8 s), so a
/// split of a network that was quiet for 30 s is noticed within 8 s instead of 2 s. Any activity ends it.
pub const DEFAULT_BEACON_IDLE_INTERVAL_MS: u64 = 2_000;
pub const DEFAULT_BEACON_IDLE_AFTER_MS: u64 = 30_000;
/// Checkpoints (split-semantics.md): the branch leader emits a single-side `Merge` this long
/// after the branch last changed (10 min), or once the log and archive hold `DEFAULT_CHECKPOINT_MAX_EVENTS`
/// events, whichever comes first. A final checkpoint is a prune horizon, so memory stays bounded by the traffic of
/// one interval.
pub const DEFAULT_CHECKPOINT_INTERVAL_MS: u64 = 600_000;
pub const DEFAULT_CHECKPOINT_MAX_EVENTS: u64 = 50_000;
/// Hydra (hydra.md "Owner-uplink domain"): the lease runs this long past the majority confirmation. With
/// `lease::HYDRA_LEASE_MARGIN_MS` it must fit in `reachability_timeout_ms + partition_settle_ms` (3000 + 1000 <=
/// 2000 + 2000 at the defaults).
pub const DEFAULT_HYDRA_LEASE_MS: u64 = 3_000;
/// The P10 gateway (p10-border.md "Link gate"): a hub lease that came back must hold this long without a lapse before
/// the gateway links to P10 again, so a lease that keeps lapsing on a lagged or lossy path does not turn into a
/// relink, with its `SQUIT` and burst, each time it returns.
pub const DEFAULT_P10_LEASE_STABLE_MS: u64 = 15_000;

fn default_p10_lease_stable_ms() -> u64 {
    DEFAULT_P10_LEASE_STABLE_MS
}

fn default_beacon_idle_interval_ms() -> u64 {
    DEFAULT_BEACON_IDLE_INTERVAL_MS
}

fn default_beacon_idle_after_ms() -> u64 {
    DEFAULT_BEACON_IDLE_AFTER_MS
}

fn default_hydra_lease_ms() -> u64 {
    DEFAULT_HYDRA_LEASE_MS
}

fn default_checkpoint_interval_ms() -> u64 {
    DEFAULT_CHECKPOINT_INTERVAL_MS
}

fn default_checkpoint_max_events() -> u64 {
    DEFAULT_CHECKPOINT_MAX_EVENTS
}

fn default_max_snapshot_bytes() -> u64 {
    DEFAULT_MAX_SNAPSHOT_BYTES
}

fn default_msg_gap_timeout_ms() -> u64 {
    DEFAULT_MSG_GAP_TIMEOUT_MS
}

fn default_msg_dep_timeout_ms() -> u64 {
    DEFAULT_MSG_DEP_TIMEOUT_MS
}

fn default_msg_hold_max_bytes() -> u64 {
    DEFAULT_MSG_HOLD_MAX_BYTES
}

fn default_ping_freq_ms() -> u64 {
    DEFAULT_PING_FREQ_MS
}

fn default_partition_settle_ms() -> u64 {
    DEFAULT_PARTITION_SETTLE_MS
}

fn default_merge_settle_ms() -> u64 {
    DEFAULT_MERGE_SETTLE_MS
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConfig {
    pub server_name: String,
    pub server_id: ServerId,
    pub network: NetworkConfig,
    pub replay_buffer_max_events: u64,
    /// Default `DEFAULT_MAX_RULES_VERSION`; must be <= `core::rules::SUPPORTED_MAX_RULES`.
    pub max_rules_version: u16,
    pub ack_timeout_ms: u64,
    pub heartbeat_interval_ms: u64,
    pub reachability_timeout_ms: u64,
    /// node.toml: optional `gap_retry_ms`; defaults to `DEFAULT_GAP_RETRY_MS`.
    pub gap_retry_ms: u64,
    /// node.toml: optional `snapshot_timeout_ms`; defaults to `DEFAULT_SNAPSHOT_TIMEOUT_MS`.
    pub snapshot_timeout_ms: u64,
    /// node.toml: optional `join_grace_ms`; defaults to `DEFAULT_JOIN_GRACE_MS`.
    pub join_grace_ms: u64,
    /// Largest snapshot reassembled from a peer, in bytes; a larger one is rejected at its first
    /// chunk. node.toml: optional `max_snapshot_bytes`; defaults to `DEFAULT_MAX_SNAPSHOT_BYTES`, also when absent
    /// from serialized configs.
    #[serde(default = "default_max_snapshot_bytes")]
    pub max_snapshot_bytes: u64,
    /// Not in node.toml; defaults to `DEFAULT_MSG_GAP_TIMEOUT_MS`.
    #[serde(default = "default_msg_gap_timeout_ms")]
    pub msg_gap_timeout_ms: u64,
    /// Not in node.toml; defaults to `DEFAULT_MSG_DEP_TIMEOUT_MS`.
    #[serde(default = "default_msg_dep_timeout_ms")]
    pub msg_dep_timeout_ms: u64,
    /// Most bytes of client messages held per held server (`msgbuf.rs`, "Holds"); past it the oldest are dropped.
    /// node.toml: optional `msg_hold_max_bytes`; defaults to `DEFAULT_MSG_HOLD_MAX_BYTES`.
    #[serde(default = "default_msg_hold_max_bytes")]
    pub msg_hold_max_bytes: u64,
    /// IRCu's server `pingfreq` (see [`DEFAULT_PING_FREQ_MS`]): the link Ping timeout and the soft split's
    /// `Netsplit` come after twice this. node.toml and gateway.toml: optional `ping_freq_secs`.
    #[serde(default = "default_ping_freq_ms")]
    pub ping_freq_ms: u64,
    /// Test switch for the soft split's `Netsplit` (split-semantics.md, "Soft split"). `None`, the default: the
    /// stage 2 timer (a soft server this node has not heard for twice `ping_freq_ms`). `Some(d)`: every soft server
    /// once its `Partition` (by its stamp) is `d` ms old, heard or not (0: right after the `Partition`);
    /// `Some(u64::MAX)`: never. Not in node.toml.
    #[serde(default)]
    pub netsplit_delay_ms: Option<u64>,
    /// The ed25519 public key the network's first signed config must carry (pinned
    /// trust on first use). node.toml: optional `network_admin_key`. It becomes the genesis
    /// `State::admin_root`, so every node of a network must pin the same key (a node pinning
    /// another one computes a different state). `None`: no config ever applies, and this node
    /// refuses to propose one.
    #[serde(default)]
    pub admin_key: Option<[u8; 32]>,
    /// split-semantics.md §4 Node: a visible set smaller than the branch side must stay the same this long
    /// before its leader emits a `Partition`. node.toml and gateway.toml: optional `partition_settle_ms`; defaults to
    /// `DEFAULT_PARTITION_SETTLE_MS`.
    #[serde(default = "default_partition_settle_ms")]
    pub partition_settle_ms: u64,
    /// Reachable servers on two or more branches must stay that way this long before their leader merges
    /// them. Not in node.toml; defaults to `DEFAULT_MERGE_SETTLE_MS`.
    #[serde(default = "default_merge_settle_ms")]
    pub merge_settle_ms: u64,
    /// Addendum B: the beacon interval after `beacon_idle_after_ms` without activity; at or below
    /// `heartbeat_interval_ms` the back-off is off. Not in node.toml; defaults to `DEFAULT_BEACON_IDLE_INTERVAL_MS`.
    #[serde(default = "default_beacon_idle_interval_ms")]
    pub beacon_idle_interval_ms: u64,
    /// Not in node.toml; defaults to `DEFAULT_BEACON_IDLE_AFTER_MS`.
    #[serde(default = "default_beacon_idle_after_ms")]
    pub beacon_idle_after_ms: u64,
    /// The branch leader checkpoints this long after the branch last changed. Not in
    /// node.toml; defaults to `DEFAULT_CHECKPOINT_INTERVAL_MS`.
    #[serde(default = "default_checkpoint_interval_ms")]
    pub checkpoint_interval_ms: u64,
    /// ... or once its log and archive hold this many events. Not in node.toml; defaults to
    /// `DEFAULT_CHECKPOINT_MAX_EVENTS`.
    #[serde(default = "default_checkpoint_max_events")]
    pub checkpoint_max_events: u64,
    /// Hydra node lease and the P10 gateway's hub lease (`lease.rs`): see [`DEFAULT_HYDRA_LEASE_MS`]. node.toml and
    /// gateway.toml: optional `hydra_lease_ms`, bounded by [`hydra_lease_check`].
    #[serde(default = "default_hydra_lease_ms")]
    pub hydra_lease_ms: u64,
    /// The P10 gateway's link gate (`Node::p10_link_gate`): how long the hub lease must have held without a lapse
    /// before the gateway may link again. gateway.toml: optional `p10_lease_stable_secs`; defaults to
    /// [`DEFAULT_P10_LEASE_STABLE_MS`]. 0 turns the wait off.
    #[serde(default = "default_p10_lease_stable_ms")]
    pub p10_lease_stable_ms: u64,
    /// **Test-only override**, never set by node.toml: lets `max_rules_version` name the rules versions this build
    /// carries but does not release yet (up to `rules::UNRELEASED_MAX_RULES`). Node and sim tests use it to exercise
    /// rules activation. It also lets the node load snapshots of a network at those rules (`runnable_max_rules`): a restarted node
    /// behind a pruned horizon joins by snapshot, which `State::validate` would refuse above `SUPPORTED_MAX_RULES`.
    #[serde(default)]
    pub allow_unreleased_rules: bool,
    /// Keep every event this node created for the audit (`Node::audit`, the test-control `/audit` endpoint and the
    /// simulator's oracle). Off, the node keeps none: the log holds its own events like any other (security review
    /// H1, the audit grew by every created event for good). [`NodeConfig::with_defaults`] keeps them (tests and the
    /// simulator); `ircd` only in test-control builds. Not in node.toml.
    #[serde(default)]
    pub audit_own_events: bool,
}

impl NodeConfig {
    /// A config with every tunable at its default.
    pub fn with_defaults(
        server_name: &str,
        server_id: ServerId,
        network: NetworkConfig,
    ) -> NodeConfig {
        NodeConfig {
            server_name: server_name.to_string(),
            server_id,
            network,
            replay_buffer_max_events: DEFAULT_REPLAY_BUFFER_MAX_EVENTS,
            max_rules_version: DEFAULT_MAX_RULES_VERSION,
            ack_timeout_ms: DEFAULT_ACK_TIMEOUT_MS,
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
            reachability_timeout_ms: DEFAULT_REACHABILITY_TIMEOUT_MS,
            gap_retry_ms: DEFAULT_GAP_RETRY_MS,
            snapshot_timeout_ms: DEFAULT_SNAPSHOT_TIMEOUT_MS,
            join_grace_ms: DEFAULT_JOIN_GRACE_MS,
            max_snapshot_bytes: DEFAULT_MAX_SNAPSHOT_BYTES,
            msg_gap_timeout_ms: DEFAULT_MSG_GAP_TIMEOUT_MS,
            msg_dep_timeout_ms: DEFAULT_MSG_DEP_TIMEOUT_MS,
            msg_hold_max_bytes: DEFAULT_MSG_HOLD_MAX_BYTES,
            ping_freq_ms: DEFAULT_PING_FREQ_MS,
            netsplit_delay_ms: None,
            admin_key: None,
            partition_settle_ms: DEFAULT_PARTITION_SETTLE_MS,
            merge_settle_ms: DEFAULT_MERGE_SETTLE_MS,
            beacon_idle_interval_ms: DEFAULT_BEACON_IDLE_INTERVAL_MS,
            beacon_idle_after_ms: DEFAULT_BEACON_IDLE_AFTER_MS,
            checkpoint_interval_ms: DEFAULT_CHECKPOINT_INTERVAL_MS,
            checkpoint_max_events: DEFAULT_CHECKPOINT_MAX_EVENTS,
            hydra_lease_ms: DEFAULT_HYDRA_LEASE_MS,
            p10_lease_stable_ms: DEFAULT_P10_LEASE_STABLE_MS,
            allow_unreleased_rules: false,
            audit_own_events: true,
        }
    }

    /// The highest rules version this node may run: `rules::SUPPORTED_MAX_RULES`, or `rules::UNRELEASED_MAX_RULES`
    /// under the test-only `allow_unreleased_rules`. The bound of `max_rules_version`, and of the rules version of a
    /// snapshot base the node loads (`State::validate_up_to`).
    pub fn runnable_max_rules(&self) -> u16 {
        if self.allow_unreleased_rules {
            rules::UNRELEASED_MAX_RULES
        } else {
            rules::SUPPORTED_MAX_RULES
        }
    }

    /// Self is a member; ids unique; links name members; no self-links.
    ///
    /// Also checks: `max_rules_version` in `1..=SUPPORTED_MAX_RULES` (`..=UNRELEASED_MAX_RULES` with the test-only
    /// `allow_unreleased_rules`), casemapping `rfc1459`, member names unique, not IP literals and DNS host names
    /// (`netconfig::host_name_ok`) whose client-visible names (`netconfig::client_server_name`) are host names too and
    /// unique (ASCII case-insensitive), at least one pin per member and at most `netconfig::MAX_PINS` distinct pins
    /// of 64 lowercase hex digits in each of `cert_sha256` and `key_sha256`, a member `address` given is `host:port`, a `client_address` given is
    /// `netconfig::client_address_ok`, and the Hydra lease bounds
    /// ([`hydra_lease_check`]).
    pub fn validate(&self) -> Result<(), ConfigError> {
        let max = self.runnable_max_rules();
        if self.max_rules_version < rules::INITIAL_RULES || self.max_rules_version > max {
            return Err(invalid(
                "max_rules_version",
                format!(
                    "{} not in {}..={max}",
                    self.max_rules_version,
                    rules::INITIAL_RULES,
                ),
            ));
        }
        hydra_lease_check(self)?;
        ping_freq_check(self)?;
        let net = &self.network;
        if net.casemapping != "rfc1459" {
            return Err(invalid(
                "network.casemapping",
                format!("unsupported casemapping {:?}", net.casemapping),
            ));
        }
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        let mut client_names = BTreeSet::new();
        for m in &net.members {
            if !ids.insert(m.id) {
                return Err(invalid(
                    "member.id",
                    format!("duplicate member id {}", m.id.0),
                ));
            }
            // TLS identifies a member by its name as a SAN DNS name; an IP literal is not one.
            if m.name.parse::<core::net::IpAddr>().is_ok() {
                return Err(invalid(
                    "member.name",
                    format!("member name {:?} is an IP address literal", m.name),
                ));
            }
            if !names.insert(m.name.as_str()) {
                return Err(invalid(
                    "member.name",
                    format!("duplicate member name {:?}", m.name),
                ));
            }
            if !ircu3_core::netconfig::host_name_ok(&m.name) {
                return Err(invalid(
                    "member.name",
                    format!(
                        "member name {:?} is not a DNS host name: at most {} bytes of dot-separated labels of \
                         letters, digits and '-' (a full name such as Oslo.NO.EU.UnderNet.org, or a short one \
                         such as hub1)",
                        m.name,
                        ircu3_core::netconfig::HOSTLEN
                    ),
                ));
            }
            let client_name = ircu3_core::netconfig::client_server_name(&m.name, &net.name);
            if !ircu3_core::netconfig::host_name_ok(&client_name) {
                return Err(invalid(
                    "member.name",
                    format!(
                        "member {:?}: server name {client_name:?} is not a DNS host name of at most {} bytes",
                        m.name,
                        ircu3_core::netconfig::HOSTLEN
                    ),
                ));
            }
            if !client_names.insert(client_name.to_ascii_lowercase()) {
                return Err(invalid(
                    "member.name",
                    format!(
                        "member {:?}: server name {client_name:?} is another member's",
                        m.name
                    ),
                ));
            }
            pins_check(m)?;
            if let Some(a) = &m.address
                && !ircu3_core::netconfig::address_ok(a)
            {
                return Err(invalid(
                    "member.address",
                    format!("member {:?}: {a:?} is not host:port", m.name),
                ));
            }
            if let Some(a) = &m.client_address
                && !ircu3_core::netconfig::client_address_ok(a)
            {
                return Err(invalid(
                    "member.client_address",
                    format!("member {:?}: {a:?} is not host:port", m.name),
                ));
            }
        }
        match net.member_by_name(&self.server_name) {
            None => {
                return Err(invalid(
                    "server_name",
                    format!("{:?} is not a network member", self.server_name),
                ));
            }
            Some(m) if m.id != self.server_id => {
                return Err(invalid(
                    "server_id",
                    format!(
                        "{} does not match member {:?} (id {})",
                        self.server_id.0, m.name, m.id.0
                    ),
                ));
            }
            Some(_) => {}
        }
        for l in &net.links {
            for (field, end) in [("link.a", &l.a), ("link.b", &l.b)] {
                if net.member_by_name(end).is_none() {
                    return Err(invalid(field, format!("{end:?} is not a network member")));
                }
            }
            if l.a == l.b {
                return Err(invalid("link", format!("self-link on {:?}", l.a)));
            }
        }
        Ok(())
    }
}

/// The Hydra lease bounds (hydra.md "Owner-uplink domain", `lease.rs`):
/// - safety: `0 < hydra_lease_ms` and `hydra_lease_ms + HYDRA_LEASE_MARGIN_MS <= reachability_timeout_ms +
///   partition_settle_ms`, so the lease ends `margin` before any `Partition` without this server can be emitted. The
///   idle stretch `k` adds `(k - 1) * reachability_timeout_ms` to both sides (`lease.rs`), so this one check covers it;
/// - liveness: confirmations must come faster than the lease runs out, or it would lapse between them. A hub echoes
///   each beacon of a member at the other end of a link as soon as it accepts it (`Frame::Echo`), so a confirmation
///   follows each own beacon one round trip later, whatever interval the hub beacons at. The lease of a beacon sent
///   at the heartbeat lasts `hydra_lease_ms` from its send time, of an idle one `hydra_lease_ms + (k - 1) *
///   reachability_timeout_ms` (`k = ceil(idle / heartbeat)`, `lease.rs`), and the next beacon follows one interval
///   later: `heartbeat < hydra_lease_ms` and `idle < hydra_lease_ms + (k - 1) * reachability_timeout_ms`. What is
///   left over is the round trip the lease tolerates (2.5 s at the defaults while active). The safety bound above
///   does not depend on when an echo arrives, only on what it proves (`lease.rs`).
pub fn hydra_lease_check(c: &NodeConfig) -> Result<(), ConfigError> {
    let margin = crate::lease::HYDRA_LEASE_MARGIN_MS;
    if c.hydra_lease_ms == 0
        || c.hydra_lease_ms.saturating_add(margin)
            > c.reachability_timeout_ms
                .saturating_add(c.partition_settle_ms)
    {
        return Err(invalid(
            "hydra_lease_ms",
            format!(
                "{} + margin {margin} must be positive and at most reachability_timeout_ms {} + \
                 partition_settle_ms {}",
                c.hydra_lease_ms, c.reachability_timeout_ms, c.partition_settle_ms
            ),
        ));
    }
    let hb = c.heartbeat_interval_ms;
    let idle = c.beacon_idle_interval_ms.max(hb);
    let k = crate::mesh::stretch(idle, hb);
    let stretched = c
        .hydra_lease_ms
        .saturating_add((k - 1).saturating_mul(c.reachability_timeout_ms));
    if hb >= c.hydra_lease_ms {
        return Err(invalid(
            "heartbeat_interval_ms",
            format!(
                "the hydra lease ({} ms) would lapse between confirmations: the heartbeat {hb} must stay below it",
                c.hydra_lease_ms
            ),
        ));
    }
    if idle >= stretched {
        return Err(invalid(
            "beacon_idle_interval_ms",
            format!(
                "the hydra lease ({} ms) would lapse between confirmations: the idle interval {idle} must stay \
                 below it plus {} ms of idle stretch",
                c.hydra_lease_ms,
                stretched - c.hydra_lease_ms
            ),
        ));
    }
    Ok(())
}

/// The stage 2 bound (split-semantics.md, "Soft split"): twice `ping_freq_ms` must exceed the reachability timeout
/// plus the partition and merge settle times, so a server is never split off for the clients before the mesh had
/// time to notice it was gone and to take it back.
pub fn ping_freq_check(c: &NodeConfig) -> Result<(), ConfigError> {
    let stage1 = c
        .reachability_timeout_ms
        .saturating_add(c.partition_settle_ms)
        .saturating_add(c.merge_settle_ms);
    if c.ping_freq_ms.saturating_mul(2) <= stage1 {
        return Err(invalid(
            "ping_freq_secs",
            format!(
                "twice ping_freq ({} ms) must exceed reachability_timeout_ms {} + partition_settle_ms {} + \
                 merge_settle_ms {}",
                c.ping_freq_ms.saturating_mul(2),
                c.reachability_timeout_ms,
                c.partition_settle_ms,
                c.merge_settle_ms
            ),
        ));
    }
    Ok(())
}

fn invalid(field: &str, reason: String) -> ConfigError {
    ConfigError::Invalid {
        field: field.to_string(),
        reason,
    }
}

/// A member's pins: at least one in all; in each of `cert_sha256` and `key_sha256` at most `MAX_PINS`, each 64
/// lowercase hex digits, none twice.
fn pins_check(m: &Member) -> Result<(), ConfigError> {
    use ircu3_core::netconfig::{MAX_PINS, pin_ok};
    for (field, pins) in [
        ("member.cert_sha256", &m.cert_sha256),
        ("member.key_sha256", &m.key_sha256),
    ] {
        let bad = |reason: String| invalid(field, format!("member {:?}: {reason}", m.name));
        if pins.len() > MAX_PINS {
            return Err(bad(format!("{} pins, at most {MAX_PINS}", pins.len())));
        }
        if let Some(p) = pins.iter().find(|p| !pin_ok(p)) {
            return Err(bad(format!("{p:?}: expected 64 lowercase hex digits")));
        }
        if pins.iter().collect::<BTreeSet<_>>().len() != pins.len() {
            return Err(bad("a pin is listed twice".into()));
        }
    }
    if m.cert_sha256.is_empty() && m.key_sha256.is_empty() {
        return Err(invalid(
            "member.cert_sha256",
            format!(
                "member {:?}: no pin; give cert_sha256 (the certificate's SHA-256) or key_sha256 (its public key's), \
                 as `ircd pin <cert.pem>` prints them",
                m.name
            ),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConfig {
    pub name: String,
    /// "rfc1459" only.
    pub casemapping: String,
    pub members: Vec<Member>,
    pub links: Vec<LinkSpec>,
}

impl NetworkConfig {
    pub fn member_by_id(&self, id: ServerId) -> Option<&Member> {
        self.members.iter().find(|m| m.id == id)
    }

    pub fn member_by_name(&self, name: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.name == name)
    }

    /// The server name clients see for server `id` ([`ircu3_core::netconfig::client_server_name`]): a dotted member
    /// name itself, `<member>.<network>` for a short one, `<id>.<network>` for a server that is no member.
    pub fn client_name_of(&self, id: ServerId) -> String {
        match self.member_by_id(id) {
            Some(m) => ircu3_core::netconfig::client_server_name(&m.name, &self.name),
            None => format!("{}.{}", id.0, self.name),
        }
    }

    pub fn member_ids(&self) -> BTreeSet<ServerId> {
        self.members.iter().map(|m| m.id).collect()
    }

    /// Every member's effective vote weight (`Member::votes`), ascending `ServerId`.
    pub fn votes(&self) -> BTreeMap<ServerId, u16> {
        self.members.iter().map(|m| (m.id, m.votes())).collect()
    }

    /// Sum of every member's vote weight.
    pub fn total_votes(&self) -> u32 {
        self.members.iter().map(|m| u32::from(m.votes())).sum()
    }

    /// The service members (`Role::Service`).
    pub fn service_ids(&self) -> BTreeSet<ServerId> {
        self.members
            .iter()
            .filter(|m| m.role == Role::Service)
            .map(|m| m.id)
            .collect()
    }

    /// The members that count for rules activation: every member but the service members.
    pub fn activation_ids(&self) -> BTreeSet<ServerId> {
        self.members
            .iter()
            .filter(|m| m.role != Role::Service)
            .map(|m| m.id)
            .collect()
    }

    pub fn hub_ids(&self) -> BTreeSet<ServerId> {
        self.members
            .iter()
            .filter(|m| m.role == Role::Hub)
            .map(|m| m.id)
            .collect()
    }

    /// Members linked to `id` (either link direction). Links naming non-members are skipped.
    pub fn neighbours(&self, id: ServerId) -> BTreeSet<ServerId> {
        let id_of = |name: &str| self.member_by_name(name).map(|m| m.id);
        self.links
            .iter()
            .filter_map(|l| match (id_of(&l.a), id_of(&l.b)) {
                (Some(a), Some(b)) if a == id && b != id => Some(b),
                (Some(a), Some(b)) if b == id && a != id => Some(a),
                _ => None,
            })
            .collect()
    }

    /// Where `me` dials its `peers` (node.toml `[[peer]]`, IRCu's `Connect` blocks): one [`DialTarget`] per peer
    /// that is a member and a link neighbour of `me` in this network, at the member's own address when the network
    /// gives one, else at the peer's. A peer that is not (yet) a member, not a link neighbour (the other end would
    /// refuse the link), `me` itself, or has no address anywhere is skipped with a warning, as is a peer listed
    /// again; a peer whose address differs from the member's is dialled at the member's, with a warning. Targets in
    /// `peers` order.
    pub fn dial_plan(&self, me: ServerId, peers: &[Peer]) -> DialPlan {
        let mut plan = DialPlan::default();
        let neighbours = self.neighbours(me);
        let mut seen = BTreeSet::new();
        for p in peers {
            if !seen.insert(p.name.as_str()) {
                plan.warnings.push(format!(
                    "peer {:?} is listed twice; dialling it once",
                    p.name
                ));
                continue;
            }
            let Some(m) = self.member_by_name(&p.name) else {
                plan.warnings.push(format!(
                    "peer {:?} is not a network member; not dialled until a network config lists it",
                    p.name
                ));
                continue;
            };
            if m.id == me {
                plan.warnings
                    .push(format!("peer {:?} is this server; not dialled", p.name));
                continue;
            }
            if !neighbours.contains(&m.id) {
                plan.warnings.push(format!(
                    "peer {:?} is not a link neighbour in the network config; not dialled until a config links it",
                    p.name
                ));
                continue;
            }
            let address = match (&m.address, &p.address) {
                (Some(signed), Some(own)) => {
                    if signed != own {
                        plan.warnings.push(format!(
                            "peer {:?}: the network config's address {signed:?} wins over [[peer]] address {own:?}",
                            p.name
                        ));
                    }
                    signed.clone()
                }
                (Some(a), None) | (None, Some(a)) => a.clone(),
                (None, None) => {
                    plan.warnings.push(format!(
                        "peer {:?} has no address: neither the network config nor [[peer]] gives one; not dialled",
                        p.name
                    ));
                    continue;
                }
            };
            plan.targets.push(DialTarget {
                member: m.clone(),
                address,
            });
        }
        plan
    }

    /// The signable core form: members sorted by id with their effective votes. Every optional feature is
    /// off (`NetFeatures::default()`): features exist only in signed configs, whose author sets them.
    pub fn to_net_config(&self, version: u64, admin_key: [u8; 32]) -> NetConfig {
        let mut members: Vec<NetMember> = self
            .members
            .iter()
            .map(|m| NetMember {
                id: m.id,
                name: m.name.clone(),
                role: match m.role {
                    Role::Hub => NetRole::Hub,
                    Role::Leaf => NetRole::Leaf,
                    Role::Service => NetRole::Service,
                    Role::Gateway => NetRole::Gateway,
                },
                votes: m.votes(),
                address: m.address.clone(),
                cert_sha256: m.cert_sha256.clone(),
                key_sha256: m.key_sha256.clone(),
                client_address: m.client_address.clone(),
            })
            .collect();
        members.sort_by_key(|m| m.id);
        NetConfig {
            version,
            name: self.name.clone(),
            admin_key,
            members,
            links: self
                .links
                .iter()
                .map(|l| NetLink {
                    a: l.a.clone(),
                    b: l.b.clone(),
                })
                .collect(),
            features: NetFeatures::default(),
            limits: Default::default(),
            quorum: Default::default(),
            settings: Default::default(),
            nick_jupes: Vec::new(),
            oper_classes: ircu3_core::oper::default_oper_classes(),
            p10: None,
            registration_checks: Vec::new(),
            sline: None,
            services: Vec::new(),
        }
    }
}

impl From<&NetConfig> for NetworkConfig {
    /// Casemapping `rfc1459`; a member's `votes` is `None` when it equals its role default.
    fn from(c: &NetConfig) -> NetworkConfig {
        NetworkConfig {
            name: c.name.clone(),
            casemapping: "rfc1459".into(),
            members: c
                .members
                .iter()
                .map(|m| {
                    let role = match m.role {
                        NetRole::Hub => Role::Hub,
                        NetRole::Leaf => Role::Leaf,
                        NetRole::Service => Role::Service,
                        NetRole::Gateway => Role::Gateway,
                    };
                    let mut member = Member {
                        name: m.name.clone(),
                        id: m.id,
                        role,
                        address: m.address.clone(),
                        cert_sha256: m.cert_sha256.clone(),
                        key_sha256: m.key_sha256.clone(),
                        votes: None,
                        client_address: m.client_address.clone(),
                    };
                    if member.votes() != m.votes {
                        member.votes = Some(m.votes);
                    }
                    member
                })
                .collect(),
            links: c
                .links
                .iter()
                .map(|l| LinkSpec {
                    a: l.a.clone(),
                    b: l.b.clone(),
                })
                .collect(),
        }
    }
}

/// One `[[peer]]` of `node.toml`: a member this server dials (IRCu's `Connect` block), by member name. Dial
/// addresses are per node, not network-wide: a leaf lists only its hubs, and only it learns their addresses.
/// `address` (`host:port`, resolved when dialled, so a DNS name may change) is used when the network config gives
/// the member no address of its own ([`NetworkConfig::dial_plan`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    pub name: String,
    #[serde(default)]
    pub address: Option<String>,
}

/// One member to dial and the address to dial it at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialTarget {
    pub member: Member,
    pub address: String,
}

/// [`NetworkConfig::dial_plan`]: the peers to dial and why the others are not.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DialPlan {
    pub targets: Vec<DialTarget>,
    pub warnings: Vec<String>,
}

/// The `[[peer]]` list of the dial rule of earlier builds, which test networks keep: `me` dials each link neighbour
/// with a higher `ServerId`, at the network config's address (`address: None`). Ascending id order; none if `me` is
/// not a member.
pub fn lower_id_peers(me: ServerId, net: &NetworkConfig) -> Vec<Peer> {
    if net.member_by_id(me).is_none() {
        return Vec::new();
    }
    net.neighbours(me)
        .into_iter()
        .filter(|&peer| peer > me)
        .filter_map(|peer| net.member_by_id(peer))
        .map(|m| Peer {
            name: m.name.clone(),
            address: None,
        })
        .collect()
}

/// Checks `peers` against the start-up network `net` of server `me`: no peer twice, not `me`, a `[[peer]] address`
/// is `host:port` ([`ircu3_core::netconfig::address_ok`]), and a peer that is a member of `net` has an address
/// there or in its `[[peer]]`. A peer that is not a member is fine (it is dialled once a config lists it). Errors
/// name the field `peer` or `peer.address`.
pub fn validate_peers(me: &str, net: &NetworkConfig, peers: &[Peer]) -> Result<(), ConfigError> {
    let mut seen = BTreeSet::new();
    for p in peers {
        if !seen.insert(p.name.as_str()) {
            return Err(invalid("peer", format!("{:?} is listed twice", p.name)));
        }
        if p.name == me {
            return Err(invalid(
                "peer",
                format!("{:?} is this server; a server does not dial itself", p.name),
            ));
        }
        if let Some(a) = &p.address
            && !ircu3_core::netconfig::address_ok(a)
        {
            return Err(invalid(
                "peer.address",
                format!("peer {:?}: {a:?} is not host:port", p.name),
            ));
        }
        if let Some(m) = net.member_by_name(&p.name)
            && m.address.is_none()
            && p.address.is_none()
        {
            return Err(invalid(
                "peer.address",
                format!(
                    "peer {:?} has no address: the network config gives its member none, so its [[peer]] needs \
                     address = \"host:port\"",
                    p.name
                ),
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub name: String,
    pub id: ServerId,
    pub role: Role,
    /// Mesh address peers dial (`NetMember::address`); `None`: each dialling node names it in its `[[peer]]`.
    /// Optional `address` key in network.toml.
    #[serde(default)]
    pub address: Option<String>,
    /// Certificate pins (`NetMember::cert_sha256`): SHA-256s of certificates (DER) the member may present. The
    /// `cert_sha256` key in network.toml: one string or a list; optional when `key_sha256` is given.
    #[serde(default, deserialize_with = "ircu3_core::netconfig::deserialize_pins")]
    pub cert_sha256: Vec<String>,
    /// Key pins (`NetMember::key_sha256`): SHA-256s of public keys (SubjectPublicKeyInfo DER) the member may present.
    /// The `key_sha256` key in network.toml: one string or a list; optional when `cert_sha256` is given.
    #[serde(default, deserialize_with = "ircu3_core::netconfig::deserialize_pins")]
    pub key_sha256: Vec<String>,
    /// Majority vote weight; `None` = the role default (see
    /// [`Member::votes`]). Optional `votes` key in network.toml. Kept optional so a config only
    /// carries the weight when it differs from the default, and so configs serialized before the
    /// field existed still load.
    #[serde(default)]
    pub votes: Option<u16>,
    /// Public client address (`host:port`, a client TLS port) suggested to Hydra clients in `HYDRA SERVERS`
    /// (`NetMember::client_address`); distinct from the mesh `address`. Optional `client_address` key in network.toml.
    #[serde(default)]
    pub client_address: Option<String>,
}

impl Member {
    /// Effective vote weight: the configured `votes`, else 1 for a hub and 0 for any other role.
    pub fn votes(&self) -> u16 {
        self.votes.unwrap_or(match self.role {
            Role::Hub => 1,
            Role::Leaf | Role::Service | Role::Gateway => 0,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Hub,
    Leaf,
    /// A service member (service-members.md): zero votes, never counted for rules activation, never a P10 border, no
    /// client listeners.
    Service,
    /// A gateway member (p10-border.md): zero votes, the host of the P10 link (`p10.gateway`); counts for rules
    /// activation like a leaf.
    Gateway,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkSpec {
    pub a: String,
    pub b: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("invalid config field {field}: {reason}")]
    Invalid { field: String, reason: String },
}

#[cfg(test)]
mod tests {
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
                cert_sha256: vec!["0".repeat(64)],
                key_sha256: Vec::new(),
                votes: None,
                client_address: None,
            }],
            links: vec![],
        }
    }

    fn member(name: &str, id: u32, role: Role) -> Member {
        Member {
            name: name.into(),
            id: ServerId(id),
            role,
            address: Some(format!("{name}:7000")),
            cert_sha256: vec!["ab".repeat(32)],
            key_sha256: Vec::new(),
            votes: None,
            client_address: None,
        }
    }

    fn link(a: &str, b: &str) -> LinkSpec {
        LinkSpec {
            a: a.into(),
            b: b.into(),
        }
    }

    /// hub1, hub2, hub3 fully meshed; leaf1 (101) on hub1 and hub2.
    fn mesh() -> NetworkConfig {
        NetworkConfig {
            name: "testnet".into(),
            casemapping: "rfc1459".into(),
            members: vec![
                member("hub1", 1, Role::Hub),
                member("hub2", 2, Role::Hub),
                member("hub3", 3, Role::Hub),
                member("leaf1", 101, Role::Leaf),
            ],
            links: vec![
                link("hub1", "hub2"),
                link("hub1", "hub3"),
                link("hub2", "hub3"),
                link("leaf1", "hub1"),
                link("hub2", "leaf1"),
            ],
        }
    }

    fn cfg(net: NetworkConfig) -> NodeConfig {
        NodeConfig::with_defaults("hub1", ServerId(1), net)
    }

    fn invalid_field(c: &NodeConfig) -> String {
        match c.validate() {
            Err(ConfigError::Invalid { field, .. }) => field,
            Ok(()) => panic!("config accepted"),
        }
    }

    #[test]
    fn member_votes_default_by_role_and_override() {
        let mut net = mesh();
        assert_eq!(
            net.votes(),
            BTreeMap::from([
                (ServerId(1), 1),
                (ServerId(2), 1),
                (ServerId(3), 1),
                (ServerId(101), 0),
            ])
        );
        assert_eq!(net.total_votes(), 3);
        net.members[0].votes = Some(3);
        net.members[3].votes = Some(2);
        assert_eq!(net.members[0].votes(), 3);
        assert_eq!(net.members[3].votes(), 2);
        assert_eq!(net.total_votes(), 3 + 1 + 1 + 2);
    }

    #[test]
    fn member_votes_absent_in_json_is_default() {
        let mut v = serde_json::to_value(member("leaf1", 101, Role::Leaf)).expect("json");
        v.as_object_mut().expect("object").remove("votes");
        let m: Member = serde_json::from_value(v).expect("parse");
        assert_eq!((m.votes, m.votes()), (None, 0));
    }

    #[test]
    fn validate_accepts_good_config() {
        assert_eq!(cfg(mesh()).validate(), Ok(()));
        assert_eq!(cfg(network()).validate(), Ok(()));
    }

    #[test]
    fn validate_rejects_self_not_member() {
        let c = NodeConfig::with_defaults("hub9", ServerId(9), mesh());
        assert_eq!(invalid_field(&c), "server_name");
        // Name exists but with another id.
        let c = NodeConfig::with_defaults("hub1", ServerId(2), mesh());
        assert_eq!(invalid_field(&c), "server_id");
    }

    #[test]
    fn validate_rejects_duplicate_ids() {
        let mut net = mesh();
        net.members[2].id = ServerId(2);
        let c = cfg(net);
        assert_eq!(invalid_field(&c), "member.id");
        let err = c.validate().expect_err("duplicate id").to_string();
        assert!(err.contains("duplicate") && err.contains('2'), "{err}");
    }

    #[test]
    fn validate_rejects_duplicate_names() {
        let mut net = mesh();
        net.members[2].name = "hub2".into();
        net.links.retain(|l| l.a != "hub3" && l.b != "hub3");
        assert_eq!(invalid_field(&cfg(net)), "member.name");
    }

    #[test]
    fn validate_rejects_ip_literal_names() {
        // Names are matched against the certificate's SAN as DNS names; an IP literal never is one.
        for ip in ["10.0.0.3", "::1", "2001:db8::3"] {
            let mut net = mesh();
            net.members[2].name = ip.into();
            net.links.retain(|l| l.a != "hub3" && l.b != "hub3");
            let c = cfg(net);
            assert_eq!(invalid_field(&c), "member.name", "{ip}");
            let err = c.validate().expect_err("ip").to_string();
            assert!(err.contains(ip), "{err}");
        }
        // Nor a numeric last label (RFC 1123: the top-level label is alphabetic), which reads as one.
        let mut net = mesh();
        net.members[2].name = "hub3.10".into();
        net.links.retain(|l| l.a != "hub3" && l.b != "hub3");
        assert_eq!(invalid_field(&cfg(net)), "member.name");
    }

    #[test]
    fn validate_accepts_full_dns_member_names() {
        let mut net = mesh();
        for l in &mut net.links {
            for end in [&mut l.a, &mut l.b] {
                if end == "hub3" {
                    *end = "Oslo.NO.EU.UnderNet.org".into();
                }
            }
        }
        net.members[2].name = "Oslo.NO.EU.UnderNet.org".into();
        assert_eq!(cfg(net.clone()).validate(), Ok(()));
        assert_eq!(net.client_name_of(ServerId(3)), "Oslo.NO.EU.UnderNet.org");
        assert_eq!(net.client_name_of(ServerId(1)), "hub1.testnet");
        assert_eq!(net.client_name_of(ServerId(99)), "99.testnet");
        let me = NodeConfig::with_defaults("Oslo.NO.EU.UnderNet.org", ServerId(3), net);
        assert_eq!(me.validate(), Ok(()));
    }

    #[test]
    fn validate_rejects_member_names_that_are_no_dns_names() {
        let long = format!("{}.org", "a".repeat(60));
        for bad in [
            "hub_3",
            "hub 3",
            "-hub3",
            "hub3.",
            "a..b",
            "hub3*",
            long.as_str(),
        ] {
            let mut net = mesh();
            net.members[2].name = bad.into();
            net.links.retain(|l| l.a != "hub3" && l.b != "hub3");
            let c = cfg(net);
            assert_eq!(invalid_field(&c), "member.name", "{bad}");
            let err = c.validate().expect_err("bad").to_string();
            assert!(err.contains("not a DNS host name"), "{err}");
        }
        // A short name's `<member>.<network>` must fit IRCu's 63 bytes too.
        let mut net = mesh();
        net.name = "n".repeat(60);
        let err = cfg(net).validate().expect_err("long").to_string();
        assert!(err.contains("server name"), "{err}");
        // `hub1` is `hub1.testnet` to clients; no other member may be called that, in any case.
        let mut net = mesh();
        net.members[2].name = "HUB1.testnet".into();
        net.links.retain(|l| l.a != "hub3" && l.b != "hub3");
        let err = cfg(net).validate().expect_err("clash").to_string();
        assert!(err.contains("another member's"), "{err}");
    }

    #[test]
    fn validate_rejects_unknown_link_endpoint() {
        let mut net = mesh();
        net.links.push(link("hub1", "hub9"));
        let c = cfg(net);
        assert_eq!(invalid_field(&c), "link.b");
        assert!(
            c.validate()
                .expect_err("unknown")
                .to_string()
                .contains("hub9")
        );
        let mut net = mesh();
        net.links.push(link("nope", "hub1"));
        assert_eq!(invalid_field(&cfg(net)), "link.a");
    }

    #[test]
    fn validate_rejects_self_link() {
        let mut net = mesh();
        net.links.push(link("hub3", "hub3"));
        assert_eq!(invalid_field(&cfg(net)), "link");
    }

    #[test]
    fn validate_checks_optional_member_address() {
        let mut net = mesh();
        net.members[1].address = None;
        assert_eq!(cfg(net.clone()).validate(), Ok(()));
        net.members[1].address = Some("hub2".into());
        assert_eq!(invalid_field(&cfg(net)), "member.address");
    }

    #[test]
    fn validate_checks_optional_member_client_address() {
        let mut net = mesh();
        net.members[1].client_address = Some("irc2.example.net:6697".into());
        assert_eq!(cfg(net.clone()).validate(), Ok(()));
        let signed = cfg(net.clone()).network.to_net_config(1, [0; 32]);
        assert_eq!(
            signed
                .member(net.members[1].id)
                .and_then(|m| m.client_address.as_deref()),
            Some("irc2.example.net:6697")
        );
        assert_eq!(
            NetworkConfig::from(&signed).members[1].client_address,
            net.members[1].client_address
        );
        net.members[1].client_address = Some(":6697".into());
        assert_eq!(invalid_field(&cfg(net)), "member.client_address");
    }

    #[test]
    fn validate_rejects_bad_fingerprint() {
        for bad in [
            String::new(),
            "ab".repeat(31),
            "ab".repeat(33),
            "AB".repeat(32),
            format!("{}zz", "ab".repeat(31)),
        ] {
            let mut net = mesh();
            net.members[1].cert_sha256 = vec![bad.clone()];
            assert_eq!(invalid_field(&cfg(net)), "member.cert_sha256", "{bad:?}");
            let mut net = mesh();
            net.members[1].key_sha256 = vec![bad.clone()];
            assert_eq!(invalid_field(&cfg(net)), "member.key_sha256", "{bad:?}");
        }
    }

    /// Either kind of pin alone, or both, up to `MAX_PINS` of each; none at all, too many or one twice is refused.
    #[test]
    fn validate_bounds_pin_lists() {
        use ircu3_core::netconfig::MAX_PINS;
        let pins = |n: usize| -> Vec<String> { (0..n).map(|i| format!("{i:0>64}")).collect() };
        let with = |certs: usize, keys: usize| {
            let mut net = mesh();
            net.members[1].cert_sha256 = pins(certs);
            net.members[1].key_sha256 = pins(keys);
            cfg(net)
        };
        for (certs, keys) in [(1, 0), (0, 1), (2, 2), (MAX_PINS, MAX_PINS)] {
            with(certs, keys).validate().expect("within bounds");
        }
        assert_eq!(invalid_field(&with(0, 0)), "member.cert_sha256");
        assert_eq!(invalid_field(&with(MAX_PINS + 1, 0)), "member.cert_sha256");
        assert_eq!(invalid_field(&with(0, MAX_PINS + 1)), "member.key_sha256");
        let mut net = mesh();
        net.members[1].key_sha256 = vec!["ab".repeat(32), "ab".repeat(32)];
        assert_eq!(invalid_field(&cfg(net)), "member.key_sha256");
    }

    #[test]
    fn validate_rejects_bad_casemapping() {
        let mut net = mesh();
        net.casemapping = "ascii".into();
        assert_eq!(invalid_field(&cfg(net)), "network.casemapping");
    }

    #[test]
    fn validate_rejects_unsupported_rules_version() {
        let mut c = cfg(mesh());
        c.max_rules_version = rules::SUPPORTED_MAX_RULES + 1;
        assert_eq!(invalid_field(&c), "max_rules_version");
        c.max_rules_version = 0;
        assert_eq!(invalid_field(&c), "max_rules_version");
    }

    /// The released rules versions are named without the test-only override, and the highest is the default. A
    /// version past the released ones is advertisable only under the override and only up to
    /// `UNRELEASED_MAX_RULES` (with no unreleased version in the build, not at all).
    #[test]
    fn released_and_unreleased_rules() {
        let mut c = cfg(mesh());
        assert_eq!(c.max_rules_version, rules::SUPPORTED_MAX_RULES);
        assert_eq!(c.runnable_max_rules(), rules::SUPPORTED_MAX_RULES);
        for v in rules::INITIAL_RULES..=rules::SUPPORTED_MAX_RULES {
            c.max_rules_version = v;
            assert_eq!(c.validate(), Ok(()), "rules v{v}");
        }
        c.max_rules_version = rules::SUPPORTED_MAX_RULES + 1;
        assert_eq!(invalid_field(&c), "max_rules_version");
        c.allow_unreleased_rules = true;
        assert_eq!(c.runnable_max_rules(), rules::UNRELEASED_MAX_RULES);
        assert_eq!(
            c.validate().is_ok(),
            rules::SUPPORTED_MAX_RULES < rules::UNRELEASED_MAX_RULES,
            "the next version under the override, if the build has one"
        );
        c.max_rules_version = rules::UNRELEASED_MAX_RULES;
        assert_eq!(c.validate(), Ok(()), "up to the unreleased maximum");
        c.max_rules_version = rules::UNRELEASED_MAX_RULES + 1;
        assert_eq!(invalid_field(&c), "max_rules_version");
    }

    #[test]
    fn hydra_lease_must_end_before_a_partition_can() {
        let c = cfg(mesh());
        assert_eq!(c.hydra_lease_ms, DEFAULT_HYDRA_LEASE_MS);
        // 3000 + 1000 <= 2000 + 2000 at the defaults: exactly on the bound.
        assert_eq!(c.validate(), Ok(()));
        let mut c = cfg(mesh());
        c.hydra_lease_ms += 1;
        assert_eq!(invalid_field(&c), "hydra_lease_ms");
        let mut c = cfg(mesh());
        c.reachability_timeout_ms -= 1;
        assert_eq!(invalid_field(&c), "hydra_lease_ms");
        let mut c = cfg(mesh());
        c.partition_settle_ms = 500;
        assert_eq!(invalid_field(&c), "hydra_lease_ms");
        let mut c = cfg(mesh());
        c.hydra_lease_ms = 0;
        assert_eq!(invalid_field(&c), "hydra_lease_ms");
    }

    /// The lease must outlast the gap between two own beacons, each confirmed one round trip after it is sent: the
    /// heartbeat against the lease, the idle interval against the lease stretched by the idle factor. How often the
    /// hubs beacon does not enter (they echo at once), so the old `heartbeat + idle` bound is gone: an idle interval
    /// of 2.6 s passes.
    #[test]
    fn hydra_lease_must_outlast_the_beacon_interval() {
        let mut c = cfg(mesh());
        c.beacon_idle_interval_ms = 2_600;
        assert_eq!(c.validate(), Ok(()));
        // Back-off off: the heartbeat against the lease.
        let mut c = cfg(mesh());
        c.beacon_idle_interval_ms = 0;
        c.heartbeat_interval_ms = 3_000;
        assert_eq!(invalid_field(&c), "heartbeat_interval_ms");
        c.heartbeat_interval_ms = 2_999;
        assert_eq!(c.validate(), Ok(()));
        // Idle: idle < lease + (k - 1) x timeout. A short timeout (made up for by a long settle) gives the idle
        // stretch little to add: 3700 >= 3000 + 7 x 100 (k = 8).
        let mut c = cfg(mesh());
        c.reachability_timeout_ms = 100;
        c.partition_settle_ms = 4_000;
        c.beacon_idle_interval_ms = 3_700;
        assert_eq!(invalid_field(&c), "beacon_idle_interval_ms");
        c.beacon_idle_interval_ms = 3_600;
        assert_eq!(c.validate(), Ok(()));
    }

    #[test]
    fn member_lookups() {
        let net = mesh();
        assert_eq!(
            net.member_by_id(ServerId(3)).map(|m| m.name.as_str()),
            Some("hub3")
        );
        assert_eq!(net.member_by_id(ServerId(4)), None);
        assert_eq!(
            net.member_by_name("leaf1").map(|m| m.id),
            Some(ServerId(101))
        );
        assert_eq!(net.member_by_name("leaf2"), None);
        assert_eq!(
            net.member_ids(),
            [1, 2, 3, 101].into_iter().map(ServerId).collect()
        );
        assert_eq!(net.hub_ids(), [1, 2, 3].into_iter().map(ServerId).collect());
    }

    #[test]
    fn neighbours_follow_links_in_both_directions() {
        let net = mesh();
        let ids = |v: &[u32]| v.iter().copied().map(ServerId).collect::<BTreeSet<_>>();
        assert_eq!(net.neighbours(ServerId(1)), ids(&[2, 3, 101]));
        assert_eq!(net.neighbours(ServerId(3)), ids(&[1, 2]));
        assert_eq!(net.neighbours(ServerId(101)), ids(&[1, 2]));
        assert_eq!(net.neighbours(ServerId(77)), ids(&[]));
    }

    fn peer(name: &str, address: Option<&str>) -> Peer {
        Peer {
            name: name.into(),
            address: address.map(Into::into),
        }
    }

    fn targets(plan: &DialPlan) -> Vec<(&str, &str)> {
        plan.targets
            .iter()
            .map(|t| (t.member.name.as_str(), t.address.as_str()))
            .collect()
    }

    #[test]
    fn lower_id_peers_are_the_higher_id_neighbours() {
        let net = mesh();
        let names = |me| -> Vec<String> {
            lower_id_peers(ServerId(me), &net)
                .into_iter()
                .map(|p| p.name)
                .collect()
        };
        assert_eq!(names(1), ["hub2", "hub3", "leaf1"]);
        assert_eq!(names(2), ["hub3", "leaf1"]);
        assert!(names(101).is_empty());
        assert!(names(77).is_empty());
        assert!(
            lower_id_peers(ServerId(1), &net)
                .iter()
                .all(|p| p.address.is_none())
        );
    }

    /// A node dials exactly its `[[peer]]` entries that are linked members, in either id direction, the member's
    /// own address winning.
    #[test]
    fn dial_plan_dials_listed_linked_members() {
        let mut net = mesh();
        net.members[1].address = None; // hub2: only [[peer]] knows it
        let plan = net.dial_plan(
            ServerId(101),
            &[peer("hub2", Some("10.0.0.2:7000")), peer("hub1", None)],
        );
        assert_eq!(
            targets(&plan),
            [("hub2", "10.0.0.2:7000"), ("hub1", "hub1:7000")]
        );
        assert!(plan.warnings.is_empty(), "{:?}", plan.warnings);
        assert_eq!(net.dial_plan(ServerId(101), &[]).targets, []);
    }

    #[test]
    fn dial_plan_skips_and_warns() {
        let mut net = mesh();
        net.members[2].address = None; // hub3
        let plan = net.dial_plan(
            ServerId(101),
            &[
                peer("hub9", Some("hub9:7000")),
                peer("hub3", Some("hub3:7000")),
                peer("leaf1", Some("leaf1:7000")),
                peer("hub1", Some("elsewhere:7000")),
                peer("hub1", None),
            ],
        );
        assert_eq!(targets(&plan), [("hub1", "hub1:7000")]);
        let w = plan.warnings.join("\n");
        for want in [
            "\"hub9\" is not a network member",
            "\"hub3\" is not a link neighbour",
            "\"leaf1\" is this server",
            "address \"hub1:7000\" wins over [[peer]] address \"elsewhere:7000\"",
            "listed twice",
        ] {
            assert!(w.contains(want), "{want}: {w}");
        }
        let plan = net.dial_plan(ServerId(1), &[peer("hub3", None)]);
        assert!(plan.targets.is_empty());
        assert!(
            plan.warnings[0].contains("no address"),
            "{:?}",
            plan.warnings
        );
    }

    #[test]
    fn validate_peers_checks_names_and_addresses() {
        let mut net = mesh();
        net.members[2].address = None; // hub3
        let ok = [
            peer("hub2", None),
            peer("hub3", Some("hub3.example.net:7000")),
            peer("hub9", None),
        ];
        assert_eq!(validate_peers("hub1", &net, &ok), Ok(()));
        let error = |peers: &[Peer]| match validate_peers("hub1", &net, peers) {
            Err(ConfigError::Invalid { field, reason }) => format!("{field}: {reason}"),
            Ok(()) => panic!("accepted {peers:?}"),
        };
        assert!(error(&[peer("hub2", None), peer("hub2", None)]).contains("listed twice"));
        assert!(error(&[peer("hub1", None)]).contains("this server"));
        assert!(error(&[peer("hub2", Some("hub2"))]).starts_with("peer.address"));
        let e = error(&[peer("hub3", None)]);
        assert!(
            e.starts_with("peer.address") && e.contains("no address"),
            "{e}"
        );
    }

    #[test]
    fn member_address_absent_in_json_is_none() {
        let mut v = serde_json::to_value(member("leaf1", 101, Role::Leaf)).expect("json");
        v.as_object_mut().expect("object").remove("address");
        let m: Member = serde_json::from_value(v).expect("parse");
        assert_eq!(m.address, None);
    }

    #[test]
    fn with_defaults_uses_default_constants() {
        let c = NodeConfig::with_defaults("hub1", ServerId(1), network());
        assert_eq!(c.server_name, "hub1");
        assert_eq!(c.server_id, ServerId(1));
        assert_eq!(c.replay_buffer_max_events, 100_000);
        assert_eq!(c.max_rules_version, rules::SUPPORTED_MAX_RULES);
        assert_eq!(c.ack_timeout_ms, 2_000);
        assert_eq!(c.heartbeat_interval_ms, 500);
        assert_eq!(c.reachability_timeout_ms, 2_000);
        assert_eq!(c.gap_retry_ms, 1_000);
        assert_eq!(c.snapshot_timeout_ms, 2_000);
        assert_eq!(c.join_grace_ms, 2_000);
        assert_eq!(c.max_snapshot_bytes, 256 * 1024 * 1024);
    }

    #[test]
    fn max_snapshot_bytes_defaults_when_absent_from_json() {
        let c = NodeConfig::with_defaults("hub1", ServerId(1), network());
        let mut v = serde_json::to_value(&c).expect("json");
        v.as_object_mut()
            .expect("object")
            .remove("max_snapshot_bytes");
        assert_eq!(serde_json::from_value::<NodeConfig>(v).ok(), Some(c));
    }

    #[test]
    fn role_json_is_lowercase() {
        assert_eq!(
            serde_json::to_string(&Role::Hub).ok().as_deref(),
            Some("\"hub\"")
        );
        assert_eq!(
            serde_json::to_string(&Role::Leaf).ok().as_deref(),
            Some("\"leaf\"")
        );
        assert_eq!(
            serde_json::to_string(&Role::Gateway).ok().as_deref(),
            Some("\"gateway\"")
        );
    }

    /// A gateway member has no votes by default, counts for rules activation (unlike a service member) and maps to
    /// and from `NetRole::Gateway`.
    #[test]
    fn gateway_member_votes_activation_and_net_role() {
        let mut net = mesh();
        net.members.push(member("gw1", 201, Role::Gateway));
        assert_eq!(net.members[4].votes(), 0);
        assert_eq!(net.total_votes(), 3);
        assert!(net.activation_ids().contains(&ServerId(201)));
        assert!(!net.service_ids().contains(&ServerId(201)));
        let core = net.to_net_config(1, [0; 32]);
        assert_eq!(
            core.member(ServerId(201)).map(|m| m.role),
            Some(NetRole::Gateway)
        );
        assert_eq!(NetworkConfig::from(&core).members[4].role, Role::Gateway);
    }

    #[test]
    fn node_config_json_roundtrip() {
        let c = NodeConfig::with_defaults("hub1", ServerId(1), network());
        let s = serde_json::to_string(&c).expect("json");
        assert_eq!(serde_json::from_str::<NodeConfig>(&s).ok(), Some(c));
    }

    #[test]
    fn admin_key_defaults_to_none_and_roundtrips() {
        let mut c = NodeConfig::with_defaults("hub1", ServerId(1), network());
        assert_eq!(c.admin_key, None);
        let mut v = serde_json::to_value(&c).expect("json");
        v.as_object_mut().expect("object").remove("admin_key");
        assert_eq!(
            serde_json::from_value::<NodeConfig>(v).ok(),
            Some(c.clone())
        );
        c.admin_key = Some([5; 32]);
        let s = serde_json::to_string(&c).expect("json");
        assert_eq!(serde_json::from_str::<NodeConfig>(&s).ok(), Some(c));
    }

    #[test]
    fn to_net_config_sorts_members_and_keeps_effective_votes() {
        let mut net = mesh();
        net.members.reverse();
        net.members[0].votes = Some(2); // leaf1
        let c = net.to_net_config(7, [3; 32]);
        assert_eq!(c.version, 7);
        assert_eq!(c.name, "testnet");
        assert_eq!(c.admin_key, [3; 32]);
        assert!(c.is_well_formed());
        let ids: Vec<u32> = c.members.iter().map(|m| m.id.0).collect();
        assert_eq!(ids, [1, 2, 3, 101]);
        assert_eq!(c.member(ServerId(101)).map(|m| m.votes), Some(2));
        assert_eq!(c.member(ServerId(1)).map(|m| m.votes), Some(1));
        assert_eq!(c.member(ServerId(101)).map(|m| m.role), Some(NetRole::Leaf));
        assert_eq!(c.total_votes(), net.total_votes());
        assert_eq!(c.links.len(), 5);
        assert_eq!(
            (c.links[3].a.as_str(), c.links[3].b.as_str()),
            ("leaf1", "hub1")
        );
    }

    #[test]
    fn from_net_config_roundtrips_with_default_votes_as_none() {
        let mut net = mesh();
        net.members[3].votes = Some(2);
        let back = NetworkConfig::from(&net.to_net_config(1, [0; 32]));
        assert_eq!(back, net);
        assert_eq!(back.members[0].votes, None);
        assert_eq!(back.members[3].votes, Some(2));
        assert_eq!(back.casemapping, "rfc1459");
    }
}
