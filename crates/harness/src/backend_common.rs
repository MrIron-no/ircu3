//! Backend-neutral pieces shared by [`SimBackend`](crate::sim_backend::SimBackend) and
//! [`DockerBackend`](crate::docker_backend::DockerBackend), so their semantics cannot drift:
//! - [`node_config_for`]: the `NodeConfig` a member runs with, built from the same rendered
//!   `network.toml`/`node.toml` the Docker containers get (fingerprints are 64 zeros);
//! - [`complete_groups`]: partition group validation and the implicit "everyone else" group;
//! - [`ConvergeTracker`] / [`converged_view`] / [`describe_nodes`]: the convergence rule and the
//!   timeout diagnostics

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, anyhow, ensure};
use ircu3_core::ids::{OriginId, ServerId};
use ircu3_core::state::State;
use ircu3_node::config::{self as node_config, LinkSpec, Member, NetworkConfig, NodeConfig};

use crate::certs::MemberCert;
use crate::network::{ConvergedReport, NodeState};
use crate::topology::{self, MemberRole, NodeOverrides, Topology};

/// Refusal reason for an inject on a killed node.
pub const REFUSED_DOWN: &str = "node is down";
/// Refusal reason for an inject on a paused node.
pub const REFUSED_PAUSED: &str = "node is paused";
/// Extra time an inject waits beyond `ack_timeout_ms` (mirrors ircd's `INJECT_GRACE`).
pub const INJECT_GRACE_MS: u64 = 500;
/// Margin added to the heartbeat interval for the convergence stability window (§11.1).
pub const CONVERGE_MARGIN_MS: u64 = 100;

// ---------------------------------------------------------------------------------------------
// Shared: configs
// ---------------------------------------------------------------------------------------------

/// Placeholder certificates of every certified member (the service member too): fingerprint 64 zeros, no key
/// material (the sim has no TLS; a rendered `node.toml` carries no fingerprints either).
pub fn zero_certs(topology: &Topology) -> BTreeMap<String, MemberCert> {
    topology
        .certified_names()
        .into_iter()
        .map(|name| {
            (
                name,
                MemberCert {
                    cert_pem: String::new(),
                    key_pem: String::new(),
                    sha256_hex: "0".repeat(64),
                },
            )
        })
        .collect()
}

/// Every member's `NodeConfig`, parsed from the same rendered TOML the containers get, so the
/// sim and Docker run with identical tunables and roles. A spare gets the full network, every
/// other member the initial one (see `RenderedTopology`).
pub fn node_configs(topology: &Topology) -> anyhow::Result<BTreeMap<String, NodeConfig>> {
    let rendered = topology.render(&zero_certs(topology))?;
    let mut out = BTreeMap::new();
    for (name, text) in &rendered.node_tomls {
        let network = parse_network(rendered.network_toml_for(name))?;
        let file: topology::NodeConfig = toml::from_str(text)
            .with_context(|| format!("parsing rendered node.toml of {name}"))?;
        let mut cfg =
            NodeConfig::with_defaults(&file.server_name, ServerId(file.server_id), network);
        cfg.replay_buffer_max_events = file.replay_buffer_max_events;
        cfg.max_rules_version = file.max_rules_version;
        cfg.ack_timeout_ms = file.ack_timeout_ms;
        cfg.heartbeat_interval_ms = file.heartbeat_interval_ms;
        cfg.reachability_timeout_ms = file.reachability_timeout_ms;
        if let Some(t) = &file.test {
            cfg.allow_unreleased_rules = t.allow_unreleased_rules;
            // `[test]` checkpoint knobs (`Topology::set_checkpoints`), as a test-control ircd reads them.
            if let Some(ms) = t.checkpoint_interval_ms {
                cfg.checkpoint_interval_ms = ms;
            }
            if let Some(n) = t.checkpoint_max_events {
                cfg.checkpoint_max_events = n;
            }
            if let Some(ms) = t.netsplit_delay_ms {
                cfg.netsplit_delay_ms = Some(ms);
            }
        }
        if let Some(digits) = &file.network_admin_key {
            let mut key = [0u8; 32];
            hex::decode_to_slice(digits, &mut key)
                .with_context(|| format!("network_admin_key of {name}"))?;
            cfg.admin_key = Some(key);
        }
        cfg.validate()
            .map_err(|e| anyhow!("config of {name} is invalid: {e}"))?;
        // The `[[peer]]` list ircd would load (the sim dials `Topology::dial_pairs`, the same lists).
        let peers: Vec<node_config::Peer> = file
            .peer
            .iter()
            .map(|p| node_config::Peer {
                name: p.name.clone(),
                address: p.address.clone(),
            })
            .collect();
        node_config::validate_peers(name, &cfg.network, &peers)
            .map_err(|e| anyhow!("[[peer]] of {name} is invalid: {e}"))?;
        out.insert(name.clone(), cfg);
    }
    Ok(out)
}

/// A rendered `network.toml` as the node's `NetworkConfig`.
fn parse_network(text: &str) -> anyhow::Result<NetworkConfig> {
    let net: topology::NetworkConfig =
        toml::from_str(text).context("parsing rendered network.toml")?;
    Ok(NetworkConfig {
        name: net.network.name,
        casemapping: net.network.casemapping,
        members: net
            .member
            .into_iter()
            .map(|m| Member {
                name: m.name,
                id: ServerId(m.id),
                role: match m.role {
                    MemberRole::Hub => node_config::Role::Hub,
                    MemberRole::Leaf => node_config::Role::Leaf,
                    MemberRole::Service => node_config::Role::Service,
                    MemberRole::Gateway => node_config::Role::Gateway,
                },
                address: m.address,
                cert_sha256: vec![m.cert_sha256],
                key_sha256: Vec::new(),
                votes: m.votes,
                client_address: m.client_address,
            })
            .collect(),
        links: net
            .link
            .into_iter()
            .map(|l| LinkSpec { a: l.a, b: l.b })
            .collect(),
    })
}

/// The `NodeConfig` member `name` of `topology` runs with under overrides `o`:
/// `cert_sha256` = 64 zeros, `address` = `"<name>:7000"` with `Topology::set_signed_addresses` (else none: the
/// dialling nodes' `[[peer]]` blocks carry it), role from the topology.
///
/// Panics if `name` is not a member of `topology`; callers check membership first.
pub fn node_config_for(topology: &Topology, name: &str, o: &NodeOverrides) -> NodeConfig {
    let mut t = topology.clone();
    t.set_overrides(name, *o)
        .unwrap_or_else(|e| panic!("node_config_for: {e:#}"));
    let mut configs =
        node_configs(&t).unwrap_or_else(|e| panic!("node_config_for {name:?}: {e:#}"));
    configs
        .remove(name)
        .unwrap_or_else(|| panic!("node_config_for: {name:?} is not a member"))
}

/// Applies per-node `overrides` to a copy of `topology`; unknown names are an error.
pub fn with_overrides(
    topology: &Topology,
    overrides: &BTreeMap<String, NodeOverrides>,
) -> anyhow::Result<Topology> {
    let mut t = topology.clone();
    for (name, o) in overrides {
        t.set_overrides(name, *o)?;
    }
    Ok(t)
}

/// Stability window of the convergence rule: largest heartbeat interval plus 100 ms.
pub fn converge_gap_ms(configs: &BTreeMap<String, NodeConfig>) -> u64 {
    configs
        .values()
        .map(|c| c.heartbeat_interval_ms)
        .max()
        .unwrap_or(node_config::DEFAULT_HEARTBEAT_INTERVAL_MS)
        .saturating_add(CONVERGE_MARGIN_MS)
}

// ---------------------------------------------------------------------------------------------
// Shared: partitions
// ---------------------------------------------------------------------------------------------

/// Validates partition `groups` against `members` and appends one extra group with every member
/// not listed (if any). Empty groups are dropped. Unknown or repeated names are an error.
pub fn complete_groups(
    members: &[String],
    groups: Vec<Vec<String>>,
) -> anyhow::Result<Vec<Vec<String>>> {
    let all: BTreeSet<&str> = members.iter().map(String::as_str).collect();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for group in groups {
        for name in &group {
            ensure!(all.contains(name.as_str()), "unknown node {name:?}");
            ensure!(
                seen.insert(name.clone()),
                "{name:?} is in more than one partition group"
            );
        }
        if !group.is_empty() {
            out.push(group);
        }
    }
    let rest: Vec<String> = members
        .iter()
        .filter(|m| !seen.contains(*m))
        .cloned()
        .collect();
    if !rest.is_empty() {
        out.push(rest);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Shared: convergence
// ---------------------------------------------------------------------------------------------

/// What all live nodes agree on when converged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agreement {
    pub state_hash: String,
    pub state: State,
    pub seq_vector: BTreeMap<OriginId, u64>,
}

/// One poll of the convergence rule over the live nodes' states: every live node
/// is ready, not halted, not stalled; all have equal `state_hash`, `state` and `seq_vector`;
/// every `unplaced` origin belongs to a server in `killed`. `state` is compared as well as the
/// hash because the node skeleton reports an empty hash. Err says why not.
pub fn converged_view(
    live: &[(String, NodeState)],
    killed: &BTreeSet<ServerId>,
) -> Result<Agreement, String> {
    let Some((first_name, first)) = live.first() else {
        return Err("no live nodes".into());
    };
    for (name, s) in live {
        if !s.ready {
            return Err(format!("{name} not ready (phase {:?})", s.phase));
        }
        if let Some(h) = &s.halted {
            return Err(format!("{name} halted: {h}"));
        }
        if s.stalled {
            return Err(format!("{name} stalled"));
        }
        if let Some(o) = s.unplaced.keys().find(|o| !killed.contains(&o.server)) {
            return Err(format!("{name} has unplaced events from live origin {o}"));
        }
        if s.state_hash != first.state_hash {
            return Err(format!("state_hash differs: {first_name} vs {name}"));
        }
        if s.state != first.state {
            return Err(format!("state differs: {first_name} vs {name}"));
        }
        if s.seq_vector != first.seq_vector {
            return Err(format!("seq_vector differs: {first_name} vs {name}"));
        }
    }
    Ok(Agreement {
        state_hash: first.state_hash.clone(),
        state: first.state.clone(),
        seq_vector: first.seq_vector.clone(),
    })
}

/// Tracks successive convergence polls: converged once the same agreement has held on polls at
/// least `gap_ms` apart with no failing poll in between.
#[derive(Debug, Clone)]
pub struct ConvergeTracker {
    gap_ms: u64,
    since: Option<(u64, Agreement)>,
}

impl ConvergeTracker {
    pub fn new(gap_ms: u64) -> Self {
        Self {
            gap_ms,
            since: None,
        }
    }

    /// Records the poll at `now_ms`; true once converged.
    pub fn observe(&mut self, now_ms: u64, poll: Result<Agreement, String>) -> bool {
        match (poll, &self.since) {
            (Ok(a), Some((t, held))) if *held == a => now_ms.saturating_sub(*t) >= self.gap_ms,
            (Ok(a), _) => {
                self.since = Some((now_ms, a));
                false
            }
            (Err(_), _) => {
                self.since = None;
                false
            }
        }
    }
}

/// How a node looked at the last poll, for timeout diagnostics.
#[derive(Debug, Clone)]
pub enum NodeStatus {
    Killed,
    Paused,
    Unreachable(String),
    Up(Box<NodeState>),
}

/// One line per node: hash, phase, seq_vector, unplaced and a state summary.
pub fn describe_nodes(nodes: &[(String, NodeStatus)]) -> String {
    let mut out = String::new();
    for (name, status) in nodes {
        let line = match status {
            NodeStatus::Killed => format!("  {name}: killed"),
            NodeStatus::Paused => format!("  {name}: paused"),
            NodeStatus::Unreachable(e) => format!("  {name}: unreachable: {e}"),
            NodeStatus::Up(s) => format!(
                "  {name}: state_hash={:?} phase={:?} ready={} halted={:?} stalled={} \
                 seq_vector={} unplaced={} state={{probes: {}, users: {}, nicks: {}, \
                 excluded: {}, rules_version: {}}}",
                s.state_hash,
                s.phase,
                s.ready,
                s.halted,
                s.stalled,
                fmt_origin_map(&s.seq_vector),
                fmt_origin_map(&s.unplaced),
                s.state.probes.len(),
                s.state.users.len(),
                s.state.nicks.len(),
                s.state.excluded.len(),
                s.state.rules_version,
            ),
        };
        out.push_str(&line);
        out.push('\n');
    }
    out
}

fn fmt_origin_map(m: &BTreeMap<OriginId, u64>) -> String {
    let parts: Vec<String> = m.iter().map(|(o, n)| format!("{o}={n}")).collect();
    format!("{{{}}}", parts.join(", "))
}

/// Builds the report from the live nodes' last states.
pub fn converged_report(
    elapsed_ms: u64,
    agreement: Agreement,
    states: Vec<(String, NodeState)>,
) -> ConvergedReport {
    ConvergedReport {
        elapsed_ms,
        state_hash: agreement.state_hash,
        nodes: states.iter().map(|(n, _)| n.clone()).collect(),
        seq_vector: agreement.seq_vector,
        states,
    }
}

#[cfg(test)]
mod tests;
