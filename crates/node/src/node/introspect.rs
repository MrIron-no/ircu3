//! What the node reports about itself: `snapshot` (with the mesh view), `audit` and the counters.

use std::collections::BTreeSet;

use ircu3_core::encoding::hex32;
use ircu3_core::ids::{Incarnation, ServerId};
use ircu3_core::log::LogCounters;

use crate::frame::ServerVersion;
use crate::io::{
    AuditPage, Counters, LinkHold, LinkInfo, MeshServer, NodeSnapshot, Phase, SoftSplit,
};
use crate::liveness::{self};
use crate::node::P10LinkGate;

use super::Node;

/// The parts of [`Node::snapshot`] that do not copy the state or the log: what `/summary` and the metrics read
/// (`summary::Source`). Its cost grows with the members, links and mesh reports, not with users or channels.
pub(crate) struct StatusView<'a> {
    pub server_id: ServerId,
    pub incarnation: Incarnation,
    pub ready: bool,
    pub halted: Option<&'a str>,
    pub stalled: bool,
    pub phase: Phase,
    pub majority: bool,
    pub state_hash: String,
    pub log_len: u64,
    pub links: Vec<LinkInfo>,
    pub reachable: Vec<ServerId>,
    pub visible: Vec<ServerId>,
    pub unseen_by: Vec<ServerId>,
    pub soft_split: Vec<SoftSplit>,
    pub mesh: Vec<MeshServer>,
    pub p10_link: P10LinkGate,
    pub link_holds: Vec<LinkHold>,
}

impl Node {
    /// Everything the admin API serves as `/state`.
    pub fn snapshot(&self) -> NodeSnapshot {
        let state = self.log.state();
        let view = self.status_view();
        NodeSnapshot {
            server_name: self.cfg.server_name.clone(),
            server_id: view.server_id,
            incarnation: view.incarnation,
            ready: view.ready,
            halted: view.halted.map(str::to_owned),
            rules_version: state.rules_version,
            max_rules_version: self.cfg.max_rules_version,
            state_hash: view.state_hash,
            state: state.clone(),
            seq_vector: self.delivery.seq_vector().clone(),
            watermark: self.buffer.last_watermark,
            frontier: self.buffer.last_frontier,
            reachable: view.reachable,
            links: view.links,
            counters: self.counters(),
            phase: view.phase,
            base_frontier: self.log.base_frontier(),
            stalled: view.stalled,
            unplaced: self.log.unplaced_counts(),
            log_len: view.log_len,
            archive_len: self.log.archive_len(),
            pruned: self.log.pruned(),
            majority: view.majority,
            visible: view.visible,
            unseen_by: view.unseen_by,
            soft_split: view.soft_split,
            mesh: view.mesh,
            p10_link: view.p10_link,
            link_holds: view.link_holds,
        }
    }

    /// [`StatusView`] of this node now.
    pub(crate) fn status_view(&self) -> StatusView<'_> {
        let reachable = self.reachable();
        let mesh = self.mesh_servers(&reachable);
        StatusView {
            server_id: self.cfg.server_id,
            incarnation: self.me.incarnation,
            ready: self.phase == Phase::Ready,
            halted: self.halted.as_deref(),
            stalled: self.log.stall().is_some(),
            phase: self.phase,
            majority: liveness::majority(&reachable, &self.network.votes()),
            state_hash: hex32(&self.log.hash()),
            log_len: self.log.uncompacted_len(),
            links: self.link_infos(),
            reachable: reachable.iter().copied().collect(),
            visible: self.visible.iter().copied().collect(),
            unseen_by: self.unseen_by().into_iter().collect(),
            soft_split: self.soft_split(),
            mesh,
            p10_link: self.p10_link_gate(self.now),
            link_holds: self.link_holds(),
        }
    }

    /// The servers reachable now (this one included), as `snapshot` reports them.
    pub fn reachable(&self) -> BTreeSet<ServerId> {
        self.liveness.reachable_at(
            self.now.mono_ns,
            self.me.server,
            self.cfg.reachability_timeout_ms,
        )
    }

    /// This node's links, as `snapshot` reports them.
    pub fn link_infos(&self) -> Vec<LinkInfo> {
        self.links
            .iter()
            .map(|(&link, l)| LinkInfo {
                link,
                peer: l.peer,
                peer_incarnation: l.hello.as_ref().map(|h| h.incarnation),
                established: l.hello.is_some(),
                protocol: l.send_version().map(|v| v.0),
                established_ms: l.established_wall_ms.filter(|_| l.hello.is_some()),
                synced_ms: l.stages.synced_from_ms.filter(|_| l.hello.is_some()),
                peer_synced_ms: l.stages.synced_to_ms.filter(|_| l.hello.is_some()),
            })
            .collect()
    }

    /// Ms since server `server`'s latest beacon arrived; `None` for one never heard (and this node).
    pub fn heard_ms_ago(&self, server: ServerId) -> Option<u64> {
        self.liveness
            .heard(server)
            .map(|h| self.now.mono_ns.saturating_sub(h.at_mono_ns) / 1_000_000)
    }

    /// The version string `server` reports (`frame::Topology::version`), as the `/summary` mesh section shows it:
    /// this node's own, else from the latest topology of the server's current origin (or of its newest one heard).
    /// `None` while unknown (no topology of the server has arrived yet, or the server reports no version).
    pub fn server_version(&self, server: ServerId) -> Option<&ServerVersion> {
        if server == self.me.server {
            return self.version.as_ref();
        }
        let origin = self
            .liveness
            .current_origin(server)
            .filter(|o| self.mesh.latest(*o).is_some())
            .or_else(|| self.mesh.origins().filter(|o| o.server == server).last())?;
        self.mesh.topology(origin)?.version.as_ref()
    }

    /// Every member, heard server and this node, as heard through beacon digests (the `/summary` mesh
    /// section). A server is described by its current origin's latest entry, else by the newest entry of any of its
    /// origins (an unreachable server keeps its last known links).
    fn mesh_servers(&self, reachable: &BTreeSet<ServerId>) -> Vec<MeshServer> {
        let mut servers: BTreeSet<ServerId> = self.network.member_ids();
        servers.extend(self.mesh.origins().map(|o| o.server));
        servers.insert(self.me.server);
        servers
            .into_iter()
            .map(|s| {
                if s == self.me.server {
                    let t = self.own_topology();
                    return MeshServer {
                        server: s,
                        name: Some(self.cfg.server_name.clone()),
                        incarnation: Some(self.me.incarnation),
                        reachable: true,
                        heard_ms_ago: None,
                        interval_ms: Some(if self.beacon_interval_ms == 0 {
                            self.cfg.heartbeat_interval_ms
                        } else {
                            self.beacon_interval_ms
                        }),
                        branch: self.log.branch_id(),
                        max_rules_version: Some(self.cfg.max_rules_version),
                        state: Some(self.state_digest()),
                        links: Some(t.links),
                        hears: Some(t.hears),
                        link_reports: t.reports,
                        version: t.version,
                    };
                }
                let origin = self
                    .liveness
                    .current_origin(s)
                    .filter(|o| self.mesh.latest(*o).is_some())
                    .or_else(|| self.mesh.origins().filter(|o| o.server == s).last());
                let entry = origin.and_then(|o| self.mesh.latest(o));
                let topology = origin.and_then(|o| self.mesh.topology(o));
                MeshServer {
                    server: s,
                    name: self.network.member_by_id(s).map(|m| m.name.clone()),
                    incarnation: origin.map(|o| o.incarnation),
                    reachable: reachable.contains(&s),
                    heard_ms_ago: self.heard_ms_ago(s),
                    interval_ms: entry.and_then(|e| e.report.as_ref()).map(|r| r.interval_ms),
                    branch: entry.and_then(|e| e.beacon.branch),
                    max_rules_version: entry.map(|e| e.beacon.max_rules_version),
                    state: entry.and_then(|e| e.report.as_ref()).map(|r| r.state),
                    links: topology.map(|t| t.links.clone()),
                    hears: topology.map(|t| t.hears.clone()),
                    link_reports: topology.and_then(|t| t.reports.clone()),
                    version: topology.and_then(|t| t.version.clone()),
                }
            })
            .collect()
    }

    /// The own events from the `since`-th on (seq `since + 1`) that the audit holds, next = events created so far.
    /// Without `NodeConfig::audit_own_events` it holds none.
    pub fn audit(&self, since: u64) -> AuditPage {
        let created = &self.own.created;
        let skip = since.saturating_sub(self.own.audit_base());
        let start = usize::try_from(skip).map_or(created.len(), |s| s.min(created.len()));
        AuditPage {
            next: self.own.created_count(),
            events: created[start..].to_vec(),
        }
    }

    /// `LogCounters` (cumulative over replaced logs) merged with `NodeCounters`.
    pub(crate) fn counters(&self) -> Counters {
        let log = sum_log_counters(self.carried, self.log.counters());
        let node = &self.counters;
        Counters {
            rewinds: log.rewinds,
            rewound_events: log.rewound_events,
            events_applied: log.events_applied,
            duplicates_dropped: node.duplicates_dropped + log.duplicates_dropped,
            bytes_sent: node.bytes_sent,
            bytes_received: node.bytes_received,
            compactions: log.compactions,
            events_created: node.events_created,
            excludes_applied: log.excludes_applied,
            readmits_applied: log.readmits_applied,
            inert_fences: log.inert_fences,
            below_base: log.below_base,
            base_conflicts: log.base_conflicts,
            gap_requests: node.gap_requests,
            confirm_timeouts: node.confirm_timeouts,
            buffer_over_limit_ticks: node.buffer_over_limit_ticks,
            snapshots_loaded: node.snapshots_loaded,
            snapshot_mismatches: node.snapshot_mismatches,
            adoptions: node.adoptions,
            reentry_conflicts: node.reentry_conflicts,
            history_rebuilds: node.history_rebuilds,
            fences_withheld: node.fences_withheld,
            resolution_drift: log.resolution_drift,
            reentry_skipped: node.reentry_skipped,
            msg_duplicates: node.msg_duplicates,
            msg_overflow: node.msg_overflow,
            msg_gaps_skipped: node.msg_gaps_skipped,
            msg_dep_timeouts: node.msg_dep_timeouts,
            msg_hidden_timeouts: node.msg_hidden_timeouts,
            msg_hold_dropped: node.msg_hold_dropped,
            msg_hold_overflow: node.msg_hold_overflow,
            msg_out_of_window: node.msg_out_of_window,
            msg_stale: node.msg_stale,
            msg_local_dropped: node.msg_local_dropped,
            pending_dropped: node.pending_dropped,
            pending_expired: node.pending_expired,
            incarnations_dropped: node.incarnations_dropped,
            unknown_origin_dropped: node.unknown_origin_dropped,
            network_downgrades: node.network_downgrades,
            foreign: log.foreign,
            foreign_dropped: log.foreign_dropped,
            subsumed: log.subsumed,
            merges_applied: log.merges_applied,
            inert_branch_fences: log.inert_branch_fences,
            partitions_emitted: node.partitions_emitted,
            merges_emitted: node.merges_emitted,
            blobs_fetched: node.blobs_fetched,
            blobs_served: node.blobs_served,
            checkpoints_emitted: node.checkpoints_emitted,
            snapshot_joins: node.snapshot_joins,
            query_duplicates: node.query_duplicates,
            query_ttl_dropped: node.query_ttl_dropped,
            query_timeouts: node.query_timeouts,
            query_replies_dropped: node.query_replies_dropped,
            links_held_down: node.links_held_down,
            flap_holds: node.flap_holds,
            probe_dials: node.probe_dials,
            links_superseded: node.links_superseded,
            genesis_rejoins: node.genesis_rejoins,
            stranded_rejoins: node.stranded_rejoins,
            split_tail_deferred: node.split_tail_deferred,
            service_refused: log.service_refused,
            service_refused_local: node.service_refused_local,
            protocol_mismatches: node.protocol_mismatches,
            protocol_switches: node.protocol_switches,
        }
    }
}

/// Field-wise sum of two `LogCounters`.
pub(super) fn sum_log_counters(a: LogCounters, b: LogCounters) -> LogCounters {
    let mut c = a;
    c.rewinds += b.rewinds;
    c.rewound_events += b.rewound_events;
    c.events_applied += b.events_applied;
    c.duplicates_dropped += b.duplicates_dropped;
    c.compactions += b.compactions;
    c.excludes_applied += b.excludes_applied;
    c.readmits_applied += b.readmits_applied;
    c.inert_fences += b.inert_fences;
    c.below_base += b.below_base;
    c.base_conflicts += b.base_conflicts;
    c.resolution_drift += b.resolution_drift;
    c.foreign += b.foreign;
    c.foreign_dropped += b.foreign_dropped;
    c.subsumed += b.subsumed;
    c.merges_applied += b.merges_applied;
    c.inert_branch_fences += b.inert_branch_fences;
    c.service_refused += b.service_refused;
    c
}
