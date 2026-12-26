//! The `Node` state machine: `new`, `handle` and `snapshot`.
//!
//! Hello exchange, event creation for every `InjectOp`, flooding with per-origin FIFO delivery
//! and gap repair (`delivery.rs`), beacons and the reachable set (`liveness.rs`), replay on
//! link-up and `ReplayRequest` serving (`replay.rs`), peer acks and confirmation (`ack.rs`),
//! idle link detection, the local frontier, stable watermark, compaction and replay-buffer limit
//! (`buffer.rs`), Readmits and the local history rebuild on a base conflict (`rebase.rs`, rule R
//! snapshot adoption stays as a dormant fallback), joining after a restart
//! and restart detection (`restart.rs`), network-wide rules activation (`rules_gate.rs`), and the
//! core `Log` for ordering and state.
//! Flooded client messages (`msgbuf.rs`, frame kind 9), the visible
//! set and majority (`liveness.rs`), `StateChanged` notifications and `settling`.
//! Items marked `skeleton:` stand in for modules that later tasks add.
//!
//! This file holds the `Node` struct, `new`, the `handle` dispatch and the accessors; the rest of `impl Node` is split
//! by concern into `node/`: `links` (link up, frames, Hello, the join, sending), `events` (incoming events, ingest),
//! `beacons` (digests and beacons), `acks` (acks, idle links, buffer limit, compaction), `tick` (the beacon tick),
//! `inject` (inject ops and event creation), `activation` (rules gate wiring), `rebuild` (Readmits, restart events,
//! snapshot adoption, history rebuild), `introspect` (snapshot, audit, counters), `heal` (split bookkeeping, Merge),
//! `network` (network config), `hydra`, `resume`, `parity`, `p10` (the P10 border's batches), `messages`, `query`,
//! `link_ctl`, `renegotiation` (moving a link to a higher protocol version in-band) and `visibility`.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::event::Event;
use ircu3_core::hlc::{Hlc, Stamp};
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId, Time};
use ircu3_core::log::{InsertOutcome, Log, LogCounters};
use ircu3_core::merge::SideState;
use ircu3_core::netconfig::NetConfig;
use ircu3_core::state::State;
use serde::{Deserialize, Serialize};

use crate::ack::Acks;
use crate::buffer::Buffer;
use crate::config::{NetworkConfig, NodeConfig};
use crate::delivery::Delivery;
use crate::frame::{
    DialReport, FrameDecoder, Hello, MsgPositions, ProtocolRange, ProtocolVersion, ServerVersion,
};
use crate::io::{Input, LinkId, Output, Phase, TimerId};
use crate::lease::{self, OwnBeacons};
use crate::liveness::Liveness;
use crate::mesh::{LinkKnown, MeshBook};
use crate::msgbuf::MsgBuf;
use crate::query::Queries;
use crate::rebase::Rebase;
use crate::restart::Restart;
use crate::rules_gate::{self, RulesGate};
use crate::split::Split;

/// Largest amount by which an incoming stamp's `wall_ms` may lead this node's wall clock
/// (`now.wall_ms`). An event or beacon stamped further ahead closes its link with
/// "stamp too far in future" and is neither observed nor stored. Without this bound one peer
/// could push every clock in the mesh to `(u64::MAX, u32::MAX)` with a single event, after which
/// `Hlc::now` saturates and own stamps stop increasing. The bound is inclusive.
pub const MAX_FUTURE_SKEW_MS: u64 = 60_000;

/// Incarnations of one server above its self-confirmed one (or, with none confirmed, any not
/// excluded) that may have accepted events at once. Seq 1 of a further one is dropped
/// (`incarnations_dropped`) instead of being stored for good; it is fetched again by gap repair
/// once one of them is excluded or the server confirms a higher incarnation.
pub const MAX_UNCONFIRMED_INCARNATIONS: usize = 2;

/// Sans-IO mesh node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    cfg: NodeConfig,
    /// Effective network config: `state.network` once one applied, else
    /// `cfg.network`. Every membership, vote, hub and link lookup goes through it.
    network: NetworkConfig,
    /// The `state.network` that `network` was derived from.
    applied_network: Option<NetConfig>,
    /// Every server that was a member of any effective config this node ran with. Events of a
    /// former member are still accepted (their Exclude cutoff places or quarantines them);
    /// its beacons and messages are dropped without closing the link.
    known_servers: BTreeSet<ServerId>,
    me: OriginId,
    phase: Phase,
    halted: Option<String>,
    /// Last `Time` passed to `handle`.
    now: Time,
    hlc: Hlc,
    log: Log,
    links: BTreeMap<LinkId, Link>,
    own: OwnStream,
    delivery: Delivery,
    liveness: Liveness,
    acks: Acks,
    buffer: Buffer,
    /// Readmit bookkeeping and the snapshot fetch.
    rebase: Rebase,
    /// Join target and restart-detection bookkeeping.
    restart: Restart,
    /// Advertised `max_rules_version`s and activation bookkeeping.
    rules: RulesGate,
    /// Monotonic time of `Node::new`. Rules activation waits one reachability timeout from
    /// here, so the reachable set has had time to hear every lower member's beacons.
    started_mono_ns: u64,
    /// `LogCounters` of every log this node replaced (adoption, local rebuild), so the
    /// reported counters stay cumulative.
    carried: LogCounters,
    /// Rewinds plus rule-R rebuilds as of the last `sync_network` (L2: a config that goes back
    /// without one of them is counted in `network_downgrades`).
    #[serde(default)]
    reorders_at_sync: u64,
    /// Scheduled time of the next `Beacon` tick; each tick re-arms at this plus the interval, so
    /// a late timer does not shift the schedule.
    next_tick_at: u64,
    counters: NodeCounters,
    /// Service members (service-members.md): push `Output::Finalized` when W advances and `Output::FinalReset` when
    /// the log is replaced. Off by default (nothing else wants the copies).
    #[serde(default)]
    final_events: bool,
    /// Received client messages awaiting order and dependencies.
    msgbuf: MsgBuf,
    /// Reachable and caught up, as of the last tick; self always included.
    visible: BTreeSet<ServerId>,
    /// Incremented on every change of `visible`.
    visibility_epoch: u64,
    /// The servers whose users clients are shown (`Node::shown`), as of the end of the last call.
    #[serde(default)]
    shown: BTreeSet<ServerId>,
    /// The shown servers clients see linked (`Node::linked_servers`).
    #[serde(default)]
    linked: BTreeSet<ServerId>,
    /// Split bookkeeping: Partition and Merge emission, offers, blob fetch (`split.rs`).
    #[serde(default)]
    split: Split,
    /// Every side state this node held for a Merge, by hash. Kept like the archive (history invariant
    /// H): a rebuilt or restarted log replays the Merge and needs it again.
    #[serde(default)]
    blob_archive: BTreeMap<[u8; 32], SideState>,
    /// Addendum B: the latest digest entry and topology per origin, and the idle back-off clock (`mesh.rs`).
    #[serde(default)]
    mesh: MeshBook,
    /// The beacon interval the last own report announced (ms; 0 before the first tick).
    #[serde(default)]
    beacon_interval_ms: u64,
    /// Joining by snapshot (a ready peer can no longer replay what this node lacks); the fetch uses the
    /// adoption machinery while the phase stays `Joining`.
    #[serde(default)]
    snapshot_join: bool,
    /// The base of the snapshot this node loaded (joined or adopted by), which rule R rebuilds on
    /// (`Node::rebuild_from_history`).
    #[serde(default)]
    rebuild_base: Option<Box<crate::rebase::RebuildBase>>,
    /// Ready at genesis by `JoinGrace` (no ready peer answered in time), not by a join. Such a node may only have
    /// started before any member would link to it (an external member started before the signed config adding it):
    /// a ready peer whose history is ahead of its genesis sends it back to `Joining` (`rejoin_if_genesis_behind`).
    /// Cleared by every completed join.
    #[serde(default)]
    genesis_by_grace: bool,
    /// Ready by a join from ready peers that advertised no other server's events (`joined_network_history`): they
    /// may themselves have been Ready only by `JoinGrace`, so every ready peer is checked as the first one after a
    /// grace genesis is (`rejoin_if_genesis_behind`).
    #[serde(default)]
    joined_on_genesis: bool,
    /// Hydra: send times and announced stretch of the latest own beacons, for the node lease
    /// (`lease.rs`, `node/hydra.rs`).
    #[serde(default)]
    own_beacons: OwnBeacons,
    /// The remote query seen-set and this node's queries awaiting an answer (`query.rs`, `node/query.rs`).
    #[serde(default)]
    queries: Queries,
    /// Links held down, by peer, until a monotonic time (`node/link_ctl.rs`).
    #[serde(default)]
    held_down: BTreeMap<ServerId, u64>,
    /// Flap damping (`node/link_ctl.rs`): per peer, how many of its links this node closed as failing (idle, or not
    /// keeping up) in a row, and when the latest was.
    #[serde(default)]
    flaps: BTreeMap<ServerId, (u32, u64)>,
    /// Flap damping: per peer, the incarnation whose links failed (its count and hold are that incarnation's), and
    /// until when its links are held down (a monotonic time; 0: not held).
    #[serde(default)]
    flap_holds: BTreeMap<ServerId, (Incarnation, u64)>,
    /// Probe dials (`Output::ProbeDial`, `node/link_ctl.rs`): per peer, when the next one may go out and the interval
    /// after it.
    #[serde(default)]
    probes: BTreeMap<ServerId, (u64, u64)>,
    /// `Input::Shutdown` came: the links said goodbye, and new ones are closed.
    #[serde(default)]
    stopping: bool,
    /// The shell's failing dials, by peer (`Input::DialFailed`), for the link reports (`node/link_ctl.rs`).
    #[serde(default)]
    dials: BTreeMap<ServerId, DialReport>,
    /// Per peer without an established link, the wall time (ms) its last established link ended, for the link
    /// reports.
    #[serde(default)]
    link_down_since: BTreeMap<ServerId, u64>,
    /// Hydra: per member, its latest echo of our beacons from our own branch (`lease::Echoes`).
    #[serde(default)]
    lease_echoes: lease::Echoes,
    /// Hydra: per voting member and server, when its current echo first arrived (the takeover fence).
    #[serde(default)]
    view_seen: lease::ViewSeen,
    /// Hydra: owner, generation and domain of every Hydra session after the last state change
    /// (`node/hydra.rs`, `track_hydra_owners`).
    #[serde(default)]
    hydra_owners: BTreeMap<SessionId, (OriginId, Generation, BTreeSet<ServerId>)>,
    /// Hydra (final rule): sessions this server took over through a branch change, with the previous owner, the
    /// generation taken over and the promoting side's hubs (`lease::Takeover`, `hydra_fence_until`).
    #[serde(default)]
    hydra_takeovers: BTreeMap<SessionId, lease::Takeover>,
    /// Hydra: handoffs this server created (`HydraPromote`, its seq and the generation it promotes
    /// from) that its own state does not show yet (`hydra_fence_end`).
    #[serde(default)]
    hydra_handoffs: BTreeMap<SessionId, (u64, Generation)>,
    /// Hydra: the highest generation this node's state has shown per Hydra session (`hydra_fence_end`).
    #[serde(default)]
    hydra_high: BTreeMap<SessionId, Generation>,
    /// P10 border: own P10 batches awaiting a peer ack (backpressure) or not applied yet (`node/p10.rs`).
    #[serde(default)]
    p10: p10::P10Book,
    /// P10 gateway: since when (monotonic ns) its hub lease has held without a lapse; `None` while it does not hold,
    /// or on a server that is not the gateway (`Node::note_hub_lease`, the link gate's `LeaseSettling`). Handed over
    /// by a build without it: settled long ago (`Some(0)`, with `hub_lease_until` unknown), so a hot upgrade does not
    /// close a P10 link whose lease holds; the first lapse resets it as usual.
    #[serde(default = "settled_hub_lease")]
    hub_lease_since: Option<u64>,
    /// The hub lease's end as last computed (`Node::note_hub_lease`): it lapsed if a later input comes after it.
    #[serde(default = "unknown_hub_lease_end")]
    hub_lease_until: u64,
    /// When (monotonic ns) a snapshot last moved this node from one branch to another (`swap_log`). Its echoes on the
    /// old branch may still hold a gateway there leased (`lease.rs`), which no `Partition` waited out: the P10 link
    /// gate stays shut until that lease has certainly run out (`Node::p10_link_gate`).
    #[serde(default)]
    branch_moved_ns: Option<u64>,
    /// Per origin whose own `Partition` left this node out while this node's branch still has its server,
    /// its later events, held back from the log until this branch decides about that server (split-semantics.md
    /// "A split-off server's tail", `node/events.rs`).
    #[serde(default)]
    split_tails: BTreeMap<OriginId, events::SplitTail>,
    /// Per origin, the seqs of its events that came from the origin itself while foreign on this node's branch: not
    /// acked yet, acked once a `Merge` places them on this branch (`node/acks.rs`).
    #[serde(default)]
    foreign_unacked: BTreeMap<OriginId, BTreeSet<u64>>,
    /// The mesh protocol versions this node offers in its preamble: [`ProtocolRange::BUILD`], or another range in
    /// tests that link two "builds".
    #[serde(skip, default = "build_protocols")]
    protocols: ProtocolRange,
    /// The version string this node reports in its topology ([`Node::set_version`]); `None` until set.
    #[serde(skip)]
    version: Option<ServerVersion>,
    /// Scratch: messages released before a later event of the current `handle` call, with what the state held for
    /// them then (`node/messages.rs`, `release_before_insert`); drained by `release_messages`.
    #[serde(skip)]
    early: messages::Early,
    /// Per message the latest `handle` call delivered (`origin`, `msg_seq`), what the state held for it at its
    /// release where a later event of that call changed it (`Node::at_release`).
    #[serde(skip)]
    at_release: BTreeMap<(OriginId, u64), crate::io::AtRelease>,
    /// Scratch for `Output::StateChanged`, reset at the start of `handle`.
    changes: Changes,
    /// Scratch, drained at the end of `handle`.
    out: Vec<Output>,
    /// Since when (monotonic ns) the node is not ready, after it was (`node/stages.rs`); `None`: since it started.
    #[serde(default)]
    unready_since_mono_ns: Option<u64>,
    /// The operator notes of the current `handle` call (`Node::take_mesh_notes`), reset at its start.
    #[serde(skip)]
    notes: Vec<stages::MeshNote>,
}

/// What the current `handle` call did to the state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Changes {
    /// Events inserted with a non-error outcome, in insertion order.
    inserted: Vec<Event>,
    /// A snapshot was loaded or the log rebuilt from history.
    loaded: bool,
    /// An insert rewound, or applied other events than itself (held entries it released).
    rewound: bool,
    /// An inserted event was not applied as itself at the end of the log (held, unplaced, foreign, an inert fence).
    #[serde(default)]
    not_in_order: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Link {
    peer: ServerId,
    decoder: FrameDecoder,
    /// Peer's Hello; `Some` = established.
    hello: Option<Hello>,
    /// Monotonic time of the last inbound bytes (initially the `LinkUp` time); drives the idle
    /// timeout in `tick`.
    last_rx_mono_ns: u64,
    /// Monotonic `LinkUp` time; drives the Hello deadline in `tick`.
    up_mono_ns: u64,
    /// Wall time (ms) of the `LinkUp`; 0 for a link handed over by a build that did not record it.
    #[serde(default)]
    up_wall_ms: u64,
    /// Wall time (ms) the peer's Hello established the link; `None` before, and for a link handed over by a build that
    /// did not record it.
    #[serde(default)]
    established_wall_ms: Option<u64>,
    /// Addendum B: the beacons and topology revisions this link carried, either way (`mesh.rs`).
    #[serde(default)]
    known: LinkKnown,
    /// The prune horizon (`Hello::pruned`) of the last Hello this node sent on the link: what the peer knows it can
    /// no longer replay (`on_replay_request`).
    #[serde(default)]
    told_pruned: BTreeMap<OriginId, u64>,
    /// Since when the peer, reachable here, has been behind (`Node::peer_behind`); `None` while it is not. Drives
    /// the "peer not keeping up" timeout in `tick` (`close_idle_links`).
    #[serde(default)]
    behind_since_mono_ns: Option<u64>,
    /// The newest stamp (wall ms) of a beacon the peer sent on this link, its own or one it relayed, duplicates
    /// included: the peer had observed that stamp when it sent it (`Node::unconfirmed_absent`). 0: none yet.
    #[serde(default)]
    relayed_wall_ms: u64,
    /// In-band renegotiation of the link's protocol version (`node/renegotiation.rs`).
    #[serde(default)]
    renegotiation: renegotiation::Renegotiation,
    /// The link's stages for operators (`node/stages.rs`).
    #[serde(default)]
    stages: stages::LinkStages,
    /// The peer's message stream positions (frame kind 14, protocol 3 on; `msgbuf.rs`, "Peer positions"), the latest
    /// it sent; `None` before it sent any and on a link below protocol 3.
    #[serde(default)]
    msg_positions: Option<MsgPositions>,
}

impl Link {
    /// The protocol version this end encodes the link's frames at: the one the decoder reads, or while a switch this
    /// end accepted is pending, the version the link moves to. `None` before the preamble.
    fn send_version(&self) -> Option<ProtocolVersion> {
        self.decoder.switching_to().or(self.decoder.version())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OwnStream {
    /// Starts at 1.
    next_seq: u64,
    /// Next own message `msg_seq`; starts at 1.
    next_msg_seq: u64,
    /// The audit: the last `created.len()` events this node created, in seq order (every one under
    /// `NodeConfig::audit_own_events`, else none). One byte string of events in the handover blob (`event_bytes`).
    #[serde(with = "ircu3_core::event_bytes")]
    created: Vec<Event>,
}

impl OwnStream {
    /// Events created so far: the audit's `next`.
    fn created_count(&self) -> u64 {
        self.next_seq - 1
    }

    /// Seqs below the first event the audit still holds.
    fn audit_base(&self) -> u64 {
        self.created_count()
            .saturating_sub(self.created.len() as u64)
    }
}

/// Node-level counters, merged with `LogCounters` into the public `Counters`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
struct NodeCounters {
    bytes_sent: u64,
    bytes_received: u64,
    events_created: u64,
    /// `ReplayRequest`s sent, first requests and retries.
    gap_requests: u64,
    /// Dropped by delivery dedup; the log counts its own duplicates separately.
    duplicates_dropped: u64,
    /// Received events claiming our own origin with a seq we never created; dropped.
    forged_own_dropped: u64,
    /// Own events whose ack timeout fired before any peer acked them.
    confirm_timeouts: u64,
    /// Ticks with the log over `replay_buffer_max_events` and no origin left to exclude
    /// or with excluding not advancing the frontier past the base.
    buffer_over_limit_ticks: u64,
    /// Times the node entered `Adopting`.
    adoptions: u64,
    /// Snapshots adopted.
    snapshots_loaded: u64,
    /// Snapshot transfers that failed: broken chunk sequence, decode or load error, or hash
    /// mismatch (steps 1-4).
    snapshot_mismatches: u64,
    /// Snapshots discarded because re-entering an own-log event conflicted with them (design
    /// §7.7 step 5).
    reentry_conflicts: u64,
    /// Logs rebuilt from genesis over this node's full history after a base conflict (rule R).
    history_rebuilds: u64,
    /// Own fences not created because the own log rejected them.
    fences_withheld: u64,
    /// Events a snapshot re-entry skipped behind a per-origin gap.
    reentry_skipped: u64,
    msg_duplicates: u64,
    msg_overflow: u64,
    msg_gaps_skipped: u64,
    msg_dep_timeouts: u64,
    #[serde(default)]
    msg_hidden_timeouts: u64,
    #[serde(default)]
    msg_hold_dropped: u64,
    #[serde(default)]
    msg_hold_overflow: u64,
    msg_out_of_window: u64,
    msg_stale: u64,
    msg_local_dropped: u64,
    pending_dropped: u64,
    pending_expired: u64,
    #[serde(default)]
    incarnations_dropped: u64,
    #[serde(default)]
    unknown_origin_dropped: u64,
    #[serde(default)]
    network_downgrades: u64,
    #[serde(default)]
    partitions_emitted: u64,
    #[serde(default)]
    merges_emitted: u64,
    #[serde(default)]
    blobs_fetched: u64,
    #[serde(default)]
    blobs_served: u64,
    #[serde(default)]
    checkpoints_emitted: u64,
    #[serde(default)]
    snapshot_joins: u64,
    #[serde(default)]
    query_duplicates: u64,
    #[serde(default)]
    query_ttl_dropped: u64,
    #[serde(default)]
    query_timeouts: u64,
    #[serde(default)]
    query_replies_dropped: u64,
    #[serde(default)]
    links_held_down: u64,
    #[serde(default)]
    flap_holds: u64,
    #[serde(default)]
    probe_dials: u64,
    #[serde(default)]
    links_superseded: u64,
    #[serde(default)]
    genesis_rejoins: u64,
    #[serde(default)]
    stranded_rejoins: u64,
    #[serde(default)]
    split_tail_deferred: u64,
    #[serde(default)]
    service_refused_local: u64,
    #[serde(default)]
    protocol_mismatches: u64,
    #[serde(default)]
    protocol_switches: u64,
}

fn settled_hub_lease() -> Option<u64> {
    Some(0)
}

fn unknown_hub_lease_end() -> u64 {
    u64::MAX
}

fn build_protocols() -> ProtocolRange {
    ProtocolRange::BUILD
}

impl Node {
    pub fn new(config: NodeConfig, incarnation: Incarnation, now: Time) -> (Node, Vec<Output>) {
        let me = OriginId {
            server: config.server_id,
            incarnation,
        };
        let beacon_at = now
            .mono_ns
            .saturating_add(config.heartbeat_interval_ms.saturating_mul(1_000_000));
        let join_grace_at = now
            .mono_ns
            .saturating_add(config.join_grace_ms.saturating_mul(1_000_000));
        // The per-origin pending cap reuses `replay_buffer_max_events`.
        let delivery = Delivery::new(config.replay_buffer_max_events);
        let network = config.network.clone();
        let known_servers = network.member_ids();
        // An incarnation is the start time in ms, and receivers refuse an origin whose
        // incarnation is above its stamp (`implausible`): own stamps start at the incarnation,
        // even if the wall clock is behind it.
        let mut hlc = Hlc::new(me.server, me.incarnation);
        hlc.observe(&Stamp {
            wall_ms: incarnation.0,
            counter: 0,
            server: me.server,
            incarnation,
        });
        // Every node of a network pins the same admin key, so they share this genesis.
        let genesis = State::genesis(config.admin_key);
        let mut node = Node {
            cfg: config,
            network,
            applied_network: None,
            known_servers,
            me,
            // Joining on a genesis log until caught up with the ready peers, or until
            // `JoinGrace` fires without any.
            phase: Phase::Joining,
            halted: None,
            now,
            hlc,
            // The log follows this server's branch.
            log: Log::new(genesis)
                .with_own_server(me.server)
                .expect("an empty log loads"),
            links: BTreeMap::new(),
            own: OwnStream {
                next_seq: 1,
                next_msg_seq: 1,
                created: Vec::new(),
            },
            delivery,
            liveness: Liveness::default(),
            acks: Acks::default(),
            buffer: Buffer::default(),
            rebase: Rebase::default(),
            restart: Restart::default(),
            rules: RulesGate::default(),
            started_mono_ns: now.mono_ns,
            carried: LogCounters::default(),
            reorders_at_sync: 0,
            next_tick_at: beacon_at,
            counters: NodeCounters::default(),
            final_events: false,
            msgbuf: MsgBuf::default(),
            visible: BTreeSet::from([me.server]),
            visibility_epoch: 0,
            shown: BTreeSet::new(),
            linked: BTreeSet::new(),
            split: Split::default(),
            blob_archive: BTreeMap::new(),
            mesh: MeshBook::default(),
            beacon_interval_ms: 0,
            snapshot_join: false,
            rebuild_base: None,
            genesis_by_grace: false,
            joined_on_genesis: false,
            own_beacons: OwnBeacons::default(),
            queries: Queries::default(),
            held_down: BTreeMap::new(),
            flaps: BTreeMap::new(),
            flap_holds: BTreeMap::new(),
            probes: BTreeMap::new(),
            stopping: false,
            dials: BTreeMap::new(),
            link_down_since: BTreeMap::new(),
            lease_echoes: lease::Echoes::default(),
            view_seen: lease::ViewSeen::default(),
            hydra_owners: BTreeMap::new(),
            hydra_takeovers: BTreeMap::new(),
            hydra_handoffs: BTreeMap::new(),
            hydra_high: BTreeMap::new(),
            p10: p10::P10Book::default(),
            hub_lease_since: None,
            hub_lease_until: 0,
            branch_moved_ns: None,
            split_tails: BTreeMap::new(),
            foreign_unacked: BTreeMap::new(),
            protocols: ProtocolRange::BUILD,
            version: None,
            early: messages::Early::default(),
            at_release: BTreeMap::new(),
            changes: Changes::default(),
            out: Vec::new(),
            unready_since_mono_ns: None,
            notes: Vec::new(),
        };
        node.refresh_shown();
        let out = vec![
            Output::SetTimer {
                timer: TimerId::Beacon,
                at_mono_ns: beacon_at,
            },
            Output::SetTimer {
                timer: TimerId::JoinGrace,
                at_mono_ns: join_grace_at,
            },
        ];
        (node, out)
    }

    pub fn handle(&mut self, now: Time, input: Input) -> Vec<Output> {
        self.now = now;
        self.changes = Changes::default();
        self.notes.clear();
        // A log decoded from a handover blob carries no derived indexes: rebuilt at the first input (a size check
        // per state after that).
        self.log.sync_derived();
        let phase_before = self.phase;
        let halted_before = self.halted.is_some();
        // Addendum B: what ends the idle back-off (ingested and created events are checked below).
        let active = matches!(
            input,
            Input::LinkUp { .. }
                | Input::LinkDown { .. }
                | Input::Inject { .. }
                | Input::SendMessage { .. }
                | Input::ProposeNetworkConfig { .. }
        );
        match input {
            Input::LinkUp { link, peer } => self.on_link_up(link, peer),
            Input::LinkDown { link } => {
                if let Some(l) = self.links.remove(&link) {
                    self.note_link_gone(&l);
                    self.note_link_closed(&l, None);
                }
                self.delivery.on_link_down(link);
                self.rebase.on_link_down(link);
                self.split.check_fetch(self.now.mono_ns, Some(link));
                self.on_fetch_link_lost(link);
            }
            Input::Bytes { link, data } => self.on_bytes(link, &data),
            Input::TimerFired {
                timer: TimerId::GapRetry { origin },
            } => {
                let links = self.established();
                let expired = self.delivery.expired();
                let req = self.delivery.on_gap_retry(origin, &links);
                self.counters.pending_expired += self.delivery.expired() - expired;
                self.send_gap_request(req);
            }
            Input::TimerFired {
                timer: TimerId::Beacon,
            } => self.tick(),
            Input::TimerFired {
                timer: TimerId::AckTimeout { seq },
            } => self.on_ack_timeout(seq),
            Input::TimerFired {
                timer: TimerId::SnapshotTimeout,
            } => self.on_snapshot_timeout(),
            Input::TimerFired {
                timer: TimerId::JoinGrace,
            } => self.on_join_grace(),
            Input::Inject { request, op } => self.on_inject(request, op),
            Input::SendMessage {
                from,
                target,
                kind,
                text,
                tags,
            } => self.on_send_message(from, target, kind, text, tags),
            Input::ProposeNetworkConfig {
                request,
                config,
                signature,
                expect_head,
            } => self.on_propose_network(request, config, signature, expect_head),
            Input::Query { id, to, payload } => self.on_query_input(id, to, payload),
            Input::QueryReply { to, id, payload } => self.on_query_reply_input(to, id, payload),
            Input::LinkDial { request, peer } => self.on_link_dial(request, peer),
            Input::LinkDrop {
                request,
                peer,
                hold_ms,
            } => self.on_link_drop(request, peer, hold_ms),
            Input::DialFailed { peer, step, error } => self.on_dial_failed(peer, step, &error),
            Input::DialCleared { peer } => {
                self.dials.remove(&peer);
            }
            Input::Shutdown => self.on_shutdown(),
        }
        self.sync_split();
        self.ack_no_longer_foreign();
        self.sync_network();
        self.check_own_membership();
        if active || !self.changes.inserted.is_empty() || self.changes.loaded {
            self.wake();
        }
        if !self.changes.inserted.is_empty() || self.changes.loaded {
            self.track_hydra_owners();
            self.p10_prune_applied();
            self.refresh_shown();
        }
        self.note_hub_lease();
        self.notify_state_change(phase_before);
        self.note_stages(phase_before, halted_before);
        // After `StateChanged`, so a client sees the state a message depends on (e.g. its
        // sender's JOIN) before the message itself. This one call covers every point design
        // §4.1 names (after an offer, after each ingest batch, every tick).
        self.release_messages();
        let sent: u64 = self
            .out
            .iter()
            .map(|o| match o {
                Output::Send { data, .. } => data.len() as u64,
                _ => 0,
            })
            .sum();
        self.counters.bytes_sent += sent;
        std::mem::take(&mut self.out)
    }

    /// The config this node runs with.
    pub fn config(&self) -> &NodeConfig {
        &self.cfg
    }

    /// Runs on `config` from now on (a hot-reload handover restoring the node on freshly loaded config). The caller
    /// checks that the identity is unchanged (server id and name, network name, pinned admin key). Until a signed
    /// network config applied, the effective network is the start-up one and follows `config.network`; its members
    /// are remembered as known. Links are not touched here.
    pub fn replace_config(&mut self, config: NodeConfig) {
        debug_assert_eq!(
            config.server_id, self.me.server,
            "identity checked by the caller"
        );
        if self.applied_network.is_none() {
            self.network = config.network.clone();
            self.known_servers.extend(self.network.member_ids());
        }
        self.cfg = config;
        self.refresh_shown();
        // Design §8.3: a node that halted on a rules version above its maximum is upgraded out of the halt by a
        // config (a binary) that supports the active version. It kept ingesting, relaying and acking while halted,
        // so its state is current; it acts again from its next tick.
        if self.halted.as_deref().is_some_and(|msg| {
            rules_gate::halt_lifted(
                msg,
                self.log.state().rules_version,
                self.cfg.max_rules_version,
            )
        }) {
            self.halted = None;
        }
    }

    pub fn origin(&self) -> OriginId {
        self.me
    }

    /// The merged state, by reference (no copy, unlike [`Node::snapshot`]).
    pub fn state(&self) -> &State {
        self.log.state()
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// A side state (a `Merge` blob) this node holds, by hash: the client layer recomputes a Merge's
    /// kills and Net Riders from them (split-semantics.md).
    pub fn side_state(&self, hash: &[u8; 32]) -> Option<&SideState> {
        self.blob_archive.get(hash).or_else(|| self.log.blob(hash))
    }

    /// The effective network config: the applied signed config (`state.network`) if any, else
    /// the configured one.
    pub fn network(&self) -> &NetworkConfig {
        &self.network
    }

    /// The **final** state: the log's base, folded at or below the watermark W and never rewound (the state as of
    /// [`Node::final_frontier`]). Only a new log (a snapshot join, an adoption, a rule-R rebuild) replaces it, which
    /// [`Output::FinalReset`] reports when final events are on.
    pub fn final_state(&self) -> &ircu3_core::state::State {
        self.log.base_state()
    }

    /// The final position: every event stamped at or below it that this node holds is folded into
    /// [`Node::final_state`].
    pub fn final_frontier(&self) -> ircu3_core::hlc::Stamp {
        self.log.base_frontier()
    }

    /// Turns `Output::Finalized` and `Output::FinalReset` on or off (service members, service-members.md).
    pub fn set_final_events(&mut self, on: bool) {
        self.final_events = on;
    }

    /// The mesh protocol versions this node offers on links that come up from now on: [`ProtocolRange::BUILD`]
    /// unless changed here. A simulator plays an older build with a narrower range (a mixed-version mesh during a
    /// rolling upgrade). Not kept across a handover: the restored node offers its own build's range again, as the
    /// upgraded binary would.
    pub fn set_protocols(&mut self, protocols: ProtocolRange) {
        self.protocols = protocols;
    }

    /// The mesh protocol versions this node offers ([`Node::set_protocols`]).
    pub fn protocols(&self) -> ProtocolRange {
        self.protocols
    }

    /// The version string this node reports in its topology from its next beacon on (`frame::Topology::version`):
    /// the server's IRC `351` version. A change raises the topology's revision, so every server learns it. Not kept
    /// across a handover: the restored node reports what its new build sets.
    pub fn set_version(&mut self, version: Option<ServerVersion>) {
        self.version = version;
    }

    /// The version string this node reports ([`Node::set_version`]).
    pub fn version(&self) -> Option<&ServerVersion> {
        self.version.as_ref()
    }

    /// `phase() == Phase::Ready`.
    pub fn ready(&self) -> bool {
        self.phase == Phase::Ready
    }

    /// Why the node halted for good (a network config it could not adopt, or its server removed from the network);
    /// `None` while it runs.
    pub fn halted(&self) -> Option<&str> {
        self.halted.as_deref()
    }

    /// Links whose peer `Hello` was received.
    pub fn established_links(&self) -> u64 {
        self.links.values().filter(|l| l.hello.is_some()).count() as u64
    }

    /// Peers of the links whose `Hello` was received.
    pub fn linked_peers(&self) -> BTreeSet<ServerId> {
        self.links
            .values()
            .filter(|l| l.hello.is_some())
            .map(|l| l.peer)
            .collect()
    }

    /// End of `handle`: `StateChanged` if this call inserted an event with a non-error outcome
    /// or loaded a snapshot. `full` if an insert rewound, a snapshot was
    /// loaded or the phase changed.
    fn notify_state_change(&mut self, phase_before: Phase) {
        let changes = std::mem::take(&mut self.changes);
        if changes.inserted.is_empty() && !changes.loaded {
            return;
        }
        let full = changes.rewound || changes.loaded || self.phase != phase_before;
        self.out.push(Output::StateChanged {
            inserted: changes.inserted,
            full,
            in_order: !full && !changes.not_in_order,
        });
    }

    /// `Log::insert`, recording the outcome for `StateChanged`.
    fn log_insert(&mut self, e: &Event) -> InsertOutcome {
        self.release_before_insert();
        let before = applied_entries(&self.log);
        let events_before = self.log.counters().events_applied;
        let outcome = self.log.insert(e.clone());
        let applied = applied_entries(&self.log) - before;
        let events_applied = self.log.counters().events_applied - events_before;
        match outcome {
            InsertOutcome::Applied
            | InsertOutcome::Held
            | InsertOutcome::Unplaced
            | InsertOutcome::Foreign => {
                // Anything but the event itself applied (a stall it resolved released held entries): the state
                // differs by more than `inserted`.
                let own = u64::from(outcome == InsertOutcome::Applied);
                if applied != own {
                    self.changes.rewound = true;
                }
                if outcome != InsertOutcome::Applied || events_applied != 1 {
                    self.changes.not_in_order = true;
                }
                self.changes.inserted.push(e.clone());
            }
            InsertOutcome::Rewound { .. } => {
                self.changes.rewound = true;
                self.changes.inserted.push(e.clone());
            }
            InsertOutcome::Duplicate
            | InsertOutcome::BelowBase
            | InsertOutcome::BaseConflict { .. }
            | InsertOutcome::KeyCollision => {}
        }
        outcome
    }
}

/// Entries the log has gone through (applied, or skipped as inert fences): what one insert moved it on by.
fn applied_entries(log: &Log) -> u64 {
    let c = log.counters();
    c.events_applied + c.inert_fences + c.inert_branch_fences
}

mod acks;
mod activation;
mod beacons;
mod events;
mod heal;
mod hydra;
mod inject;
mod introspect;
mod link_ctl;
mod links;
mod messages;
mod network;
mod p10;
mod parity;
mod query;
mod rebuild;
mod renegotiation;
mod resume;
mod service;
mod stages;
mod tick;
mod visibility;

use introspect::sum_log_counters;

pub use heal::Footprint;
pub use hydra::HydraRefusal;
pub use link_ctl::{FLAP_FORGET_MS, FLAP_HOLD_BASE_MS, FLAP_HOLD_MAX_MS};
pub use p10::{
    MAX_P10_BACKLOG, MAX_P10_BATCH_BYTES, MAX_P10_BATCH_OPS, P10_BACKLOG_HIGH, P10LinkGate,
    P10Refusal,
};
pub use parity::ParityRefusal;
pub use resume::ResumeRefusal;
pub use service::{INVALID_ACCOUNT_REFUSED, SERVER_BURST_JOIN_REFUSED, SERVER_INVITE_REFUSED};
pub use stages::MeshNote;

#[cfg(test)]
mod tests;
