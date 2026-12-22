//! Simulated world: nodes, virtual clocks, event queue and per-seed determinism.
//!
//! Each simulated node is an `irc::Server` hosting its mesh `Node`: node inputs go in as
//! `ServerInput::Node`, node outputs come back as `ServerOutput::Node`, and simulated IRC clients
//! (`client_open`/`client_send`/`client_take_lines`/`client_close`) talk to the server in-process,
//! without latency. All randomness comes from one `ChaCha8Rng` seeded from the seed; the queue is a
//! `BTreeMap` keyed by `(at_ns, seq_no)` with a monotonic `seq_no`, so the order of every delivery
//! is total and a seed fully determines a run.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::IpAddr;

use ircu3_core::encoding::{encode, hash_bytes};
use ircu3_core::event::Event;
use ircu3_core::ids::{Incarnation, OriginId, ServerId, Time};
use ircu3_irc::config::{HisConfig, ResumeConfig, ServerConfig};
use ircu3_irc::handover;
use ircu3_irc::ipcheck::IpMask;
use ircu3_irc::lookup::{LookupConfig, LookupRequest, LookupResult, WebircRequest, WebircResult};
use ircu3_irc::oper::{OperBlock, OperResult};
use ircu3_irc::remote::AccountLookupResult;
use ircu3_irc::sasl::{AuthRequest, AuthResult};
use ircu3_irc::server::{ConnId, PeerInfo, Server, ServerInput, ServerOutput, ServerTimer};
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, NodeConfig, Role};
use ircu3_node::frame::ProtocolRange;
use ircu3_node::io::{
    AuditPage, InjectOp, Input, LinkId, Message, NodeSnapshot, Output, RequestId, TimerId,
};
use ircu3_node::node::Node;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;

use crate::net::{self, LinkKey, Net, link_key};

/// A node to place in the world.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimNodeSpec {
    pub name: String,
    pub config: NodeConfig,
}

/// The first terminal output for an injected request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InjectOutcome {
    Confirmed { origin: OriginId, seq: u64 },
    Timeout { origin: OriginId, seq: u64 },
    Refused { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorldError {
    UnknownNode(String),
    /// The node is killed.
    NodeDown(String),
    /// A handover failed to encode, decode or restore the server.
    Handover(String),
    /// Not a mesh version string ([`World::set_version`]).
    InvalidVersion(String),
}

impl fmt::Display for WorldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WorldError::UnknownNode(name) => write!(f, "unknown sim node {name:?}"),
            WorldError::NodeDown(name) => write!(f, "sim node {name:?} is down"),
            WorldError::Handover(e) => write!(f, "handover failed: {e}"),
            WorldError::InvalidVersion(v) => write!(f, "not a version string: {v:?}"),
        }
    }
}

impl std::error::Error for WorldError {}

/// Network config for a plain topology: every member a hub at `<name>:7000` with a fake
/// (all-zero) certificate fingerprint.
///
/// A test convenience: every member is a hub. Topologies with other roles build their own
/// `NodeConfig`s and pass them in through `SimNodeSpec::config`.
pub fn network_config(members: &[(String, ServerId)], links: &[(String, String)]) -> NetworkConfig {
    NetworkConfig {
        name: "simnet".to_string(),
        casemapping: "rfc1459".to_string(),
        members: members
            .iter()
            .map(|(name, id)| Member {
                name: name.clone(),
                id: *id,
                role: Role::Hub,
                address: Some(format!("{name}:7000")),
                cert_sha256: vec!["0".repeat(64)],
                key_sha256: Vec::new(),
                votes: None,
                client_address: None,
            })
            .collect(),
        links: links
            .iter()
            .map(|(a, b)| LinkSpec {
                a: a.clone(),
                b: b.clone(),
            })
            .collect(),
    }
}

/// How far ahead of now a connection's scheduled deliveries must lie for a probe dial to replace it
/// ([`World::probe_link`]).
const PROBE_STALL_NS: u64 = 2_000_000_000;

/// One `SimNodeSpec` per member, each with default tunables over `network_config`, but soft splits ending right after
/// their `Partition` (`netsplit_delay_ms` 0).
///
/// A test convenience with the same all-hub topology as `network_config`; roles other than hub
/// come in through `SimNodeSpec::config`.
pub fn node_specs(members: &[(String, ServerId)], links: &[(String, String)]) -> Vec<SimNodeSpec> {
    let network = network_config(members, links);
    members
        .iter()
        .map(|(name, id)| SimNodeSpec {
            name: name.clone(),
            // A split shows clients IRCu's netsplit right after the Partition, not after the stage 2 timer: the tests
            // built on these specs check what clients see of splits. Tests of the timer build their own configs.
            config: NodeConfig {
                netsplit_delay_ms: Some(0),
                ..NodeConfig::with_defaults(name, *id, network.clone())
            },
        })
        .collect()
}

/// The accounts of `WorldOptions::default()`: SASL PLAIN `(account, password)` pairs.
pub const DEFAULT_ACCOUNTS: [(&str, &str); 3] = [
    ("alice", "alice-secret"),
    ("bob", "bob-secret"),
    ("carol", "carol-secret"),
];

/// Sweep interval of the simulated servers (faster than the 1 s default, so client timers and
/// deferred view flushes act promptly in virtual time).
pub const SIM_SWEEP_INTERVAL_MS: u64 = 250;

/// Opt-in world behaviours. The default adds no behaviour of its own (no chunk splitting, the
/// `DEFAULT_ACCOUNTS`), but traces still differ from those before servers hosted the nodes: the
/// trace hash now also covers server sweeps and client inputs (see `trace_bytes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldOptions {
    /// Split each `Output::Send` into 1-4 chunks at seeded random boundaries, delivered FIFO at
    /// the same instant, to exercise the receivers' frame decoders.
    pub split_chunks: bool,
    /// Account name -> password: answers the servers' SASL PLAIN `AuthRequest`s. The default
    /// holds `DEFAULT_ACCOUNTS`.
    pub accounts: BTreeMap<String, String>,
    /// Run the servers with IRCu's head-in-sand defaults (`HisConfig::ircu`); off by default, so
    /// sim clients see the mesh's servers (`sim_server_config`).
    pub his: bool,
    /// Run the servers with IRCu's client input lag (`FloodConfig::client_throttle`); off by default, since scripted
    /// clients send many lines at one instant.
    pub input_lag: bool,
    /// A deterministic fake resolver and identd: `Some` turns the servers' DNS and ident lookups on (IRCu's defaults,
    /// `LookupConfig::IRCU`) and answers them from here; `None` (the default) leaves lookups off.
    pub lookup: Option<SimLookup>,
    /// `[[webirc]]` blocks the world checks `WEBIRC` against; none by default (every `WEBIRC` is refused).
    pub webirc: Vec<SimWebirc>,
    /// `[[oper]]` blocks every server gets; none by default. The world stands in for argon2: a block's
    /// `password_hash` is the password itself, compared verbatim.
    pub opers: Vec<OperBlock>,
    /// IRCu's `CONNEXIT_NOTICES` on every server (off by default, as IRCu).
    pub connexit_notices: bool,
    /// Session resumption on every server (resume.md); off by default, as ircd's.
    pub resume: ResumeConfig,
    /// IRCu's `CONFIG_OPERCMDS` on every server (off by default, as IRCu): global `GLINE`/`JUPE`, `OPMODE`, `CLEARMODE`.
    pub config_opercmds: bool,
    /// service-members.md: every server sends SASL to this service member (`ServerConfig::sasl_service`)
    /// instead of answering from `accounts`, and offers `EXTERNAL` too; `None` by default.
    pub sasl_service: Option<String>,
    /// Every server relays SASL to the P10 services through the border (`ServerConfig::sasl_p10`); off by default.
    pub sasl_p10: bool,
    /// Nodes with a policy backend for service members' account lookups (`ServerConfig::account_lookup`), by name:
    /// the accounts it knows (name to id), answered at once, case-insensitively, with the name as listed. Other nodes
    /// have none (the default).
    pub account_backends: BTreeMap<String, BTreeMap<String, u64>>,
    /// Nodes that play a build of other mesh protocol versions (`Node::set_protocols`), by name, for a mixed-version
    /// mesh as in a rolling upgrade; the others speak this build's (the default). Applied at every boot (the start
    /// and every restart); a [`World::handover`] restores this build's versions, as a hot upgrade to it would.
    pub protocols: BTreeMap<String, ProtocolRange>,
}

/// The fake resolver and identd of [`WorldOptions::lookup`]. An address without an entry never answers (the server
/// gives up after its timeout). Sim client addresses come from [`sim_client_ip`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SimLookup {
    /// Reverse DNS by client address: the PTR name and the forward (A/AAAA) addresses of that name; `None`: no name.
    pub dns: BTreeMap<IpAddr, Option<(String, Vec<IpAddr>)>>,
    /// Ident by client address: the `USERID`; `None`: no ident response.
    pub ident: BTreeMap<IpAddr, Option<String>>,
    /// Every answer arrives this long after the request (virtual time).
    pub delay_ms: u64,
    /// The servers' `LookupConfig::max_inflight`; `None`: the default (256).
    pub max_inflight: Option<usize>,
}

/// One `[[webirc]]` block of [`WorldOptions::webirc`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimWebirc {
    /// Gateway addresses (`addr` or `addr/bits`).
    pub hosts: Vec<String>,
    pub password: String,
    pub description: Option<String>,
}

/// The peer address the world gives client connection `conn`.
pub fn sim_client_ip(conn: ConnId) -> String {
    let n = conn.0;
    format!("10.{}.{}.{}", (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff)
}

impl Default for WorldOptions {
    fn default() -> WorldOptions {
        WorldOptions {
            split_chunks: false,
            accounts: DEFAULT_ACCOUNTS
                .iter()
                .map(|(a, p)| (a.to_string(), p.to_string()))
                .collect(),
            his: false,
            input_lag: false,
            lookup: None,
            webirc: Vec::new(),
            opers: Vec::new(),
            connexit_notices: false,
            resume: ResumeConfig::default(),
            config_opercmds: false,
            sasl_service: None,
            sasl_p10: false,
            account_backends: BTreeMap::new(),
            protocols: BTreeMap::new(),
        }
    }
}

/// The `ServerConfig` the world gives a node: its member's client-facing name (`netconfig::client_server_name`), the
/// sim sweep interval, no head-in-sand and no IRCu input lag (a test network shows its servers, as the harness's
/// rendered `node.toml`s, and scripted clients send many lines at one instant; the flood limits are tested in the
/// irc crate; `WorldOptions::his` restores IRCu's head-in-sand default).
pub fn sim_server_config(config: &NodeConfig) -> ServerConfig {
    let network = &config.network.name;
    let name = ircu3_core::netconfig::client_server_name(&config.server_name, network);
    let mut cfg = ServerConfig::new(&name, network);
    cfg.sweep_interval_ms = SIM_SWEEP_INTERVAL_MS;
    cfg.his = HisConfig::off(network);
    cfg.flood.client_throttle = false;
    cfg
}

#[derive(Debug)]
struct SimNode {
    server_id: ServerId,
    /// `None` while killed.
    server: Option<Server>,
    incarnation: Incarnation,
    skew_ms: i64,
    delay_ms: u64,
    paused: bool,
    /// Inputs deferred while paused, in arrival order.
    pending: VecDeque<ServerInput>,
    /// Armed timers and their queue keys.
    timers: BTreeMap<ServerTimer, (u64, u64)>,
}

/// One simulated client connection.
#[derive(Debug)]
struct SimClient {
    node: String,
    /// Bytes after the last complete line.
    partial: Vec<u8>,
    /// Complete lines not yet taken, without the line terminator.
    lines: Vec<String>,
    /// Why the connection closed, once it has.
    closed: Option<String>,
    /// Bytes the server sent as a net merge's burst (`ServerOutput::ClientSend::burst`).
    burst_bytes: u64,
    /// The server paused reading (`ServerOutput::ClientReadGate`, the flood throttle): sent bytes wait in `held`.
    paused: bool,
    held: Vec<u8>,
}

// `Client` carries a whole `ServerInput` (a proposed network config among them); a queue entry's size does not
// matter in the simulator.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
enum Scheduled {
    Bytes {
        to: String,
        link: LinkId,
        data: Vec<u8>,
    },
    Timer {
        node: String,
        timer: ServerTimer,
    },
    Redial {
        key: LinkKey,
    },
    /// The sender's host gives up on connection `link` (write stalled or queue overflow on a rate-limited
    /// direction, `net::Backlog`): both nodes see `LinkDown`, and the link is re-dialed later.
    LinkFail {
        link: LinkId,
    },
    /// A node's probe dial (`Output::ProbeDial`) of the link: the silent connection is replaced by a fresh one.
    Probe {
        key: LinkKey,
    },
    /// A client-side input (auth answer, transport close) for the server of `node`.
    Client {
        node: String,
        input: ServerInput,
    },
    /// A line of the border's P10 link arrives at the attached peer (`world/p10.rs`).
    P10ToPeer {
        link: ircu3_irc::p10link::P10LinkId,
        line: String,
    },
    /// The border's `Close` of its P10 link is carried out.
    P10Close {
        link: ircu3_irc::p10link::P10LinkId,
        reason: String,
    },
    /// The host dials the P10 peer from the configured border.
    P10Dial,
}

/// Bytes held in a black-holed direction: the sender's link id and the chunk.
type HeldChunk = (LinkId, Vec<u8>);

/// The deterministic simulated world.
#[derive(Debug)]
pub struct World {
    rng: ChaCha8Rng,
    options: WorldOptions,
    /// Global monotonic clock; global wall = `START_WALL_MS + now_ns / 1e6`.
    now_ns: u64,
    nodes: BTreeMap<String, SimNode>,
    net: Net,
    queue: BTreeMap<(u64, u64), Scheduled>,
    next_seq_no: u64,
    next_request: u64,
    /// `Bytes` entries in `queue`.
    in_flight: usize,
    requests: BTreeMap<RequestId, Vec<Output>>,
    created: Vec<Event>,
    /// Every `Output::Deliver` message per node name, in delivery order, across incarnations.
    delivered: BTreeMap<String, Vec<Message>>,
    /// Per node name, `Output::StateChanged::inserted` events not yet taken by `take_inserted`,
    /// in insertion order, across incarnations.
    inserted: BTreeMap<String, Vec<Event>>,
    /// Every `Output::Query`, `QueryReply` and `QueryTimeout` per node name, in order, across incarnations.
    queries: BTreeMap<String, Vec<Output>>,
    /// Every `ServerOutput::Rehash`, `Restart` and `Die` per node name (operator commands; the sim acts on none).
    host_controls: BTreeMap<String, Vec<ServerOutput>>,
    /// Every `ServerOutput::Service` event per node name, in order, across incarnations (service members).
    service_events: BTreeMap<String, Vec<ircu3_irc::server::ServiceEvent>>,
    /// The fake services answering for service-member nodes (`attach_fake_service`), by node name.
    fake_services: BTreeMap<String, crate::service::FakeService>,
    clients: BTreeMap<ConnId, SimClient>,
    next_conn: u64,
    /// Directions `(from, to)` whose bytes on the direct link are dropped (`drop_one_way`).
    one_way: BTreeSet<(String, String)>,
    /// Impaired directions `(from, to)` of direct links (`impair`).
    impaired: BTreeMap<(String, String), net::Impairment>,
    /// Bytes sent into a black hole without an end (`blackhole`), per direction `(from, to)`, with the sender's link
    /// id: held until `release_blackhole`, as a TCP stream that retransmits until the path comes back.
    held: BTreeMap<(String, String), Vec<HeldChunk>>,
    /// Connections the senders' hosts gave up on (`Scheduled::LinkFail`).
    link_failures: u64,
    /// Most bytes ever queued at a sender of a rate-limited direction (`net::Backlog`).
    max_backlog_bytes: u64,
    /// Sends over direct links are recorded in `sends` (`record_sends`).
    recording_sends: bool,
    /// Per direction `(from, to)`: (sent, arrival) of each send since `record_sends`, in send order.
    sends: BTreeMap<(String, String), Vec<(u64, u64)>>,
    /// The attached P10 tree and its link (`attach_p10_peer`).
    p10: Option<Box<p10::P10Host>>,
    trace: [u8; 32],
    /// Every delivered input with its delivery time, for tests.
    #[cfg(test)]
    log: Vec<(u64, String, Input)>,
}

impl World {
    /// 2026-01-01T00:00:00Z.
    pub const START_WALL_MS: u64 = 1_767_225_600_000;

    /// Builds the world at t=0 with every link up. Panics on an invalid spec (invalid node
    /// config, duplicate node name, link naming an unknown node, self-link).
    ///
    /// The world is a cold network start: there is no history to join, so every node starts
    /// at genesis (its `JoinGrace` is delivered at once instead of after `join_grace_ms`).
    /// Nodes started later by `restart` join the running network as usual.
    pub fn new(seed: u64, nodes: Vec<SimNodeSpec>, links: Vec<(String, String)>) -> World {
        World::with_options(seed, nodes, links, WorldOptions::default())
    }

    /// `new` with opt-in behaviours (see `WorldOptions`).
    pub fn with_options(
        seed: u64,
        nodes: Vec<SimNodeSpec>,
        links: Vec<(String, String)>,
        options: WorldOptions,
    ) -> World {
        let mut keys = Vec::new();
        for (a, b) in &links {
            assert_ne!(a, b, "self-link on sim node {a:?}");
            for end in [a, b] {
                assert!(
                    nodes.iter().any(|n| &n.name == end),
                    "link names unknown sim node {end:?}"
                );
            }
            keys.push(link_key(a, b));
        }
        let mut world = World {
            rng: ChaCha8Rng::seed_from_u64(seed),
            options,
            now_ns: 0,
            nodes: BTreeMap::new(),
            net: Net::new(keys),
            queue: BTreeMap::new(),
            next_seq_no: 0,
            next_request: 1,
            in_flight: 0,
            requests: BTreeMap::new(),
            created: Vec::new(),
            delivered: BTreeMap::new(),
            inserted: BTreeMap::new(),
            queries: BTreeMap::new(),
            host_controls: BTreeMap::new(),
            service_events: BTreeMap::new(),
            fake_services: BTreeMap::new(),
            clients: BTreeMap::new(),
            next_conn: 1,
            one_way: BTreeSet::new(),
            impaired: BTreeMap::new(),
            held: BTreeMap::new(),
            link_failures: 0,
            max_backlog_bytes: 0,
            recording_sends: false,
            sends: BTreeMap::new(),
            p10: None,
            trace: [0; 32],
            #[cfg(test)]
            log: Vec::new(),
        };
        let mut specs = BTreeMap::new();
        for spec in nodes {
            if let Err(e) = spec.config.validate() {
                panic!("sim node {:?}: {e}", spec.name);
            }
            let name = spec.name.clone();
            assert!(
                specs.insert(name.clone(), spec).is_none(),
                "duplicate sim node {name:?}"
            );
        }
        for (name, spec) in specs {
            world.nodes.insert(
                name.clone(),
                SimNode {
                    server_id: spec.config.server_id,
                    server: None,
                    incarnation: Incarnation(0),
                    skew_ms: 0,
                    delay_ms: 0,
                    paused: false,
                    pending: VecDeque::new(),
                    timers: BTreeMap::new(),
                },
            );
            world.boot(&name, spec.config);
            world.deliver(
                &name,
                ServerInput::Node(Input::TimerFired {
                    timer: TimerId::JoinGrace,
                }),
            );
        }
        world.reconcile_all();
        world
    }

    /// Builds a world from a plain topology via `node_specs`.
    pub fn from_topology(
        seed: u64,
        members: Vec<(String, ServerId)>,
        links: Vec<(String, String)>,
    ) -> World {
        let specs = node_specs(&members, &links);
        World::new(seed, specs, links)
    }

    /// Global, unskewed time.
    pub fn now(&self) -> Time {
        Time {
            wall_ms: Self::START_WALL_MS + self.now_ns / 1_000_000,
            mono_ns: self.now_ns,
        }
    }

    /// The time `name` sees: global wall plus its skew; mono is global.
    pub fn node_time(&self, name: &str) -> Option<Time> {
        let sn = self.nodes.get(name)?;
        Some(self.skewed(sn.skew_ms))
    }

    fn skewed(&self, skew_ms: i64) -> Time {
        let global = self.now();
        Time {
            wall_ms: global.wall_ms.saturating_add_signed(skew_ms),
            mono_ns: global.mono_ns,
        }
    }

    /// Executes the earliest scheduled item; false if the queue is empty.
    pub fn step(&mut self) -> bool {
        let Some(((at, _), item)) = self.queue.pop_first() else {
            return false;
        };
        self.now_ns = self.now_ns.max(at);
        match item {
            Scheduled::Bytes { to, link, data } => {
                self.in_flight -= 1;
                self.deliver(&to, ServerInput::Node(Input::Bytes { link, data }));
            }
            Scheduled::Timer { node, timer } => {
                if let Some(sn) = self.nodes.get_mut(&node) {
                    sn.timers.remove(&timer);
                }
                // While paused, a fired timer joins `pending` in firing order, behind earlier inputs.
                let input = match timer {
                    ServerTimer::Node(timer) => ServerInput::Node(Input::TimerFired { timer }),
                    ServerTimer::Sweep => ServerInput::Sweep,
                };
                self.deliver(&node, input);
            }
            Scheduled::Redial { key } => self.reconcile_link(&key),
            Scheduled::LinkFail { link } => self.link_failed(link),
            Scheduled::Probe { key } => self.probe_link(&key),
            Scheduled::Client { node, input } => self.deliver(&node, input),
            Scheduled::P10ToPeer { link, line } => self.p10_to_peer(link, &line),
            Scheduled::P10Close { link, reason } => self.p10_closed(link, &reason),
            Scheduled::P10Dial => self.p10_dial(),
        }
        self.reconcile_p10();
        self.check_p10_links();
        true
    }

    /// Monotonic time of the earliest scheduled item (what the next `step` executes), if any.
    pub fn next_scheduled_ns(&self) -> Option<u64> {
        self.queue.first_key_value().map(|(&(at, _), _)| at)
    }

    /// Executes everything scheduled at or before `mono_ns`, then advances the clock to it.
    pub fn run_until(&mut self, mono_ns: u64) {
        while let Some((&(at, _), _)) = self.queue.first_key_value()
            && at <= mono_ns
        {
            self.step();
        }
        self.now_ns = self.now_ns.max(mono_ns);
    }

    pub fn run_for_ms(&mut self, ms: u64) {
        self.run_until(self.now_ns.saturating_add(ms.saturating_mul(1_000_000)));
    }

    /// Runs until no bytes are in flight, for at most `max_ns` of virtual time from now. Timers
    /// do not count (periodic timers never quiesce). True if quiet was reached.
    pub fn run_until_quiet(&mut self, max_ns: u64) -> bool {
        let deadline = self.now_ns.saturating_add(max_ns);
        while self.in_flight > 0 {
            match self.queue.first_key_value() {
                Some((&(at, _), _)) if at <= deadline => {
                    self.step();
                }
                _ => {
                    self.now_ns = self.now_ns.max(deadline);
                    return false;
                }
            }
        }
        true
    }

    /// Bytes scheduled for delivery and not yet delivered.
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// Delivers `Input::Inject` to `name` now. A killed node yields `Refused`.
    pub fn inject(&mut self, name: &str, op: InjectOp) -> Result<RequestId, WorldError> {
        let Some(sn) = self.nodes.get(name) else {
            return Err(WorldError::UnknownNode(name.to_string()));
        };
        let request = RequestId(self.next_request);
        self.next_request += 1;
        if sn.server.is_none() {
            self.record(
                request,
                Output::Refused {
                    request,
                    reason: "node is down".to_string(),
                },
            );
        } else {
            self.deliver(name, ServerInput::Node(Input::Inject { request, op }));
        }
        Ok(request)
    }

    /// The first terminal output (`Confirmed`, `ConfirmTimeout` or `Refused`) for `request`.
    pub fn inject_outcome(&self, request: RequestId) -> Option<InjectOutcome> {
        self.outputs_for(request).iter().find_map(|o| match o {
            Output::Confirmed { origin, seq, .. } => Some(InjectOutcome::Confirmed {
                origin: *origin,
                seq: *seq,
            }),
            Output::ConfirmTimeout { origin, seq, .. } => Some(InjectOutcome::Timeout {
                origin: *origin,
                seq: *seq,
            }),
            Output::Refused { reason, .. } => Some(InjectOutcome::Refused {
                reason: reason.clone(),
            }),
            _ => None,
        })
    }

    /// Every request-tagged output (`Created`, `Confirmed`, `ConfirmTimeout`, `Refused`) for
    /// `request`, in emission order.
    pub fn outputs_for(&self, request: RequestId) -> &[Output] {
        self.requests.get(&request).map_or(&[], Vec::as_slice)
    }

    /// `None` if unknown or killed.
    pub fn snapshot(&self, name: &str) -> Option<NodeSnapshot> {
        Some(self.node(name)?.snapshot())
    }

    /// `None` if unknown or killed.
    pub fn audit(&self, name: &str, since: u64) -> Option<AuditPage> {
        Some(self.node(name)?.audit(since))
    }

    /// The server hosting `name`'s node; `None` if unknown or killed.
    pub fn server(&self, name: &str) -> Option<&Server> {
        self.nodes.get(name)?.server.as_ref()
    }

    /// `name`'s mesh node; `None` if unknown or killed.
    pub fn node(&self, name: &str) -> Option<&Node> {
        Some(self.server(name)?.node())
    }

    /// Delivers the node input `input` to `name` now (e.g. `Input::SendMessage`, which bypasses
    /// the server's client checks). A killed node ignores it.
    pub fn input(&mut self, name: &str, input: Input) -> Result<(), WorldError> {
        if !self.nodes.contains_key(name) {
            return Err(WorldError::UnknownNode(name.to_string()));
        }
        self.deliver(name, ServerInput::Node(input));
        Ok(())
    }

    /// Opens a client connection to `name`'s server. On a killed node the connection is closed at
    /// once (`client_closed` says so). Panics on an unknown node.
    pub fn client_open(&mut self, name: &str) -> ConnId {
        self.client_open_from(name, None)
    }

    /// [`World::client_open`] from the peer address `ip` (`None`: [`sim_client_ip`] of the connection), as several
    /// connections of one client host (Hydra attachments) need.
    pub fn client_open_from(&mut self, name: &str, ip: Option<&str>) -> ConnId {
        self.client_open_with(name, ip, false)
    }

    /// [`World::client_open_from`] over TLS (`tls`: the server sees `PeerInfo::tls`, no client certificate).
    pub fn client_open_with(&mut self, name: &str, ip: Option<&str>, tls: bool) -> ConnId {
        self.client_open_cert(name, ip, tls, None)
    }

    /// [`World::client_open_with`] with a client certificate of fingerprint `cert_sha256` (SASL `EXTERNAL`).
    pub fn client_open_cert(
        &mut self,
        name: &str,
        ip: Option<&str>,
        tls: bool,
        cert_sha256: Option<&str>,
    ) -> ConnId {
        assert!(self.nodes.contains_key(name), "unknown sim node {name:?}");
        let conn = ConnId(self.next_conn);
        self.next_conn += 1;
        let alive = self.is_alive(name);
        self.clients.insert(
            conn,
            SimClient {
                node: name.to_string(),
                partial: Vec::new(),
                lines: Vec::new(),
                closed: (!alive).then(|| "node is down".to_string()),
                burst_bytes: 0,
                paused: false,
                held: Vec::new(),
            },
        );
        if alive {
            let peer = PeerInfo {
                ip: ip.map_or_else(|| sim_client_ip(conn), str::to_string),
                tls,
                cert_sha256: cert_sha256.map(str::to_string),
                ..PeerInfo::default()
            };
            self.deliver(name, ServerInput::ClientOpen { conn, peer });
        }
        conn
    }

    /// Delivers `data` from the client to its server now. Ignored once the connection is closed.
    pub fn client_send(&mut self, conn: ConnId, data: &[u8]) {
        let Some(c) = self.clients.get(&conn).filter(|c| c.closed.is_none()) else {
            return;
        };
        if c.paused {
            // The server is not reading (the flood throttle): the bytes wait, as in the socket's buffers.
            if let Some(c) = self.clients.get_mut(&conn) {
                c.held.extend_from_slice(data);
            }
            return;
        }
        let node = c.node.clone();
        self.deliver(
            &node,
            ServerInput::ClientBytes {
                conn,
                data: data.to_vec(),
            },
        );
    }

    /// The server paused reading `conn` (the flood throttle) and has not resumed it.
    pub fn client_read_paused(&self, conn: ConnId) -> bool {
        self.clients.get(&conn).is_some_and(|c| c.paused)
    }

    /// The host drops `conn` because its SendQ overflowed (`ServerInput::ClientSendqExceeded`). Ignored once the
    /// connection is closed.
    pub fn client_sendq_overflow(&mut self, conn: ConnId) {
        let Some(c) = self.clients.get_mut(&conn).filter(|c| c.closed.is_none()) else {
            return;
        };
        c.closed = Some(ircu3_irc::flood::REASON_MAX_SENDQ.to_string());
        let node = c.node.clone();
        self.deliver(&node, ServerInput::ClientSendqExceeded { conn });
    }

    /// Drains the complete lines the server sent to `conn` since the last call, in order, without
    /// their CR LF.
    pub fn client_take_lines(&mut self, conn: ConnId) -> Vec<String> {
        self.clients
            .get_mut(&conn)
            .map(|c| std::mem::take(&mut c.lines))
            .unwrap_or_default()
    }

    /// The client closes its connection. Ignored once the connection is closed.
    pub fn client_close(&mut self, conn: ConnId) {
        let Some(c) = self.clients.get_mut(&conn).filter(|c| c.closed.is_none()) else {
            return;
        };
        c.closed = Some("closed by client".to_string());
        let node = c.node.clone();
        self.deliver(&node, ServerInput::ClientClosed { conn });
    }

    /// Why `conn` closed (the server's `ClientClose` error, "closed by client", "node is down"),
    /// or `None` while it is open or unknown.
    pub fn client_closed(&self, conn: ConnId) -> Option<&str> {
        self.clients.get(&conn)?.closed.as_deref()
    }

    /// Bytes `conn` received as a net merge's burst (the host may queue them beyond the SendQ limit).
    pub fn client_burst_bytes(&self, conn: ConnId) -> u64 {
        self.clients.get(&conn).map_or(0, |c| c.burst_bytes)
    }

    /// The node `conn` is connected to.
    pub fn client_node(&self, conn: ConnId) -> Option<&str> {
        self.clients.get(&conn).map(|c| c.node.as_str())
    }

    /// Every message `name` delivered to its clients (`Output::Deliver`), in order, across
    /// incarnations.
    pub fn delivered(&self, name: &str) -> &[Message] {
        self.delivered.get(name).map_or(&[], Vec::as_slice)
    }

    /// Every `ServerOutput::Rehash`, `Restart` and `Die` of `name` (operators' REHASH, RESTART, DIE), in order.
    pub fn host_controls(&self, name: &str) -> &[ServerOutput] {
        self.host_controls.get(name).map_or(&[], Vec::as_slice)
    }

    /// Every service event the server of `name` handed up (`ServerOutput::Service`), in order, across incarnations.
    pub fn service_events(&self, name: &str) -> &[ircu3_irc::server::ServiceEvent] {
        self.service_events.get(name).map_or(&[], Vec::as_slice)
    }

    /// `service` answers for the service member `name` from now on (across its restarts): every service event of its
    /// server goes through `FakeService::react`, whose inputs are delivered at once.
    pub fn attach_fake_service(&mut self, name: &str, service: crate::service::FakeService) {
        self.fake_services.insert(name.to_string(), service);
    }

    /// The fake service of `name`, if one is attached.
    pub fn fake_service(&self, name: &str) -> Option<&crate::service::FakeService> {
        self.fake_services.get(name)
    }

    /// The fake service of `name`, to change its script.
    pub fn fake_service_mut(&mut self, name: &str) -> Option<&mut crate::service::FakeService> {
        self.fake_services.get_mut(name)
    }

    /// Delivers a service host's input to the server of `name` now.
    pub fn service_input(
        &mut self,
        name: &str,
        input: ircu3_irc::server::ServiceInput,
    ) -> Result<(), WorldError> {
        if !self.nodes.contains_key(name) {
            return Err(WorldError::UnknownNode(name.to_string()));
        }
        self.deliver(name, ServerInput::Service(input));
        Ok(())
    }

    /// Every `Output::Query`, `Output::QueryReply` and `Output::QueryTimeout` of `name` that its server passed up, in
    /// order, across incarnations (remote queries; the server answers its own protocol's, `ircu3_irc::remote`).
    pub fn query_outputs(&self, name: &str) -> &[Output] {
        self.queries.get(name).map_or(&[], Vec::as_slice)
    }

    /// Drains the events `name` reported in `Output::StateChanged::inserted` since the last call,
    /// in insertion order.
    pub fn take_inserted(&mut self, name: &str) -> Vec<Event> {
        self.inserted.remove(name).unwrap_or_default()
    }

    /// Every `Output::Created` event ever, from every node and incarnation.
    pub fn created_events(&self) -> &[Event] {
        &self.created
    }

    /// Discards the node's state, timers and deferred inputs; its links and client connections go
    /// down.
    pub fn kill(&mut self, name: &str) {
        for c in self.clients.values_mut() {
            if c.node == name && c.closed.is_none() {
                c.closed = Some("node is down".to_string());
            }
        }
        let sn = self.node_mut(name);
        sn.server = None;
        sn.paused = false;
        sn.pending.clear();
        let timers = std::mem::take(&mut sn.timers);
        for key in timers.into_values() {
            self.queue.remove(&key);
        }
        self.p10_node_killed(name);
        self.reconcile_all();
    }

    /// Kills the node if alive, then boots it with `config` and incarnation
    /// `max(node wall ms, old + 1)`.
    pub fn restart(&mut self, name: &str, config: NodeConfig) -> Incarnation {
        if self.is_alive(name) {
            self.kill(name);
        }
        let incarnation = self.boot(name, config);
        self.reconcile_all();
        incarnation
    }

    /// Hands `name`'s server over as a hot reload does (`docs/design/hot-reload.md`): the server is encoded with the
    /// real handover codec (`ircu3_irc::handover`), decoded and restored on the configs it ran with
    /// (`Server::restore`), and replaces the running one. Its armed timers, deferred inputs, links and client
    /// connections stay as they are, and nothing is traced: the run continues as if nothing happened. Returns the
    /// blob size. Uses no randomness.
    pub fn handover(&mut self, name: &str) -> Result<usize, WorldError> {
        self.handover_inner(name, None, false)
    }

    /// [`World::handover`] restored on `node_cfg` instead of the node config it ran with, as a successor that loads a
    /// changed `node.toml` (e.g. a raised `max_rules_version`, which its beacons then advertise), with
    /// `Server::restore_with`'s `allow_rules_downgrade`. A config it refuses (another identity, rules below the active
    /// version, or below the advertised one without `allow_rules_downgrade`) is an `Err` and leaves the running server
    /// as it was.
    pub fn handover_with(
        &mut self,
        name: &str,
        node_cfg: NodeConfig,
        allow_rules_downgrade: bool,
    ) -> Result<usize, WorldError> {
        self.handover_inner(name, Some(node_cfg), allow_rules_downgrade)
    }

    fn handover_inner(
        &mut self,
        name: &str,
        node_cfg: Option<NodeConfig>,
        allow_rules_downgrade: bool,
    ) -> Result<usize, WorldError> {
        let sn = self
            .nodes
            .get(name)
            .ok_or_else(|| WorldError::UnknownNode(name.to_string()))?;
        let server = sn
            .server
            .as_ref()
            .ok_or_else(|| WorldError::NodeDown(name.to_string()))?;
        let failed = |e: &dyn fmt::Display| WorldError::Handover(e.to_string());
        let blob = handover::encode(server).map_err(|e| failed(&e))?;
        // The P10 link travels in the host's handover record, not the blob (ircd `runtime/handover.rs`).
        let p10_link = self.p10_export(name);
        let decoded: Server = handover::decode(&blob).map_err(|e| failed(&e))?;
        let node_cfg = node_cfg.unwrap_or_else(|| server.node().config().clone());
        let server_cfg = server.config().clone();
        let restored = Server::restore_with(decoded, node_cfg, server_cfg, allow_rules_downgrade)
            .map_err(|e| failed(&e))?;
        if let Some(sn) = self.nodes.get_mut(name) {
            sn.server = Some(restored);
        }
        if let Some((link, state)) = p10_link {
            self.p10_adopt(name, link, state);
        }
        Ok(blob.len())
    }

    /// [`World::handover`] to a build that speaks the mesh protocol versions `protocols` (`Node::set_protocols`): a hot
    /// upgrade to a newer build, whose links then move to the highest version both ends speak in-band.
    pub fn handover_to(
        &mut self,
        name: &str,
        protocols: ProtocolRange,
    ) -> Result<usize, WorldError> {
        let len = self.handover(name)?;
        if let Some(server) = self.nodes.get_mut(name).and_then(|sn| sn.server.as_mut()) {
            server.set_mesh_protocols(protocols);
        }
        Ok(len)
    }

    /// Sets `name`'s version string (`Server::set_version`: its `351` and the version its topology reports), as a
    /// server of another build shows; with [`World::handover_to`], a hot upgrade to that build. A restart keeps the
    /// world's default.
    pub fn set_version(&mut self, name: &str, version: &str) -> Result<(), WorldError> {
        let server = self
            .nodes
            .get_mut(name)
            .ok_or_else(|| WorldError::UnknownNode(name.to_string()))?
            .server
            .as_mut()
            .ok_or_else(|| WorldError::NodeDown(name.to_string()))?;
        server
            .set_version(version)
            .map_err(|_| WorldError::InvalidVersion(version.to_string()))
    }

    /// Tells `name`'s server it was just hot reloaded to `build` after a freeze of `freeze_ms`
    /// (`ServerInput::HotReloaded`), as the ircd's runtime does once it adopted a handover; [`World::handover`] does not.
    pub fn hot_reloaded(
        &mut self,
        name: &str,
        build: &str,
        freeze_ms: u64,
    ) -> Result<(), WorldError> {
        if !self.nodes.contains_key(name) {
            return Err(WorldError::UnknownNode(name.to_string()));
        }
        let build = build.to_string();
        self.deliver(name, ServerInput::HotReloaded { build, freeze_ms });
        Ok(())
    }

    /// Deliveries and timers to the node are deferred, in order, until `resume`.
    pub fn pause(&mut self, name: &str) {
        self.node_mut(name).paused = true;
    }

    pub fn resume(&mut self, name: &str) {
        let sn = self.node_mut(name);
        sn.paused = false;
        let pending = std::mem::take(&mut sn.pending);
        for input in pending {
            self.deliver(name, input);
        }
        self.reconcile_all();
    }

    /// [`World::resume`], each run of deferred bytes of one link read at once (adjacent `Bytes` of a link joined into
    /// one input), as a stalled reader drains its socket in one read on a real network: the frames' events then reach
    /// the server in one `handle`, so its clients see them in one view flush (Docker's batching).
    pub fn resume_coalesced(&mut self, name: &str) {
        let sn = self.node_mut(name);
        let mut joined: VecDeque<ServerInput> = VecDeque::new();
        for input in std::mem::take(&mut sn.pending) {
            if let (
                Some(ServerInput::Node(Input::Bytes {
                    link: last,
                    data: buf,
                })),
                ServerInput::Node(Input::Bytes { link, data }),
            ) = (joined.back_mut(), &input)
                && *last == *link
            {
                buf.extend_from_slice(data);
                continue;
            }
            joined.push_back(input);
        }
        sn.pending = joined;
        self.resume(name);
    }

    /// Administrative block: the link goes down on both sides and in-flight bytes are dropped.
    pub fn link_down(&mut self, a: &str, b: &str) {
        let key = link_key(a, b);
        self.link_mut(&key).admin_down = true;
        self.reconcile_link(&key);
    }

    pub fn link_up(&mut self, a: &str, b: &str) {
        let key = link_key(a, b);
        self.link_mut(&key).admin_down = false;
        self.reconcile_link(&key);
    }

    /// Blocks every configured link between different groups; unlisted nodes form one extra
    /// group. Replaces any previous partition.
    pub fn partition(&mut self, groups: &[Vec<String>]) {
        let mut group_of = BTreeMap::new();
        for (i, g) in groups.iter().enumerate() {
            for name in g {
                group_of.insert(name.as_str(), i);
            }
        }
        let extra = groups.len();
        for ((a, b), link) in self.net.links_mut() {
            let ga = group_of.get(a.as_str()).copied().unwrap_or(extra);
            let gb = group_of.get(b.as_str()).copied().unwrap_or(extra);
            link.partitioned = ga != gb;
        }
        self.reconcile_all();
    }

    /// Unblocks every link (partition, administrative blocks and one-way drops).
    pub fn heal(&mut self) {
        self.one_way.clear();
        for (_, link) in self.net.links_mut() {
            link.admin_down = false;
            link.partitioned = false;
        }
        self.reconcile_all();
    }

    /// Asymmetric reachability: from now on every byte `from` sends to `to` over their direct link is silently lost
    /// (bytes already in flight still arrive), while `to` -> `from` keeps flowing and the connection stays up, as a
    /// one-way packet filter would. The nodes notice only through what stops arriving. `heal` and `restore_one_way`
    /// end it.
    pub fn drop_one_way(&mut self, from: &str, to: &str) {
        self.one_way.insert((from.to_string(), to.to_string()));
    }

    /// Ends a `drop_one_way(from, to)`.
    pub fn restore_one_way(&mut self, from: &str, to: &str) {
        self.one_way.remove(&(from.to_string(), to.to_string()));
    }

    /// `from` -> `to` is dropped (`drop_one_way`).
    pub fn one_way_dropped(&self, from: &str, to: &str) -> bool {
        self.one_way.contains(&(from.to_string(), to.to_string()))
    }

    /// Extra latency on every byte the node sends (its egress on every link, like Docker's netem
    /// delay); bytes it receives are not slowed. 0 clears.
    pub fn set_delay(&mut self, name: &str, ms: u64) {
        self.node_mut(name).delay_ms = ms;
    }

    pub fn set_skew(&mut self, name: &str, ms: i64) {
        self.node_mut(name).skew_ms = ms;
    }

    /// skew += ms.
    pub fn jump_clock(&mut self, name: &str, ms: i64) {
        let sn = self.node_mut(name);
        sn.skew_ms = sn.skew_ms.saturating_add(ms);
    }

    pub fn is_alive(&self, name: &str) -> bool {
        self.nodes.get(name).is_some_and(|sn| sn.server.is_some())
    }

    /// Panics unless every live node's `/summary` (full and brief) and metrics overview, built in place from its live
    /// state, equal those built from its snapshot.
    pub fn assert_summaries_match(&self) {
        use ircu3_node::summary::{Overview, summarize, summarize_brief};
        for name in self.nodes.keys() {
            let Some(node) = self.node(name) else {
                continue;
            };
            let snap = node.snapshot();
            assert_eq!(node.summary(true), summarize(&snap), "{name}: full summary");
            assert_eq!(
                node.summary(false),
                summarize_brief(&snap),
                "{name}: brief summary"
            );
            assert_eq!(
                node.overview(false),
                Overview::of_snapshot(&snap, false),
                "{name}: overview"
            );
        }
    }

    /// All nodes, killed ones included, sorted.
    pub fn node_names(&self) -> Vec<String> {
        self.nodes.keys().cloned().collect()
    }

    /// Running BLAKE3 over `(node name, encode(&Input))` of every delivered node input, and over
    /// `(node name, tagged encoding)` of every client input and sweep.
    pub fn trace_hash(&self) -> [u8; 32] {
        self.trace
    }

    // ---- internals ----

    fn node_mut(&mut self, name: &str) -> &mut SimNode {
        self.nodes
            .get_mut(name)
            .unwrap_or_else(|| panic!("unknown sim node {name:?}"))
    }

    fn link_mut(&mut self, key: &LinkKey) -> &mut net::SimLink {
        self.net
            .get_mut(key)
            .unwrap_or_else(|| panic!("no configured sim link {key:?}"))
    }

    /// Creates the `Server` (and its `Node`) for `name` and processes its initial outputs. Does
    /// not touch links.
    fn boot(&mut self, name: &str, config: NodeConfig) -> Incarnation {
        let sn = self.nodes.get(name).expect("boot of a registered node");
        let time = self.skewed(sn.skew_ms);
        let incarnation = Incarnation(time.wall_ms.max(sn.incarnation.0.saturating_add(1)));
        let server_id = config.server_id;
        let mut server_cfg = sim_server_config(&config);
        if self.options.his {
            server_cfg.his = HisConfig::ircu(&config.network.name);
        }
        server_cfg.flood.client_throttle = self.options.input_lag;
        if let Some(lookup) = &self.options.lookup {
            server_cfg.lookup = LookupConfig::IRCU;
            if let Some(max) = lookup.max_inflight {
                server_cfg.lookup.max_inflight = max;
            }
        }
        server_cfg.opers = self.options.opers.clone();
        server_cfg.connexit_notices = self.options.connexit_notices;
        server_cfg.resume = self.options.resume;
        server_cfg.config_opercmds = self.options.config_opercmds;
        if let Some(service) = &self.options.sasl_service {
            server_cfg.sasl_service = Some(service.clone());
            server_cfg.sasl_external = true;
        }
        server_cfg.sasl_p10 = self.options.sasl_p10;
        server_cfg.account_lookup = self.options.account_backends.contains_key(name);
        let (mut server, outputs) = Server::new(config, server_cfg, incarnation, time);
        if let Some(&protocols) = self.options.protocols.get(name) {
            server.set_mesh_protocols(protocols);
        }
        let sn = self.node_mut(name);
        sn.server_id = server_id;
        sn.server = Some(server);
        sn.incarnation = incarnation;
        self.process_outputs(name, outputs);
        incarnation
    }

    fn schedule(&mut self, at_ns: u64, item: Scheduled) -> (u64, u64) {
        let key = (at_ns, self.next_seq_no);
        self.next_seq_no += 1;
        if matches!(item, Scheduled::Bytes { .. }) {
            self.in_flight += 1;
        }
        self.queue.insert(key, item);
        key
    }

    fn record(&mut self, request: RequestId, output: Output) {
        self.requests.entry(request).or_default().push(output);
    }

    /// Hands `input` to the server now (or defers it while paused). Inputs to killed nodes vanish.
    fn deliver(&mut self, name: &str, input: ServerInput) {
        let Some(sn) = self.nodes.get_mut(name) else {
            return;
        };
        if sn.server.is_none() {
            return;
        }
        if sn.paused {
            sn.pending.push_back(input);
            return;
        }
        let skew = sn.skew_ms;
        let time = self.skewed(skew);
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(&self.trace);
        buf.extend_from_slice(&encode(name));
        buf.extend_from_slice(&trace_bytes(&input));
        self.trace = hash_bytes(&buf);
        #[cfg(test)]
        if let ServerInput::Node(input) = &input {
            self.log
                .push((self.now_ns, name.to_string(), input.clone()));
        }
        let Some(server) = self.nodes.get_mut(name).and_then(|sn| sn.server.as_mut()) else {
            return;
        };
        let outputs = server.handle(time, input);
        self.process_outputs(name, outputs);
    }

    fn process_outputs(&mut self, name: &str, outputs: Vec<ServerOutput>) {
        for output in outputs {
            match output {
                ServerOutput::Node(output) => self.process_node_output(name, output),
                ServerOutput::ClientSend { conn, data, burst } => {
                    if let Some(c) = self.clients.get_mut(&conn)
                        && c.closed.is_none()
                    {
                        if burst {
                            c.burst_bytes += data.len() as u64;
                        }
                        c.receive(&data);
                    }
                }
                ServerOutput::ClientClose { conn, error } => {
                    if let Some(c) = self.clients.get_mut(&conn)
                        && c.closed.is_none()
                    {
                        c.closed = Some(error);
                        // The transport finishes closing: tell the server, after this call.
                        self.schedule(
                            self.now_ns,
                            Scheduled::Client {
                                node: name.to_string(),
                                input: ServerInput::ClientClosed { conn },
                            },
                        );
                    }
                }
                ServerOutput::ClientReadGate { conn, paused } => {
                    if let Some(c) = self.clients.get_mut(&conn)
                        && c.closed.is_none()
                    {
                        c.paused = paused;
                        let held = std::mem::take(&mut c.held);
                        if !paused && !held.is_empty() {
                            // Reading resumes: what the client sent meanwhile arrives now.
                            self.schedule(
                                self.now_ns,
                                Scheduled::Client {
                                    node: name.to_string(),
                                    input: ServerInput::ClientBytes { conn, data: held },
                                },
                            );
                        }
                    }
                }
                ServerOutput::AuthRequest {
                    conn,
                    attempt,
                    request,
                } => {
                    let result = self.authenticate(&request);
                    self.schedule(
                        self.now_ns,
                        Scheduled::Client {
                            node: name.to_string(),
                            input: ServerInput::AuthResult {
                                conn,
                                attempt,
                                result,
                            },
                        },
                    );
                }
                // Every request is already answered (scheduled above).
                ServerOutput::AuthCancel { .. } => {}
                ServerOutput::LookupRequest {
                    conn,
                    attempt,
                    request,
                } => {
                    let delay = self.options.lookup.as_ref().map_or(0, |l| l.delay_ms);
                    let at = self.now_ns.saturating_add(delay.saturating_mul(1_000_000));
                    for result in self.lookup_answers(&request) {
                        self.schedule(
                            at,
                            Scheduled::Client {
                                node: name.to_string(),
                                input: ServerInput::LookupResult {
                                    conn,
                                    attempt,
                                    result,
                                },
                            },
                        );
                    }
                }
                // Answers to a cancelled lookup are ignored by the server.
                ServerOutput::LookupCancel { .. } => {}
                ServerOutput::WebircRequest {
                    conn,
                    attempt,
                    request,
                } => {
                    let result = self.webirc_verdict(&request);
                    self.schedule(
                        self.now_ns,
                        Scheduled::Client {
                            node: name.to_string(),
                            input: ServerInput::WebircResult {
                                conn,
                                attempt,
                                result,
                            },
                        },
                    );
                }
                ServerOutput::OperRequest {
                    conn,
                    attempt,
                    request,
                } => {
                    let result = if request.password == request.password_hash {
                        OperResult::Match
                    } else {
                        OperResult::Mismatch
                    };
                    self.schedule(
                        self.now_ns,
                        Scheduled::Client {
                            node: name.to_string(),
                            input: ServerInput::OperResult {
                                conn,
                                attempt,
                                result,
                            },
                        },
                    );
                }
                ServerOutput::SetSweep { at_mono_ns } => {
                    self.set_timer(name, ServerTimer::Sweep, at_mono_ns);
                }
                ServerOutput::P10(o) if self.p10.is_some() => self.p10_output(name, o),
                ServerOutput::Service(event) => {
                    let inputs = match (
                        self.fake_services.get_mut(name),
                        self.nodes.get(name).and_then(|sn| sn.server.as_ref()),
                    ) {
                        (Some(fake), Some(server)) => fake.react(&event, server.state()),
                        _ => Vec::new(),
                    };
                    self.service_events
                        .entry(name.to_string())
                        .or_default()
                        .push(event);
                    for input in inputs {
                        self.schedule(
                            self.now_ns,
                            Scheduled::Client {
                                node: name.to_string(),
                                input: ServerInput::Service(input),
                            },
                        );
                    }
                }
                ServerOutput::AccountLookup { id, name: account } => {
                    let result = self
                        .options
                        .account_backends
                        .get(name)
                        .and_then(|accounts| {
                            accounts
                                .iter()
                                .find(|(a, _)| a.eq_ignore_ascii_case(&account))
                        })
                        .map_or(AccountLookupResult::NotFound, |(a, id)| {
                            AccountLookupResult::Found {
                                name: a.clone(),
                                id: *id,
                            }
                        });
                    self.schedule(
                        self.now_ns,
                        Scheduled::Client {
                            node: name.to_string(),
                            input: ServerInput::AccountLookupResult { id, result },
                        },
                    );
                }
                o @ (ServerOutput::Rehash { .. }
                | ServerOutput::Restart { .. }
                | ServerOutput::Die { .. }
                | ServerOutput::P10(_)
                | ServerOutput::Warning { .. }
                | ServerOutput::Log { .. }) => {
                    self.host_controls
                        .entry(name.to_string())
                        .or_default()
                        .push(o);
                }
            }
        }
    }

    /// SASL against `WorldOptions::accounts`, the sim's deterministic stand-in for the policy service (answered at
    /// once, in virtual time): PLAIN with a matching password (and an empty or equal authzid) succeeds; anything else
    /// fails.
    fn authenticate(&self, request: &AuthRequest) -> AuthResult {
        match request {
            AuthRequest::Plain {
                authzid,
                authcid,
                password,
            } if (authzid.is_empty() || authzid == authcid)
                && self.options.accounts.get(authcid) == Some(password) =>
            {
                AuthResult::Success {
                    account: authcid.clone(),
                    account_id: 0,
                    account_flags: 0,
                    oper: None,
                }
            }
            _ => AuthResult::Failure,
        }
    }

    /// The fake resolver's and identd's answers to `request` (`WorldOptions::lookup`); a missing entry stays silent.
    fn lookup_answers(&self, request: &LookupRequest) -> Vec<LookupResult> {
        let Some(l) = &self.options.lookup else {
            return Vec::new();
        };
        let mut answers = Vec::new();
        if request.dns
            && let Some(answer) = l.dns.get(&request.ip)
        {
            answers.push(match answer {
                Some((name, addrs)) => LookupResult::Dns {
                    hostname: Some(name.clone()),
                    addrs: addrs.clone(),
                },
                None => LookupResult::Dns {
                    hostname: None,
                    addrs: Vec::new(),
                },
            });
        }
        if request.ident
            && let Some(user) = l.ident.get(&request.ip)
        {
            answers.push(LookupResult::Ident { user: user.clone() });
        }
        answers
    }

    /// `WEBIRC` against `WorldOptions::webirc`: the first block whose hosts contain the peer and whose password matches.
    fn webirc_verdict(&self, request: &WebircRequest) -> WebircResult {
        let Ok(peer) = request.peer_ip.parse::<IpAddr>() else {
            return WebircResult::Refused;
        };
        self.options
            .webirc
            .iter()
            .find(|b| {
                b.password == request.password
                    && b.hosts
                        .iter()
                        .filter_map(|h| IpMask::parse(h))
                        .any(|m| m.contains(peer))
            })
            .map_or(WebircResult::Refused, |b| WebircResult::Authorized {
                description: b.description.clone(),
            })
    }

    fn process_node_output(&mut self, name: &str, output: Output) {
        match output {
            Output::Send { link, data } => self.send(name, link, data),
            Output::Close { link, .. } => self.close(link),
            Output::SetTimer { timer, at_mono_ns } => {
                self.set_timer(name, ServerTimer::Node(timer), at_mono_ns);
            }
            Output::Created {
                request, ref event, ..
            } => {
                self.created.push(event.clone());
                if let Some(r) = request {
                    self.record(r, output);
                }
            }
            Output::Confirmed {
                request: Some(r), ..
            }
            | Output::ConfirmTimeout {
                request: Some(r), ..
            } => self.record(r, output),
            Output::Confirmed { request: None, .. }
            | Output::ConfirmTimeout { request: None, .. } => {}
            Output::Refused { request, .. } => self.record(request, output),
            Output::Deliver { message, .. } => self
                .delivered
                .entry(name.to_string())
                .or_default()
                .push(message),
            Output::StateChanged { inserted, .. } => self
                .inserted
                .entry(name.to_string())
                .or_default()
                .extend(inserted),
            // The sim's dial set is the static topology; a removed member's redials are closed
            // by the nodes ("unknown server").
            Output::VisibilityChanged { .. }
            | Output::NetworkChanged { .. }
            | Output::HeldMessagesDropped { .. } => {}
            // Only service members turn final events on; their hosts (`ircu3-service`) read them.
            Output::Finalized { .. } | Output::FinalReset { .. } => {}
            Output::Query { .. } | Output::QueryReply { .. } | Output::QueryTimeout { .. } => self
                .queries
                .entry(name.to_string())
                .or_default()
                .push(output),
            // A probe dial: a fresh connection replaces the silent one, if one can be opened now.
            Output::ProbeDial { peer } => {
                let peer_name = self
                    .nodes
                    .iter()
                    .find(|(_, sn)| sn.server_id == peer)
                    .map(|(n, _)| n.clone());
                if let Some(peer_name) = peer_name {
                    let key = link_key(name, &peer_name);
                    if self.net.get(&key).is_some() {
                        self.schedule(self.now_ns, Scheduled::Probe { key });
                    }
                }
            }
            // `LinkDial`: the link is reconciled now instead of at its scheduled redial.
            Output::Dial { peer } => {
                let peer_name = self
                    .nodes
                    .iter()
                    .find(|(_, sn)| sn.server_id == peer)
                    .map(|(n, _)| n.clone());
                if let Some(peer_name) = peer_name {
                    let key = link_key(name, &peer_name);
                    self.schedule(self.now_ns, Scheduled::Redial { key });
                }
            }
        }
    }

    fn send(&mut self, from: &str, link: LinkId, data: Vec<u8>) {
        let Some((key, side)) = self.net.endpoint(link) else {
            return; // the connection is gone
        };
        let ends = [&key.0, &key.1];
        if ends[side] != from {
            return; // not this node's link id
        }
        let to_side = 1 - side;
        let to = ends[to_side].clone();
        if self.one_way.contains(&(from.to_string(), to.clone())) {
            return; // dropped by a one-way filter; no randomness drawn
        }
        let direction = (from.to_string(), to.clone());
        let imp = self.impaired.get(&direction).copied().unwrap_or_default();
        if imp.blackhole_until_ns == u64::MAX {
            // A black hole without an end: held until `release_blackhole`, no randomness drawn.
            let held = self.held.entry(direction).or_default();
            // What was held for an earlier, closed connection is lost with it.
            if held.first().is_some_and(|(l, _)| *l != link) {
                held.clear();
            }
            held.push((link, data));
            return;
        }
        // Only the sender's delay applies, like netem on the sender's egress interface.
        let extra_ms = self.delay_ms(from);
        let latency = net::sample_latency_ns(&mut self.rng)
            .saturating_add(extra_ms.saturating_mul(1_000_000));
        let mut latency = imp.latency_ns(latency, &mut self.rng);
        let now = self.now_ns;
        let Some(conn) = self.net.conn_mut(&key) else {
            return;
        };
        let mut fails_at = None;
        if imp.rate_bps > 0 {
            let backlog = &mut conn.backlog[to_side];
            let q = backlog.push(now, data.len() as u64, imp.rate_bps);
            self.max_backlog_bytes = self.max_backlog_bytes.max(backlog.queued_bytes());
            latency = latency.saturating_add(q.sent_ns - now);
            fails_at = q.fails_at_ns;
        }
        let mut sent_at = now;
        if now < imp.blackhole_until_ns {
            // Retransmitted once the hole closes.
            sent_at = imp.blackhole_until_ns;
        }
        let at = conn.schedule(to_side, sent_at, latency);
        let to_link = conn.ids[to_side];
        if self.recording_sends {
            self.sends.entry(direction).or_default().push((now, at));
        }
        if let Some(t) = fails_at {
            let link = conn.ids[side];
            self.schedule(t, Scheduled::LinkFail { link });
        }
        let chunks = if self.options.split_chunks {
            net::split_chunks(&mut self.rng, data)
        } else {
            vec![data]
        };
        // Same delivery time; the queue's monotonic seq_no keeps the chunks in order.
        for data in chunks {
            self.schedule(
                at,
                Scheduled::Bytes {
                    to: to.clone(),
                    link: to_link,
                    data,
                },
            );
        }
    }

    fn delay_ms(&self, name: &str) -> u64 {
        self.nodes.get(name).map_or(0, |sn| sn.delay_ms)
    }

    /// The node closed `link`: the peer sees `LinkDown`, and the link is re-dialed later.
    /// Like a TCP reset, bytes in flight in *both* directions are dropped, including those the
    /// closing node had already sent.
    fn close(&mut self, link: LinkId) {
        let Some((key, side)) = self.net.endpoint(link) else {
            return;
        };
        self.tear_down(&key, Some(side));
        self.schedule(
            self.now_ns.saturating_add(net::REDIAL_DELAY_NS),
            Scheduled::Redial { key },
        );
    }

    fn set_timer(&mut self, name: &str, timer: ServerTimer, at_mono_ns: u64) {
        let at = at_mono_ns.max(self.now_ns);
        let key = self.schedule(
            at,
            Scheduled::Timer {
                node: name.to_string(),
                timer,
            },
        );
        if let Some(old) = self.node_mut(name).timers.insert(timer, key) {
            self.queue.remove(&old);
        }
    }

    /// Closes the connection on `key`: drops its in-flight bytes and delivers `LinkDown` to each
    /// side except `skip`.
    fn tear_down(&mut self, key: &LinkKey, skip: Option<usize>) {
        let Some(conn) = self.net.disconnect(key) else {
            return;
        };
        let mut dropped = 0;
        self.queue.retain(|_, item| match item {
            Scheduled::Bytes { link, .. } if conn.ids.contains(link) => {
                dropped += 1;
                false
            }
            _ => true,
        });
        self.in_flight -= dropped;
        for (side, name) in [&key.0, &key.1].into_iter().enumerate() {
            if Some(side) != skip {
                self.deliver(
                    name,
                    ServerInput::Node(Input::LinkDown {
                        link: conn.ids[side],
                    }),
                );
            }
        }
    }

    fn can_connect(&self, name: &str) -> bool {
        self.nodes
            .get(name)
            .is_some_and(|sn| sn.server.is_some() && !sn.paused)
    }

    /// A probe dial of the link (`Output::ProbeDial`): when the connection is stalled (what was sent on it is held
    /// back by a retransmission back-off for more than [`PROBE_STALL_NS`]) and a new connection could be opened now
    /// (the link is not blocked or black-holed and both nodes run), the stalled connection is replaced by a fresh
    /// one, as the probe's connection supersedes the silent one on a real network. The old connection's bytes in
    /// flight are lost with it. Without it a connection stalled by heavy loss would back off for minutes (the
    /// TCP-like loss model's retransmission timeout doubles up to 120 s). A connection that is merely quiet stays: a
    /// real probe would link and supersede it without losing anything, which closing it here would not model.
    fn probe_link(&mut self, key: &LinkKey) {
        let now = self.now_ns;
        let stalled = self
            .net
            .get(key)
            .and_then(|l| l.conn.as_ref())
            .is_some_and(|c| c.last_delivery_ns() > now.saturating_add(PROBE_STALL_NS));
        let open = self
            .net
            .get(key)
            .is_some_and(|l| l.conn.is_some() && !l.blocked());
        if !open
            || !stalled
            || self.blackholed(key)
            || !self.can_connect(&key.0)
            || !self.can_connect(&key.1)
        {
            return;
        }
        self.tear_down(key, None);
        self.reconcile_link(key);
    }

    /// Brings the link's connection in line with blocks and node liveness.
    fn reconcile_link(&mut self, key: &LinkKey) {
        let Some(link) = self.net.get(key) else {
            return;
        };
        let alive = self.is_alive(&key.0) && self.is_alive(&key.1);
        if link.conn.is_some() {
            if link.blocked() || !alive {
                self.tear_down(key, None);
            }
            return;
        }
        if link.blocked()
            || !self.can_connect(&key.0)
            || !self.can_connect(&key.1)
            || self.blackholed(key)
        {
            return;
        }
        let ids = self.net.connect(key);
        let peer_ids = [self.nodes[&key.1].server_id, self.nodes[&key.0].server_id];
        for (side, name) in [&key.0, &key.1].into_iter().enumerate() {
            // The first side may already have closed the connection.
            if self.net.endpoint(ids[side]).is_none() {
                return;
            }
            self.deliver(
                name,
                ServerInput::Node(Input::LinkUp {
                    link: ids[side],
                    peer: peer_ids[side],
                }),
            );
        }
    }

    fn reconcile_all(&mut self) {
        for key in self.net.keys() {
            self.reconcile_link(&key);
        }
        self.reconcile_p10();
    }
}

impl SimClient {
    /// Appends `data` and splits off complete lines (LF-terminated, a trailing CR dropped).
    fn receive(&mut self, data: &[u8]) {
        self.partial.extend_from_slice(data);
        while let Some(i) = self.partial.iter().position(|&b| b == b'\n') {
            let mut line: Vec<u8> = self.partial.drain(..=i).collect();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            self.lines.push(String::from_utf8_lossy(&line).into_owned());
        }
    }
}

/// The bytes the trace hash takes for `input`: a node input exactly as before servers hosted the
/// nodes (`encode(&Input)`), any other input tagged so it never collides with one.
fn trace_bytes(input: &ServerInput) -> Vec<u8> {
    match input {
        ServerInput::Node(input) => encode(input),
        ServerInput::ClientAdmit { conn, ip } => encode(&("client_admit", conn.0, ip.to_string())),
        ServerInput::ClientAbandoned { conn } => encode(&("client_abandoned", conn.0)),
        ServerInput::ClientOpen { conn, peer } => encode(&("client_open", conn.0, &peer.ip)),
        ServerInput::ClientBytes { conn, data } => encode(&("client_bytes", conn.0, data)),
        ServerInput::ClientClosed { conn } => encode(&("client_closed", conn.0)),
        ServerInput::ClientSendqExceeded { conn } => encode(&("client_sendq_exceeded", conn.0)),
        ServerInput::AuthResult {
            conn,
            attempt,
            result,
        } => encode(&("auth_result", conn.0, *attempt, result)),
        ServerInput::Sweep => encode("sweep"),
        ServerInput::LookupResult {
            conn,
            attempt,
            result,
        } => encode(&("lookup_result", conn.0, *attempt, result)),
        ServerInput::WebircResult {
            conn,
            attempt,
            result,
        } => encode(&("webirc_result", conn.0, *attempt, result)),
        ServerInput::OperResult {
            conn,
            attempt,
            result,
        } => encode(&("oper_result", conn.0, *attempt, result)),
        ServerInput::Reconfigure { motd_only, .. } => encode(&("reconfigure", *motd_only)),
        ServerInput::HotReloaded { build, freeze_ms } => {
            encode(&("hot_reloaded", build, *freeze_ms))
        }
        // The sim has no P10 links (adds a simulated P10 peer).
        ServerInput::P10(input) => encode(&("p10", format!("{input:?}"))),
        ServerInput::Service(input) => encode(&("service", format!("{input:?}"))),
        ServerInput::AccountLookupResult { id, result } => {
            encode(&("account_lookup_result", *id, result))
        }
    }
}

mod impair;
mod p10;
pub use p10::{P10_LATENCY_MS, P10_PING_FREQ_MS, P10_REDIAL_MS};

#[cfg(test)]
mod tests;
