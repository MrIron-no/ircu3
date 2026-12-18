//! A large `HandoverState` for the freeze budget (`docs/design/hot-reload.md`): the handover benchmark
//! (`benches/handover.rs`, which includes this file) and the size regression test (`handover::codec` tests) build it.
//!
//! The server is built through its inputs: a single-member network, client connections that register over client
//! bytes, sessions joined through host injects. Users that stand for the rest of a big network (members of the big
//! channels without a connection here) are host-injected sessions. View flushes are held while loading
//! (`Server::hold_views`) and released once at the end, so every registered client's shown view is its projection.

use std::collections::BTreeMap;

use ircu3_core::ids::{Incarnation, ServerId, SessionId, Time};
use ircu3_irc::config::ServerConfig;
use ircu3_irc::server::{ConnId, PeerInfo, Server, ServerInput, ServerOutput, ServerTimer};
use ircu3_node::config::{Member, NetworkConfig, NodeConfig, Role};
use ircu3_node::io::{InjectOp, Input, Output, RequestId};

use super::state::{
    ClientRecord, ClockOrigin, HandoverState, ListenerKind, ListenerRecord, RuntimeCounters,
    TimerRecord, TransportKind,
};

const MS: u64 = 1_000_000;
const T0_WALL: u64 = 1_767_225_600_000;

/// What to build.
#[derive(Debug, Clone, Copy)]
pub struct LoadSpec {
    /// Client connections (all registered).
    pub clients: usize,
    /// Channels of `big_members` members each.
    pub big_channels: usize,
    pub big_members: usize,
    /// Of a big channel's members, how many are client connections here; the others are sessions without one.
    pub big_local: usize,
    /// Every client is in this many small channels.
    pub small_per_client: usize,
    /// Members of a small channel (all clients here).
    pub small_members: usize,
    /// Events in the node's log (live plus archived) at the end, at least.
    pub log_events: usize,
    /// Every `unsent_every`-th client has `unsent_bytes` queued, and a partial line unread.
    pub unsent_every: usize,
    pub unsent_bytes: usize,
}

impl LoadSpec {
    /// The target: 10k clients, four 2k-member channels (400 local members each), every client in two
    /// 10-member channels, a 100k-event log.
    pub const TARGET: LoadSpec = LoadSpec {
        clients: 10_000,
        big_channels: 4,
        big_members: 2_000,
        big_local: 400,
        small_per_client: 2,
        small_members: 10,
        log_events: 100_000,
        unsent_every: 10,
        unsent_bytes: 512,
    };

    /// A fifth of the target (2k clients, 20k events), for the regression test.
    pub const MID: LoadSpec = LoadSpec {
        clients: 2_000,
        big_channels: 4,
        big_members: 400,
        big_local: 80,
        small_per_client: 2,
        small_members: 10,
        log_events: 20_000,
        unsent_every: 10,
        unsent_bytes: 512,
    };
}

/// A server and its host's timers, driven like a runtime drives it.
struct Host {
    server: Server,
    now_ns: u64,
    timers: BTreeMap<ServerTimer, u64>,
    next_request: u64,
}

impl Host {
    fn time(&self) -> Time {
        Time {
            wall_ms: T0_WALL + self.now_ns / MS,
            mono_ns: self.now_ns,
        }
    }

    fn absorb(&mut self, out: Vec<ServerOutput>) {
        for o in out {
            match o {
                ServerOutput::Node(Output::SetTimer { timer, at_mono_ns }) => {
                    self.timers.insert(ServerTimer::Node(timer), at_mono_ns);
                }
                ServerOutput::SetSweep { at_mono_ns } => {
                    self.timers.insert(ServerTimer::Sweep, at_mono_ns);
                }
                ServerOutput::ClientClose { conn, error } => {
                    panic!("load: client {conn:?} closed: {error}")
                }
                _ => {}
            }
        }
    }

    fn input(&mut self, input: ServerInput) {
        let out = self.server.handle(self.time(), input);
        self.absorb(out);
    }

    /// Fire every timer due up to `now_ns + by_ns`, in time order.
    fn advance(&mut self, by_ns: u64) {
        let target = self.now_ns + by_ns;
        while let Some((timer, at)) = self
            .timers
            .iter()
            .filter(|(_, at)| **at <= target)
            .min_by_key(|(_, at)| **at)
            .map(|(k, at)| (*k, *at))
        {
            self.timers.remove(&timer);
            self.now_ns = self.now_ns.max(at);
            let input = match timer {
                ServerTimer::Node(timer) => ServerInput::Node(Input::TimerFired { timer }),
                ServerTimer::Sweep => ServerInput::Sweep,
            };
            self.input(input);
        }
        self.now_ns = target;
    }

    fn inject(&mut self, op: InjectOp) {
        self.next_request += 1;
        let request = RequestId(self.next_request);
        self.input(ServerInput::Node(Input::Inject { request, op }));
    }

    fn join(&mut self, session: SessionId, channel: &str) {
        self.inject(InjectOp::Join {
            session,
            channel: channel.to_string(),
            key: None,
        });
    }
}

fn node_cfg() -> NodeConfig {
    let network = NetworkConfig {
        name: "loadnet".into(),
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
        links: Vec::new(),
    };
    let mut cfg = NodeConfig::with_defaults("hub1", ServerId(1), network);
    cfg.join_grace_ms = 10;
    cfg.heartbeat_interval_ms = 50;
    cfg.reachability_timeout_ms = 100;
    cfg
}

fn client_ip(i: usize) -> String {
    format!("10.{}.{}.{}", (i >> 16) & 0xff, (i >> 8) & 0xff, i & 0xff)
}

/// The state `spec` describes, deterministic for a given spec.
pub fn build(spec: &LoadSpec) -> HandoverState {
    let mut cfg = ServerConfig::new("hub1.loadnet", "loadnet");
    cfg.flood.client_throttle = false;
    let (server, out) = Server::new(
        node_cfg(),
        cfg,
        Incarnation(T0_WALL),
        Time {
            wall_ms: T0_WALL,
            mono_ns: 0,
        },
    );
    let mut h = Host {
        server,
        now_ns: 0,
        timers: BTreeMap::new(),
        next_request: 0,
    };
    h.absorb(out);
    h.advance(300 * MS);
    assert!(h.server.node().ready(), "load: the node is not Ready");
    let out = h.server.hold_views(true);
    h.absorb(out);

    // Every few inputs, time moves on and the node ticks (beacons, compaction).
    let mut inputs = 0usize;
    let tick = |h: &mut Host, inputs: &mut usize| {
        *inputs += 1;
        if (*inputs).is_multiple_of(200) {
            h.advance(MS);
        }
    };

    let mut sessions = Vec::with_capacity(spec.clients);
    for i in 0..spec.clients {
        let conn = ConnId(i as u64 + 1);
        h.input(ServerInput::ClientOpen {
            conn,
            peer: PeerInfo {
                ip: client_ip(i),
                ..PeerInfo::default()
            },
        });
        h.input(ServerInput::ClientBytes {
            conn,
            data: format!("NICK c{i}\r\nUSER c{i} 0 * :Load client {i}\r\n").into_bytes(),
        });
        let session = h
            .server
            .session_of(conn)
            .unwrap_or_else(|| panic!("load: client {i} did not register"));
        sessions.push(session);
        tick(&mut h, &mut inputs);
    }

    let others = spec.big_members.saturating_sub(spec.big_local);
    let mut remote = Vec::with_capacity(spec.big_channels * others);
    for i in 0..spec.big_channels * others {
        let session = SessionId(0xbeef_u128 << 64 | i as u128);
        h.inject(InjectOp::Register {
            session,
            nick: format!("r{i}"),
            ident: format!("~r{i}"),
            host: format!("user{i}.example.net"),
            realname: format!("Remote user {i}"),
            account: None,
            invisible: false,
        });
        remote.push(session);
        tick(&mut h, &mut inputs);
    }

    for b in 0..spec.big_channels {
        let name = format!("#big{b}");
        let local = sessions
            .iter()
            .skip(b * spec.big_local)
            .take(spec.big_local);
        let rest = remote.iter().skip(b * others).take(others);
        for &session in local.chain(rest) {
            h.join(session, &name);
            tick(&mut h, &mut inputs);
        }
    }

    let small_channels = (spec.clients * spec.small_per_client).div_ceil(spec.small_members.max(1));
    for (i, &session) in sessions.iter().enumerate() {
        for k in 0..spec.small_per_client {
            let c = (i * spec.small_per_client + k) % small_channels;
            h.join(session, &format!("#small{c}"));
            tick(&mut h, &mut inputs);
        }
    }

    // The rest of the log: away messages set and cleared by the sessions without a connection.
    let mut n = 0usize;
    while footprint_events(&h.server) < spec.log_events as u64 {
        let session = remote
            .get(n % remote.len().max(1))
            .copied()
            .unwrap_or(sessions[0]);
        let message = n
            .is_multiple_of(2)
            .then(|| format!("away for a while ({n})"));
        h.inject(InjectOp::Away { session, message });
        n += 1;
        tick(&mut h, &mut inputs);
    }

    let out = h.server.hold_views(false);
    h.absorb(out);
    h.advance(100 * MS);

    let clients = (0..spec.clients)
        .map(|i| {
            let conn = ConnId(i as u64 + 1);
            let queued = spec.unsent_every != 0 && i % spec.unsent_every == 0;
            ClientRecord {
                conn,
                handle: u32::try_from(i + 2).expect("handle"),
                transport: TransportKind::Plain,
                peer_ip: client_ip(i),
                secrets: None,
                unsent: if queued {
                    let line =
                        format!(":r1!~r1@user1.example.net PRIVMSG #big0 :line for c{i}\r\n");
                    line.into_bytes()
                        .into_iter()
                        .cycle()
                        .take(spec.unsent_bytes)
                        .collect()
                } else {
                    Vec::new()
                },
                unread: if queued {
                    b"PRIVMSG #big0 :half a li".to_vec()
                } else {
                    Vec::new()
                },
                closing: false,
                key_update_pending: false,
                ws: None,
            }
        })
        .collect();
    let timers = h
        .timers
        .iter()
        .map(|(&timer, &at_mono_ns)| TimerRecord { timer, at_mono_ns })
        .collect();
    let now = h.time();
    HandoverState {
        server: h.server,
        clients,
        links: Vec::new(),
        p10_links: Vec::new(),
        listeners: vec![
            ListenerRecord {
                kind: ListenerKind::Mesh,
                addr: "0.0.0.0:7000".into(),
                handle: 0,
            },
            ListenerRecord {
                kind: ListenerKind::Client { tls: false },
                addr: "0.0.0.0:6667".into(),
                handle: 1,
            },
        ],
        counters: RuntimeCounters {
            next_link: 1,
            next_request: h.next_request + 1,
            next_conn: spec.clients as u64 + 1,
            links_up: 0,
            links_down: 0,
            next_p10_link: 1,
        },
        timers,
        pending_auth: Vec::new(),
        pending_lookups: Vec::new(),
        pending_webirc: Vec::new(),
        pending_oper: Vec::new(),
        clock: ClockOrigin {
            mono_ns: now.mono_ns,
            unix_ms: now.wall_ms,
            wall_offset_ms: 0,
            raw_ns: None,
        },
        incarnation: Incarnation(T0_WALL),
        frozen_at_mono_ns: now.mono_ns,
        last_upgrade: None,
    }
}

/// Events the node holds: live (uncompacted) plus archived.
pub fn footprint_events(server: &Server) -> u64 {
    let f = server.node().footprint();
    f.log_len + f.archive_len
}
