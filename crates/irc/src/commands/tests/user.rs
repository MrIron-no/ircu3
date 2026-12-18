//! User and message commands on a `Server` around a real single-member `Node`, driven over client bytes.

use crate::server::{ConnId, Server};

use std::collections::BTreeMap;

use ircu3_core::event::{ChanFlag, Event, ModeChange, Payload};

use ircu3_core::hlc::Stamp;

use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId, Time};

use ircu3_node::config::{LinkSpec, Member, NetworkConfig, NodeConfig, Role};

use ircu3_node::frame::{Beacon, Digest, Frame, Hello};

use ircu3_node::io::{InjectOp, Input, LinkId, Output, RequestId};

use crate::config::ServerConfig;

use crate::server::{PeerInfo, ServerInput, ServerOutput, ServerTimer};

pub(crate) const S: &str = "hub1.testnet";

pub(crate) const T0: u64 = 1_767_225_600_000;

pub(crate) const MS: u64 = 1_000_000;

pub(crate) fn t(ms: u64) -> Time {
    Time {
        wall_ms: T0 + ms,
        mono_ns: ms * MS,
    }
}

/// Hubs hub1..hubN, fully meshed; this server is hub1.
pub(crate) fn node_cfg(n: u32) -> NodeConfig {
    let members = (1..=n)
        .map(|i| Member {
            name: format!("hub{i}"),
            id: ServerId(i),
            role: Role::Hub,
            address: Some(format!("hub{i}:7000")),
            cert_sha256: vec!["0".repeat(64)],
            key_sha256: Vec::new(),
            votes: None,
            client_address: None,
        })
        .collect();
    let mut links = Vec::new();
    for a in 1..=n {
        for b in a + 1..=n {
            links.push(LinkSpec {
                a: format!("hub{a}"),
                b: format!("hub{b}"),
            });
        }
    }
    let network = NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members,
        links,
    };
    let mut cfg = NodeConfig::with_defaults("hub1", ServerId(1), network);
    // What clients see of a split, IRCu's way: the Netsplit right after the Partition.
    cfg.netsplit_delay_ms = Some(0);
    cfg.join_grace_ms = 10;
    cfg.heartbeat_interval_ms = 50;
    cfg.reachability_timeout_ms = 100;
    cfg
}

/// The server plus a tiny host: timers and per-connection output.
pub(crate) struct H {
    pub(crate) server: Server,
    pub(crate) now_ms: u64,
    pub(crate) timers: BTreeMap<ServerTimer, u64>,
    pub(crate) rx: BTreeMap<ConnId, Vec<u8>>,
    pub(crate) next_host_request: u64,
}

impl H {
    /// Ready with the default rules active.
    pub(crate) fn ready() -> H {
        H::with_cfg(ServerConfig::new(S, "testnet"))
    }

    pub(crate) fn with_cfg(cfg: ServerConfig) -> H {
        let mut h = H::with_node(node_cfg(1), cfg);
        h.advance(300);
        assert_eq!(
            h.server.state().rules_version,
            ircu3_node::config::DEFAULT_MAX_RULES_VERSION
        );
        h
    }

    pub(crate) fn with_node(node: NodeConfig, cfg: ServerConfig) -> H {
        let (server, out) =
            Server::new(node, crate::config::unthrottled(cfg), Incarnation(7), t(0));
        let mut h = H {
            server,
            now_ms: 0,
            timers: BTreeMap::new(),
            rx: BTreeMap::new(),
            next_host_request: 0,
        };
        h.absorb(out);
        h
    }

    pub(crate) fn absorb(&mut self, out: Vec<ServerOutput>) {
        for o in out {
            match o {
                ServerOutput::Node(Output::SetTimer { timer, at_mono_ns }) => {
                    self.timers.insert(ServerTimer::Node(timer), at_mono_ns);
                }
                ServerOutput::SetSweep { at_mono_ns } => {
                    self.timers.insert(ServerTimer::Sweep, at_mono_ns);
                }
                ServerOutput::ClientSend { conn, data, .. } => {
                    self.rx.entry(conn).or_default().extend(data);
                }
                _ => {}
            }
        }
    }

    pub(crate) fn input(&mut self, input: ServerInput) {
        let out = self.server.handle(t(self.now_ms), input);
        self.absorb(out);
    }

    /// Fire every timer due up to `ms`, in time order.
    pub(crate) fn advance(&mut self, ms: u64) {
        let target = ms * MS;
        loop {
            let next = self
                .timers
                .iter()
                .filter(|(_, at)| **at <= target)
                .min_by_key(|(_, at)| **at)
                .map(|(k, at)| (*k, *at));
            let Some((timer, at)) = next else {
                break;
            };
            self.timers.remove(&timer);
            self.now_ms = self.now_ms.max(at / MS);
            let input = match timer {
                ServerTimer::Node(timer) => ServerInput::Node(Input::TimerFired { timer }),
                ServerTimer::Sweep => ServerInput::Sweep,
            };
            self.input(input);
        }
        self.now_ms = ms;
    }

    pub(crate) fn send(&mut self, conn: ConnId, text: &str) {
        self.input(ServerInput::ClientBytes {
            conn,
            data: format!("{text}\r\n").into_bytes(),
        });
    }

    /// Every complete line received on `conn` since the last call.
    pub(crate) fn take(&mut self, conn: ConnId) -> Vec<String> {
        let data = self.rx.remove(&conn).unwrap_or_default();
        let text = String::from_utf8(data).expect("utf8");
        assert!(text.is_empty() || text.ends_with("\r\n"), "partial line");
        text.split("\r\n")
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// Open and register `nick` (with `caps` if not empty); the welcome burst is consumed.
    pub(crate) fn client_caps(&mut self, id: u64, nick: &str, caps: &str) -> (ConnId, SessionId) {
        let conn = ConnId(id);
        self.input(ServerInput::ClientOpen {
            conn,
            peer: PeerInfo {
                ip: format!("192.0.2.{id}"),
                tls: false,
                cert_sha256: None,
                ..PeerInfo::default()
            },
        });
        let cap = if caps.is_empty() {
            String::new()
        } else {
            format!("CAP LS 302\r\nCAP REQ :{caps}\r\n")
        };
        let end = if caps.is_empty() { "" } else { "\r\nCAP END" };
        self.send(
            conn,
            &format!("{cap}NICK {nick}\r\nUSER {nick} 0 * :Real {nick}{end}"),
        );
        let lines = self.take(conn);
        assert!(has(&lines, " 001 "), "no welcome: {lines:?}");
        (conn, self.server.session_of(conn).expect("registered"))
    }

    pub(crate) fn client(&mut self, id: u64, nick: &str) -> (ConnId, SessionId) {
        self.client_caps(id, nick, "")
    }

    pub(crate) fn host_inject(&mut self, op: InjectOp) {
        self.next_host_request += 1;
        let request = RequestId(self.next_host_request);
        self.input(ServerInput::Node(Input::Inject { request, op }));
    }

    pub(crate) fn join(&mut self, session: SessionId, channel: &str) {
        self.host_inject(InjectOp::Join {
            session,
            channel: channel.into(),
            key: None,
        });
    }

    pub(crate) fn mode(&mut self, actor: SessionId, channel: &str, changes: Vec<ModeChange>) {
        self.host_inject(InjectOp::Mode {
            session: actor,
            channel: channel.into(),
            changes,
        });
    }

    pub(crate) fn nick_of(&self, session: SessionId) -> Option<String> {
        self.server
            .state()
            .users
            .get(&session)
            .map(|u| u.nick.clone())
    }

    /// Register a user with no local connection (another server's user, as far as commands can tell).
    pub(crate) fn remote_user(&mut self, session: SessionId, nick: &str) {
        self.host_inject(InjectOp::Register {
            session,
            nick: nick.into(),
            ident: "~r".into(),
            host: "remote.example".into(),
            realname: "R".into(),
            account: None,
            invisible: false,
        });
        assert!(self.server.state().users.contains_key(&session));
    }
}

/// A three-hub network where hub1 hosts `alice` and hub2 connected `far` (session 99) and then went silent: hub1
/// partitioned hub2 off and ended the soft split with the `Netsplit`, so `far` is gone.
pub(crate) fn with_split_far() -> (H, ConnId, SessionId) {
    let (h, a, sa) = far_cut_off(node_cfg(3));
    assert!(h.server.state().soft_split.is_empty());
    assert!(!h.server.state().users.contains_key(&SessionId(99)));
    assert_eq!(h.server.find_user("far"), None);
    (h, a, sa)
}

/// [`with_split_far`] with the `Netsplit` held back: hub2 is in the soft split, and `far` is a soft user, still
/// shown to clients.
pub(crate) fn with_soft_far() -> (H, ConnId, SessionId) {
    let mut cfg = node_cfg(3);
    cfg.netsplit_delay_ms = Some(u64::MAX);
    let (h, a, sa) = far_cut_off(cfg);
    assert!(h.server.state().soft_split.contains_key(&ServerId(2)));
    assert!(h.server.find_user("far").is_some());
    (h, a, sa)
}

/// hub1 under `cfg` hosts `alice`; hub2 connects `far` and goes silent; hub1 partitions it off.
fn far_cut_off(cfg: NodeConfig) -> (H, ConnId, SessionId) {
    let mut h = H::with_node(cfg, ServerConfig::new(S, "testnet"));
    h.advance(20);
    let (a, sa) = h.client(1, "alice");
    h.input(ServerInput::Node(Input::LinkUp {
        link: LinkId(1),
        peer: ServerId(2),
    }));
    // The peer's version preamble comes before its Hello.
    h.input(ServerInput::Node(Input::Bytes {
        link: LinkId(1),
        data: ircu3_node::frame::Preamble::ours(ircu3_node::frame::ProtocolRange::BUILD).encode(),
    }));
    peer_frame(
        &mut h,
        &Frame::Hello(Hello {
            server: ServerId(2),
            incarnation: Incarnation(102),
            max_rules_version: ircu3_core::rules::SUPPORTED_MAX_RULES,
            active_rules_version: 1,
            seq_vector: BTreeMap::new(),
            ready: true,
            pruned: BTreeMap::new(),
            votes: 0,
            lowest_hub: ServerId(u32::MAX),
            branch: None,
            side: None,
        }),
    );
    h.now_ms = 30;
    let hlc = Stamp {
        wall_ms: T0 + 5,
        counter: 1,
        server: ServerId(2),
        incarnation: Incarnation(102),
    };
    peer_frame(
        &mut h,
        &Frame::Digest(Digest::from(Beacon {
            origin: HUB2,
            beacon_no: 1,
            last_seq: 0,
            hlc,
            frontier: hlc,
            max_rules_version: ircu3_core::rules::SUPPORTED_MAX_RULES,
            view: BTreeMap::new(),
            branch: None,
            offer: None,
            held: Vec::new(),
        })),
    );
    h.advance(60);
    assert!(h.server.visible().contains(&ServerId(2)), "hub2 visible");
    let far = SessionId(99);
    peer_frame(
        &mut h,
        &Frame::Event(Event {
            origin: HUB2,
            seq: 1,
            stamp: Stamp {
                wall_ms: T0 + 56,
                counter: 0,
                ..hlc
            },
            session: Some((far, Generation(0))),
            payload: Payload::UserConnect {
                session: far,
                nick: "far".into(),
                ident: "~f".into(),
                host: "far.example".into(),
            },
        }),
    );
    assert!(h.server.find_user("far").is_some(), "far visible");
    // hub2 stops beaconing and leaves the visible set; its user stays shown until the Netsplit.
    h.advance(400);
    assert!(!h.server.visible().contains(&ServerId(2)));
    assert!(h.server.find_user("far").is_some());
    // Past the partition settle time: the Partition (and, unless held back, the Netsplit).
    h.advance(400 + 3_000);
    assert_eq!(h.server.state().side, Some([ServerId(1)].into()));
    h.take(a);
    (h, a, sa)
}

pub(crate) const HUB2: OriginId = OriginId {
    server: ServerId(2),
    incarnation: Incarnation(102),
};

pub(crate) fn peer_frame(h: &mut H, f: &Frame) {
    h.input(ServerInput::Node(Input::Bytes {
        link: LinkId(1),
        data: f.encode(),
    }));
}

pub(crate) fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

pub(crate) fn m(flag: ChanFlag, on: bool) -> ModeChange {
    ModeChange::Flag { flag, on }
}
