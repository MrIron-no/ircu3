//! The P10 border driven through `Server::handle` on a gateway member (hub1, the server under test, `B::server`)
//! with one real hub behind it (hub2, `B::hub`, holding the network's only vote), mesh bytes carried between them as
//! they are sent. The gateway takes no clients: the test clients connect to hub2, and everything they see of the P10
//! side crosses the mesh. P10 link inputs go to the gateway; its link lines are collected.

use std::collections::{BTreeMap, VecDeque};

use ircu3_core::event::{Event, Payload};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Incarnation, OriginId, ServerId, SessionId, Time};
use ircu3_core::netconfig;
use ircu3_core::p10::{P10Config, ServerNumeric};
use ircu3_core::rules;
use ircu3_core::state::UserModes;
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, NodeConfig, Role};
use ircu3_node::frame::{Beacon, Digest, Frame, Hello};
use ircu3_node::io::{Input, LinkId, Message, MsgKind, MsgTarget, Output, RequestId};

use crate::config::ServerConfig;
use crate::p10link::{P10Input, P10LinkId, P10LinkInfo, P10LinkState, P10Output};
use crate::server::{ConnId, PeerInfo, Server, ServerInput, ServerOutput, ServerTimer};

const T0: u64 = 1_767_225_600_000;
const MS: u64 = 1_000_000;
/// The gateway's server name.
const S: &str = "hub1.testnet";
/// hub2's server name: the clients' server.
const HUB: &str = "hub2.testnet";
const ADMIN: [u8; 32] = [7; 32];
/// The mesh's P10 server: numeric 1 (`AB`).
const MESH: &str = "mesh.testnet";
const PEER: &str = "services.testnet";
const PASSWORD: &str = "gnuworld-link-dev";
const LINK: P10LinkId = P10LinkId(1);
/// hub2's id and incarnation.
const HUB_ORIGIN: OriginId = OriginId {
    server: ServerId(3),
    incarnation: Incarnation(103),
};
/// The gateway's mesh link to hub2, and hub2's to the gateway.
const GW_TO_HUB: LinkId = LinkId(9);
const HUB_TO_GW: LinkId = LinkId(1);

fn t(ms: u64) -> Time {
    Time {
        wall_ms: T0 + ms,
        mono_ns: ms * MS,
    }
}

fn node_cfg() -> NodeConfig {
    node_cfg_with(false)
}

/// The gateway's node config: [`network`] with leaf1 when `leaf`.
fn node_cfg_with(leaf: bool) -> NodeConfig {
    node_cfg_of("hub1", ServerId(1), leaf)
}

fn node_cfg_of(name: &str, id: ServerId, leaf: bool) -> NodeConfig {
    let mut cfg = NodeConfig::with_defaults(name, id, network(leaf));
    cfg.admin_key = Some(netconfig::public_key(&ADMIN));
    cfg.join_grace_ms = 10;
    cfg.heartbeat_interval_ms = 50;
    cfg.reachability_timeout_ms = 100;
    // The gate opens once hub2 confirms the lease, without waiting for it to settle: the border tests are about what
    // the border does with an open or closed gate.
    cfg.p10_lease_stable_ms = 0;
    cfg
}

/// hub1 (server 1) and hub2 (server 3), linked; with `leaf` a third member, leaf1 (server 2, a leaf behind the
/// gateway's mesh link 1, played by [`Leaf`]).
fn network(leaf: bool) -> NetworkConfig {
    let member = |name: &str, id: u32, role: Role| Member {
        name: name.into(),
        id: ServerId(id),
        role,
        address: Some(format!("{name}:7000")),
        cert_sha256: vec!["0".repeat(64)],
        key_sha256: Vec::new(),
        votes: None,
        client_address: None,
    };
    let mut members = vec![member("hub1", 1, Role::Hub), member("hub2", 3, Role::Hub)];
    let mut links = vec![LinkSpec {
        a: "hub1".into(),
        b: "hub2".into(),
    }];
    if leaf {
        members.push(member("leaf1", 2, Role::Leaf));
        links.push(LinkSpec {
            a: "hub1".into(),
            b: "leaf1".into(),
        });
    }
    NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members,
        links,
    }
}

/// Makes hub1, the server under test, the gateway member that hosts the border: zero votes, no mesh address, linked
/// to hubs only. leaf1, when present, becomes a hub without votes; hub2 holds the only vote.
fn make_gateway(config: &mut netconfig::NetConfig) {
    use netconfig::NetRole;
    for m in &mut config.members {
        match m.name.as_str() {
            "hub1" => {
                m.role = NetRole::Gateway;
                m.votes = 0;
                m.address = None;
            }
            "leaf1" => {
                m.role = NetRole::Hub;
                m.votes = 0;
            }
            _ => m.votes = 1,
        }
    }
}

fn info(outbound: bool) -> P10LinkInfo {
    P10LinkInfo {
        name: PEER.into(),
        password: PASSWORD.into(),
        outbound,
        remote: "192.0.2.51:4400".into(),
        cert_sha256: None,
        ping_freq_ms: 90_000,
    }
}

/// Which server an input is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Side {
    Gateway,
    Hub,
}

/// The gateway and hub2 plus a small host: timers, client bytes (hub2's), P10 link lines (the gateway's), mesh bytes
/// carried between the two at once.
struct B {
    /// The gateway (hub1).
    server: Server,
    /// hub2, the clients' server.
    hub: Server,
    now_ms: u64,
    timers: BTreeMap<(Side, ServerTimer), u64>,
    /// Bytes sent to hub2's clients.
    rx: BTreeMap<ConnId, Vec<u8>>,
    /// Lines sent on the P10 link since the last `take_link`.
    link: Vec<String>,
    /// `Close` reasons for the link.
    closed: Vec<String>,
    warnings: Vec<String>,
    /// Bytes the gateway sent on its other mesh links (to leaf1).
    mesh: Vec<Vec<u8>>,
    /// The link between the gateway and hub2 carries nothing (both fall silent to each other).
    cut: bool,
    /// hub2's bytes to the gateway are held, to reach it in one read ([`B::hub_read`]).
    held: Option<Vec<u8>>,
    /// The gateway's bytes to hub2 are held, to reach it in one read ([`B::gateway_read`]).
    held_down: Option<Vec<u8>>,
    queue: VecDeque<(Side, ServerInput)>,
    /// hub2's client `alice`'s numnick, once she has one. Her numnick is replicated and derived from her session
    /// (`State::numnicks`), so it is no fixed string: the lines of these tests name her [`ALICE_NN`], which
    /// [`B::peer`] and the link capture swap with the real one.
    alice: Option<String>,
}

/// The name these tests give alice's numnick (see [`B::alice`]).
const ALICE_NN: &str = "ABAAA";

impl B {
    /// The border, signed config 1 with the P10 table.
    fn new() -> B {
        B::build(None)
    }

    /// [`B::new`] on a network where `leaf` (leaf1, a fake mesh member behind mesh link 1) is linked and beaconing.
    fn with_leaf(leaf: &mut Leaf) -> B {
        B::build(Some(leaf))
    }

    fn build(mut leaf: Option<&mut Leaf>) -> B {
        let with_leaf = leaf.is_some();
        let (server, out) = Server::new(
            node_cfg_with(with_leaf),
            crate::config::unthrottled(ServerConfig::new(S, "testnet")),
            Incarnation(7),
            t(0),
        );
        let (hub, hub_out) = Server::new(
            node_cfg_of("hub2", HUB_ORIGIN.server, with_leaf),
            crate::config::unthrottled(ServerConfig::new(HUB, "testnet")),
            HUB_ORIGIN.incarnation,
            t(0),
        );
        let mut b = B {
            server,
            hub,
            now_ms: 0,
            timers: BTreeMap::new(),
            rx: BTreeMap::new(),
            link: Vec::new(),
            closed: Vec::new(),
            warnings: Vec::new(),
            mesh: Vec::new(),
            cut: false,
            held: None,
            held_down: None,
            alice: None,
            queue: VecDeque::new(),
        };
        b.absorb(Side::Gateway, out);
        b.absorb(Side::Hub, hub_out);
        // Every stepped change is checked against a whole diff, and every pass must leave nothing to send.
        b.server.set_p10_step_check(true);
        b.queue.push_back((
            Side::Gateway,
            ServerInput::Node(Input::LinkUp {
                link: GW_TO_HUB,
                peer: HUB_ORIGIN.server,
            }),
        ));
        b.queue.push_back((
            Side::Hub,
            ServerInput::Node(Input::LinkUp {
                link: HUB_TO_GW,
                peer: ServerId(1),
            }),
        ));
        b.pump();
        match leaf.as_deref_mut() {
            Some(leaf) => {
                leaf.establish(&mut b);
                leaf.live_until(&mut b, 300);
            }
            None => b.advance(300),
        }
        let mut config = network(with_leaf).to_net_config(1, netconfig::public_key(&ADMIN));
        make_gateway(&mut config);
        config.p10 = Some(Box::new(P10Config {
            name: MESH.into(),
            numeric: ServerNumeric(1),
            description: "the ircu3 mesh".into(),
            gateway: "hub1".into(),
            oper_class: "oper".into(),
            uworld: vec![PEER.into()],
            servers: vec![PEER.into(), "*.p10.example".into()],
            uplinks: vec![PEER.into()],
            network_features: false,
            network_time: false,
        }));
        b.input(ServerInput::Node(Input::ProposeNetworkConfig {
            request: RequestId(1 << 40),
            signature: config.sign(&ADMIN),
            config,
            expect_head: None,
        }));
        assert!(b.server.node().is_p10_gateway(), "border");
        assert!(b.server.is_gateway() && !b.server.takes_clients());
        assert!(b.hub.state().network.is_some(), "hub2 has the config");
        // hub2 confirms the border's hub lease: the link gate opens.
        let until = b.now_ms + 300;
        match leaf {
            Some(leaf) => leaf.live_until(&mut b, until),
            None => b.advance(until),
        }
        assert!(b.server.node().p10_may_link(t(b.now_ms)), "hub lease");
        assert!(b.hub.ready(), "hub2 ready");
        b
    }

    fn absorb(&mut self, side: Side, out: Vec<ServerOutput>) {
        for o in out {
            match o {
                ServerOutput::Node(Output::SetTimer { timer, at_mono_ns }) => {
                    self.timers
                        .insert((side, ServerTimer::Node(timer)), at_mono_ns);
                }
                ServerOutput::SetSweep { at_mono_ns } => {
                    self.timers.insert((side, ServerTimer::Sweep), at_mono_ns);
                }
                ServerOutput::ClientSend { conn, data, .. } => {
                    assert_eq!(side, Side::Hub, "the gateway has no clients");
                    self.rx.entry(conn).or_default().extend(data);
                }
                ServerOutput::P10(P10Output::Send { link, line }) => {
                    assert_eq!((side, link), (Side::Gateway, LINK));
                    let line = match self.alice_numnick() {
                        Some(real) => line.replace(&real, ALICE_NN),
                        None => line,
                    };
                    self.link.push(line);
                }
                ServerOutput::P10(P10Output::Close { reason, .. }) => self.closed.push(reason),
                ServerOutput::Warning { text } => self.warnings.push(text),
                ServerOutput::Node(Output::Send { link, data }) => match (side, link) {
                    (Side::Gateway, GW_TO_HUB) if self.held_down.is_some() => {
                        self.held_down.get_or_insert_default().extend(data);
                    }
                    (Side::Gateway, GW_TO_HUB) => {
                        if !self.cut {
                            self.queue.push_back((
                                Side::Hub,
                                ServerInput::Node(Input::Bytes {
                                    link: HUB_TO_GW,
                                    data,
                                }),
                            ));
                        }
                    }
                    (Side::Hub, HUB_TO_GW) if self.held.is_some() => {
                        self.held.get_or_insert_default().extend(data);
                    }
                    (Side::Hub, HUB_TO_GW) => {
                        if !self.cut {
                            self.queue.push_back((
                                Side::Gateway,
                                ServerInput::Node(Input::Bytes {
                                    link: GW_TO_HUB,
                                    data,
                                }),
                            ));
                        }
                    }
                    (Side::Gateway, _) => self.mesh.push(data),
                    (Side::Hub, _) => {}
                },
                _ => {}
            }
        }
    }

    /// Runs the queued inputs, and what they make the other server do, until nothing is left.
    fn pump(&mut self) {
        while let Some((side, input)) = self.queue.pop_front() {
            let now = t(self.now_ms);
            let out = match side {
                Side::Gateway => self.server.handle(now, input),
                Side::Hub => self.hub.handle(now, input),
            };
            self.absorb(side, out);
        }
    }

    /// An input of the gateway.
    fn input(&mut self, input: ServerInput) {
        self.queue.push_back((Side::Gateway, input));
        self.pump();
    }

    /// An input of hub2.
    fn hub_input(&mut self, input: ServerInput) {
        self.queue.push_back((Side::Hub, input));
        self.pump();
    }

    /// What `f` makes hub2 send the gateway reaches it in one read (one node input), as from a stalled reader.
    fn hub_read(&mut self, f: impl FnOnce(&mut B)) {
        self.held = Some(Vec::new());
        f(self);
        let data = self.held.take().unwrap_or_default();
        if !data.is_empty() {
            self.input(ServerInput::Node(Input::Bytes {
                link: GW_TO_HUB,
                data,
            }));
        }
    }

    /// What `f` makes the gateway send hub2 reaches it in one read (one node input), as from a stalled reader.
    fn gateway_read(&mut self, f: impl FnOnce(&mut B)) {
        self.held_down = Some(Vec::new());
        f(self);
        let data = self.held_down.take().unwrap_or_default();
        if !data.is_empty() {
            self.hub_input(ServerInput::Node(Input::Bytes {
                link: HUB_TO_GW,
                data,
            }));
        }
    }

    /// Head-in-sand settings for both servers.
    fn set_his(&mut self, his: crate::config::HisConfig) {
        self.server.set_his(his.clone());
        self.hub.set_his(his);
    }

    /// Proposes `config`, signed by the admin, on the gateway.
    fn propose(&mut self, request: u64, config: netconfig::NetConfig) {
        self.input(ServerInput::Node(Input::ProposeNetworkConfig {
            request: RequestId(request),
            signature: config.sign(&ADMIN),
            config,
            expect_head: None,
        }));
    }

    /// Fires the timers of both servers due up to `ms`, in order.
    fn advance(&mut self, ms: u64) {
        let target = ms * MS;
        while let Some((key, at)) = self
            .timers
            .iter()
            .filter(|(_, at)| **at <= target)
            .min_by_key(|(_, at)| **at)
            .map(|(k, at)| (*k, *at))
        {
            self.timers.remove(&key);
            self.now_ms = self.now_ms.max(at / MS);
            let (side, timer) = key;
            let input = match timer {
                ServerTimer::Node(timer) => ServerInput::Node(Input::TimerFired { timer }),
                ServerTimer::Sweep => ServerInput::Sweep,
            };
            self.queue.push_back((side, input));
            self.pump();
        }
        self.now_ms = ms;
    }

    fn up(&mut self, outbound: bool) {
        self.input(ServerInput::P10(P10Input::LinkUp {
            link: LINK,
            info: info(outbound),
        }));
    }

    /// One line from the peer.
    fn peer(&mut self, line: &str) {
        let line = match self.alice_numnick() {
            Some(real) => line.replace(ALICE_NN, &real),
            None => line.to_string(),
        };
        self.input(ServerInput::P10(P10Input::Line { link: LINK, line }));
    }

    /// Lines from the peer in one read: the gateway translates them in one pass, into one batch of ops (one event).
    fn peer_read(&mut self, lines: &[&str]) {
        let (last, first) = lines.split_last().expect("lines");
        for line in first {
            let line = match self.alice_numnick() {
                Some(real) => line.replace(ALICE_NN, &real),
                None => line.to_string(),
            };
            let l = self.server.border.links.get_mut(&LINK).expect("link");
            l.proto.queued += line.len();
            l.proto.queue.push_back(line);
        }
        self.peer(last);
    }

    /// Alice's numnick in the gateway's state ([`B::alice`]), kept once known.
    fn alice_numnick(&mut self) -> Option<String> {
        if self.alice.is_none() {
            let st = self.server.node().state();
            self.alice = st
                .nicks
                .get("alice")
                .filter(|s| st.p10.user(**s).is_none())
                .and_then(|s| ircu3_p10::project::numnick_of(st, *s))
                .map(|n| n.to_string());
        }
        self.alice.clone()
    }

    fn down(&mut self, reason: &str) {
        self.input(ServerInput::P10(P10Input::LinkDown {
            link: LINK,
            reason: reason.to_string(),
        }));
    }

    /// The numnick the border gave the mesh session `sid` on the link.
    /// The numnick of `sid` as the captured link lines show it (alice's is [`ALICE_NN`]).
    fn numeric(&self, sid: SessionId) -> String {
        let n = self.server.border.links[&LINK]
            .proto
            .numnicks
            .get(sid)
            .expect("introduced")
            .to_string();
        if self.alice.as_deref() == Some(n.as_str()) {
            ALICE_NN.to_string()
        } else {
            n
        }
    }

    /// Lets the node take every waiting peer line.
    fn settle(&mut self) {
        for _ in 0..1000 {
            if self.server.border.links[&LINK].proto.queue.is_empty() {
                return;
            }
            self.advance(self.now_ms + 100);
        }
        panic!("lines still waiting");
    }

    fn take_link(&mut self) -> Vec<String> {
        std::mem::take(&mut self.link)
    }

    /// A registered client `nick` of hub2 from 192.0.2.`id`; its welcome is consumed.
    fn client(&mut self, id: u64, nick: &str) -> (ConnId, SessionId) {
        let conn = ConnId(id);
        self.hub_input(ServerInput::ClientOpen {
            conn,
            peer: PeerInfo {
                ip: format!("192.0.2.{id}"),
                ..PeerInfo::default()
            },
        });
        self.send(
            conn,
            &format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}"),
        );
        let lines = self.take(conn);
        assert!(lines.iter().any(|l| l.contains(" 001 ")), "{lines:?}");
        (conn, self.hub.session_of(conn).expect("registered"))
    }

    /// Client bytes to hub2.
    fn send(&mut self, conn: ConnId, text: &str) {
        let data = format!("{text}\r\n").into_bytes();
        self.hub_input(ServerInput::ClientBytes { conn, data });
    }

    fn take(&mut self, conn: ConnId) -> Vec<String> {
        let data = self.rx.remove(&conn).unwrap_or_default();
        String::from_utf8(data)
            .expect("utf8")
            .split("\r\n")
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }

    fn cmd(&mut self, conn: ConnId, text: &str) -> Vec<String> {
        self.send(conn, text);
        self.take(conn)
    }

    /// GNUWorld's handshake (`PASS`, `SERVER … J11 Az]]] +s6`), accepted on an inbound link.
    fn gnuworld_links(&mut self) {
        self.up(false);
        self.peer(&format!("PASS :{PASSWORD}"));
        self.peer(&format!(
            "SERVER {PEER} 1 1767225000 1767225600 J11 Az]]] +s6 :ircu3 test services"
        ));
    }

    /// GNUWorld's burst after our `EB`: X (`+iodk`, ancient TS), a fake server with a client, X opped in `#chan`,
    /// `EB` and `EA`.
    fn gnuworld_bursts(&mut self) {
        for line in [
            "Az N X 1 31337 cservice undernet.org +iodk AAAAAA AzAAA :For help type: /msg X help",
            "Az S fake.p10.example 2 0 1767225600 J11 BA]]] + :a fake server",
            "BA EB",
            "BA EA",
            "BA N Clone 2 1767225000 clone fake.p10.example +i AAAAAA BAAAA :Clone",
            "Az B #chan 1767225000 +tnR AzAAA:o",
            "Az EB",
            "Az EA",
        ] {
            self.peer(line);
        }
    }
}

mod in_order;

fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

/// leaf1 (server 2, incarnation 102) behind mesh link 1: its events and messages reach the
/// border as frames, as from a real member.
#[derive(Default)]
struct Leaf {
    seq: u64,
    beacon_no: u64,
    msg_seq: u64,
}

impl Leaf {
    const ORIGIN: OriginId = OriginId {
        server: ServerId(2),
        incarnation: Incarnation(102),
    };

    fn stamp(b: &B, counter: u32) -> Stamp {
        Stamp {
            wall_ms: T0 + b.now_ms,
            counter,
            server: Leaf::ORIGIN.server,
            incarnation: Leaf::ORIGIN.incarnation,
        }
    }

    fn frame(b: &mut B, f: &Frame) {
        b.input(ServerInput::Node(Input::Bytes {
            link: LinkId(1),
            data: f.encode(),
        }));
    }

    fn establish(&mut self, b: &mut B) {
        b.input(ServerInput::Node(Input::LinkUp {
            link: LinkId(1),
            peer: Leaf::ORIGIN.server,
        }));
        // The peer's version preamble comes before its Hello.
        b.input(ServerInput::Node(Input::Bytes {
            link: LinkId(1),
            data: ircu3_node::frame::Preamble::ours(ircu3_node::frame::ProtocolRange::BUILD)
                .encode(),
        }));
        let hello = Hello {
            server: Leaf::ORIGIN.server,
            incarnation: Leaf::ORIGIN.incarnation,
            max_rules_version: rules::SUPPORTED_MAX_RULES,
            active_rules_version: 1,
            seq_vector: BTreeMap::new(),
            ready: true,
            pruned: BTreeMap::new(),
            votes: 0,
            lowest_hub: ServerId(u32::MAX),
            branch: None,
            side: None,
        };
        Leaf::frame(b, &Frame::Hello(hello));
    }

    fn beacon(&mut self, b: &mut B) {
        self.beacon_no += 1;
        let hlc = Leaf::stamp(b, 0);
        let beacon = Beacon {
            origin: Leaf::ORIGIN,
            beacon_no: self.beacon_no,
            last_seq: self.seq,
            hlc,
            frontier: hlc,
            max_rules_version: rules::SUPPORTED_MAX_RULES,
            view: BTreeMap::new(),
            branch: None,
            offer: None,
            held: Vec::new(),
        };
        Leaf::frame(b, &Frame::Digest(Digest::from(beacon)));
    }

    /// Beacon every 20 ms up to `ms`.
    fn live_until(&mut self, b: &mut B, ms: u64) {
        while b.now_ms < ms {
            let next = (b.now_ms + 20).min(ms);
            b.advance(next);
            self.beacon(b);
        }
    }

    fn event(&mut self, b: &mut B, payload: Payload) {
        self.seq += 1;
        let counter = u32::try_from(self.seq).expect("small");
        let e = Event {
            origin: Leaf::ORIGIN,
            seq: self.seq,
            stamp: Leaf::stamp(b, counter),
            session: None,
            payload,
        };
        Leaf::frame(b, &Frame::Event(e));
    }

    /// A user of leaf1 (a client there), introduced as its server would.
    fn user(&mut self, b: &mut B, session: SessionId, nick: &str) {
        self.event(
            b,
            Payload::UserIntroduce {
                account_id: 0,
                account_flags: 0,
                session,
                nick: nick.into(),
                ident: "~far".into(),
                host: "far.example".into(),
                ip: "192.0.2.77".into(),
                realname: "Far Away".into(),
                account: None,
                umodes: UserModes::default(),
                tls: false,
                invisible: false,
            },
        );
    }

    /// A message a client of leaf1 sent: what leaf1's node floods (frame kind 9).
    fn message(
        &mut self,
        b: &mut B,
        from: SessionId,
        target: MsgTarget,
        kind: MsgKind,
        text: &str,
    ) {
        self.msg_seq += 1;
        let m = Message {
            origin: Leaf::ORIGIN,
            msg_seq: self.msg_seq,
            stamp: Leaf::stamp(b, 1000 + u32::try_from(self.msg_seq).expect("small")),
            after_seq: self.seq,
            from,
            target,
            kind,
            text: text.into(),
            tags: BTreeMap::new(),
        };
        Leaf::frame(b, &Frame::Message(m));
    }
}

#[test]
fn an_inbound_link_answers_with_pass_server_burst_and_eb() {
    let mut b = B::new();
    b.up(false);
    assert!(
        b.take_link().is_empty(),
        "an accepted link waits for the peer"
    );
    b.gnuworld_links();
    let lines = b.take_link();
    assert_eq!(lines[0], format!("PASS :{PASSWORD}"));
    assert!(
        lines[1].starts_with(&format!("SERVER {MESH} 1 "))
            && lines[1].ends_with(" J10 AB]]] +h6 :the ircu3 mesh"),
        "{lines:?}"
    );
    assert_eq!(lines.last().map(String::as_str), Some("AB EB"), "{lines:?}");
    let p10 = &b.server.state().p10;
    assert_eq!(
        p10.servers.get(&ServerNumeric(51)).map(|s| s.name.as_str()),
        Some(PEER)
    );
    assert!(b.closed.is_empty(), "{:?}", b.closed);
}

#[test]
fn an_outbound_link_introduces_itself_at_once() {
    let mut b = B::new();
    b.up(true);
    let lines = b.take_link();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0], format!("PASS :{PASSWORD}"));
    assert!(
        lines[1].starts_with(&format!("SERVER {MESH} 1 ")),
        "{lines:?}"
    );
    b.peer(&format!("PASS :{PASSWORD}"));
    b.peer(&format!(
        "SERVER {PEER} 1 1767225000 1767225600 J10 Az]]] +s6 :services"
    ));
    let lines = b.take_link();
    assert!(!has(&lines, "PASS") && !has(&lines, "SERVER"), "{lines:?}");
    assert_eq!(lines.last().map(String::as_str), Some("AB EB"), "{lines:?}");
}

#[test]
fn a_wrong_password_or_name_closes_the_link() {
    for (pass, name, why) in [
        ("wrong", PEER, "Bad password"),
        (PASSWORD, "other.testnet", "No Connect block"),
    ] {
        let mut b = B::new();
        b.up(false);
        b.peer(&format!("PASS :{pass}"));
        b.peer(&format!(
            "SERVER {name} 1 1767225000 1767225600 J10 Az]]] +s6 :services"
        ));
        let lines = b.take_link();
        assert_eq!(
            lines,
            [format!("ERROR :Closing Link: {PEER} by {MESH} ({why})")]
        );
        assert_eq!(b.closed, [why.to_string()]);
        assert!(b.server.state().p10.servers.is_empty());
        b.down(why);
        assert!(b.server.state().p10.servers.is_empty());
    }
}

/// A directly connected peer must be one of `p10.uplinks`, even with a `Connect` block and an allowed name.
#[test]
fn a_peer_that_is_no_uplink_is_refused() {
    let mut b = B::new();
    let mut config = b.server.state().network.clone().expect("config");
    config.version = 2;
    if let Some(p10) = config.p10.as_mut() {
        p10.uplinks = vec!["hub.p10.example".into()];
    }
    b.propose(1 << 40 | 2, config);
    assert_eq!(
        b.server.state().network.as_ref().map(|n| n.version),
        Some(2)
    );
    b.up(false);
    b.peer(&format!("PASS :{PASSWORD}"));
    b.peer(&format!(
        "SERVER {PEER} 1 1767225000 1767225600 J10 Az]]] +s6 :services"
    ));
    assert_eq!(
        b.take_link(),
        [format!(
            "ERROR :Closing Link: {PEER} by {MESH} (Server not allowed)"
        )]
    );
    assert_eq!(b.closed, ["Server not allowed"]);
    assert!(b.server.state().p10.servers.is_empty());
}

#[test]
fn a_protocol_other_than_10_or_11_is_refused() {
    let mut b = B::new();
    b.up(false);
    b.peer(&format!("PASS :{PASSWORD}"));
    b.peer(&format!(
        "SERVER {PEER} 1 1767225000 1767225600 J09 Az]]] +s6 :old"
    ));
    assert_eq!(b.closed, ["Incompatible protocol"]);
}

/// ircu2 `mr_server` (`m_server.c`): a start or link timestamp before `OLDEST_TS` (780000000) is refused.
#[test]
fn bogus_server_timestamps_are_refused() {
    for (start, link) in [(779_999_999, 1_767_225_600), (1_767_225_000, 0)] {
        let mut b = B::new();
        b.up(false);
        b.peer(&format!("PASS :{PASSWORD}"));
        b.peer(&format!(
            "SERVER {PEER} 1 {start} {link} J10 Az]]] +s6 :services"
        ));
        assert_eq!(b.closed, [format!("Bogus timestamps ({start} {link})")]);
    }
}

/// ircu2 `ms_server`: a server introduced behind the peer with a link timestamp before `OLDEST_TS` drops the link
/// (its start timestamp may be 0).
#[test]
fn an_introduced_server_with_a_bogus_link_timestamp_drops_the_link() {
    let mut b = B::new();
    b.gnuworld_links();
    b.gnuworld_bursts();
    assert!(b.closed.is_empty(), "{:?}", b.closed);
    b.peer("Az S old.p10.example 2 0 779999999 P10 BB]]] + :old");
    assert_eq!(b.closed, ["Bogus timestamps (0 779999999)"]);
}

#[test]
fn bursts_go_both_ways_and_eb_is_answered_ea() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.cmd(alice, "JOIN #chan");
    b.gnuworld_links();
    let ours = b.take_link();
    // A flat tree behind our server (p10-border.md "Presentation to P10"): hub2 (id 3) at 1 + 3 = `AE`, the Hydra
    // server at 1 + 1023 = `QA`; the gateway member (hub1) is no server of its own. A member's server is described as
    // the mesh's clients see it, not with the gateway's `[p10] description`. Users come from their server.
    let servers: Vec<&String> = ours.iter().filter(|l| l.starts_with("AB S ")).collect();
    assert_eq!(
        servers,
        [
            "AB S hub2.testnet 2 0 1767225600 P10 AE]]] +6 :ircu3 mesh server",
            "AB S hydra.mesh.testnet 2 0 1767225600 P10 QA]]] +6 :Hydra sessions"
        ]
    );
    assert!(
        has(&ours, "AE N alice 1 ") && has(&ours, " ABAAA :Real alice"),
        "{ours:?}"
    );
    assert!(has(&ours, "AB B #chan "), "{ours:?}");
    b.gnuworld_bursts();
    let lines = b.take_link();
    assert!(lines.contains(&"AB EA".to_string()), "{lines:?}");
    let state = b.server.state();
    let x = *state.nicks.get("x").expect("X in the mesh");
    assert!(state.p10.user(x).is_some());
    let chan = state.channels.get("#chan").expect("#chan");
    assert!(chan.members.get(&x).is_some_and(|m| m.op), "X opped");
    assert!(chan.modes.registered, "+R from the burst");
    assert!(state.users.get(&x).is_some_and(|u| u.umodes.chserv), "+k");
    // alice sees X join and get ops from the older channel's burst.
    let seen = b.take(alice);
    assert!(
        has(&seen, ":X!cservice@undernet.org JOIN #chan"),
        "{seen:?}"
    );
    // The fake server and its clone.
    assert!(b.server.state().nicks.contains_key("clone"));
}

#[test]
fn pings_are_answered_and_sent_when_idle() {
    let mut b = B::new();
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.peer("Az G !1767225600.500 mesh.testnet 1767225600.500");
    let lines = b.take_link();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("AB Z AB !1767225600.500 1767225600.500 "),
        "{lines:?}"
    );
    b.peer("Az G :I am the King, bow before me!");
    assert_eq!(
        b.take_link(),
        ["AB Z I am the King, bow before me! :Az".to_string()]
    );
    let now = b.now_ms;
    b.advance(now + 91_000);
    let lines = b.take_link();
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("AB G !") && l.contains(&format!(" {PEER} "))),
        "{lines:?}"
    );
}

#[test]
fn an_account_from_services_is_visible_on_the_mesh_user() {
    let mut b = B::new();
    let (alice, sa) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.take(alice);
    let n = b.numeric(sa);
    b.peer(&format!("Az AC {n} alice 42 0"));
    assert_eq!(
        b.server
            .state()
            .users
            .get(&sa)
            .and_then(|u| u.account.as_deref()),
        Some("alice")
    );
    let lines = b.cmd(alice, "WHOIS alice");
    assert!(
        has(&lines, " 330 alice alice alice :is logged in as"),
        "{lines:?}"
    );
    // Nothing is sent back: the mirror already has it.
    assert!(!has(&b.take_link(), " AC "));
}

#[test]
fn private_messages_go_both_ways() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.take(alice);
    b.send(alice, "PRIVMSG X :login alice secret");
    assert!(
        b.take_link()
            .contains(&"ABAAA P AzAAA :login alice secret".to_string())
    );
    b.send(alice, &format!("PRIVMSG X@{PEER} :help"));
    assert_eq!(b.take_link(), vec![format!("ABAAA P X@{PEER} :help")]);
    b.peer("AzAAA O ABAAA :AUTHENTICATION SUCCESSFUL as alice");
    let lines = b.take(alice);
    assert!(
        has(
            &lines,
            ":X!cservice@undernet.org NOTICE alice :AUTHENTICATION SUCCESSFUL as alice"
        ),
        "{lines:?}"
    );
}

/// The live bug: `PRIVMSG X@services.testnet :login …` went to GNUWorld as `P AzAAA`, which it does not take as
/// secure (`msg_P`: only a target with `@` is), so X refused LOGIN. ircu2's `relay_directed_message` sends the target
/// as written; the plain form keeps the numeric (`server_relay_private_message`).
#[test]
fn directed_messages_from_a_hub_client_keep_their_form() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.take(alice);
    for (line, want) in [
        (
            format!("PRIVMSG X@{PEER} :login alice secret"),
            format!("ABAAA P X@{PEER} :login alice secret"),
        ),
        (
            "PRIVMSG X :login alice secret".to_string(),
            "ABAAA P AzAAA :login alice secret".to_string(),
        ),
        (
            format!("NOTICE X@{PEER} :hi"),
            format!("ABAAA O X@{PEER} :hi"),
        ),
        ("NOTICE X :hi".to_string(), "ABAAA O AzAAA :hi".to_string()),
        // As written: case, `%host` and all (ircu2 passes `name` through).
        (
            "PRIVMSG x%undernet.org@SERVICES.testnet :help".to_string(),
            "ABAAA P x%undernet.org@SERVICES.testnet :help".to_string(),
        ),
    ] {
        b.send(alice, &line);
        assert_eq!(b.take_link(), vec![want], "{line}");
    }
    assert!(b.take(alice).is_empty());
    // A directed TAGMSG is accepted like the others but, as every TAGMSG, not relayed to P10.
    b.cmd(alice, "CAP REQ :message-tags");
    let lines = b.cmd(alice, &format!("@+typing=active TAGMSG X@{PEER}"));
    assert!(!has(&lines, " 401 "), "{lines:?}");
    assert!(b.take_link().is_empty());
}

/// ircu2 accepts `nick@server` only towards a service server (`IsService`, `+s` in its `SERVER` line): elsewhere,
/// including its own name, `401` (`relay_directed_message`). NOTICE answers nothing.
#[test]
fn directed_messages_go_only_to_service_servers() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    let (bob, _) = b.client(2, "bob");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.take(alice);
    b.take(bob);
    for target in [
        // `fake.p10.example` has no `s` flag.
        "Clone@fake.p10.example".to_string(),
        // A mesh server is no service, as ircu2's own server.
        format!("bob@{S}"),
        format!("bob@{MESH}"),
        // No such user on the service server.
        format!("nobody@{PEER}"),
        format!("bob@{PEER}"),
        format!("X@{S}"),
    ] {
        let lines = b.cmd(alice, &format!("PRIVMSG {target} :hi"));
        assert!(
            has(&lines, &format!(" 401 alice {target} :No such nick")),
            "{target}: {lines:?}"
        );
        assert!(b.cmd(alice, &format!("NOTICE {target} :hi")).is_empty());
    }
    assert!(b.take_link().is_empty());
    assert!(b.take(bob).is_empty());
}

/// The directed form travels the mesh: a client of leaf1 sending `PRIVMSG X@services.testnet` reaches GNUWorld
/// through the border as `P X@services.testnet`, the plain form as `P AzAAA`.
#[test]
fn directed_messages_from_another_mesh_node_keep_their_form() {
    const FAR: SessionId = SessionId(77);
    let mut leaf = Leaf::default();
    let mut b = B::with_leaf(&mut leaf);
    leaf.user(&mut b, FAR, "far");
    leaf.live_until(&mut b, 400);
    assert!(b.server.state().users.contains_key(&FAR));
    b.gnuworld_links();
    b.gnuworld_bursts();
    let far = b.numeric(FAR);
    b.take_link();
    let x = b.server.state().nicks["x"];
    let directed = MsgTarget::Directed {
        user: x,
        name: format!("X@{PEER}"),
    };
    leaf.message(
        &mut b,
        FAR,
        directed.clone(),
        MsgKind::Privmsg,
        "login far secret",
    );
    assert_eq!(
        b.take_link(),
        vec![format!("{far} P X@{PEER} :login far secret")]
    );
    leaf.message(&mut b, FAR, MsgTarget::User(x), MsgKind::Privmsg, "help");
    assert_eq!(b.take_link(), vec![format!("{far} P AzAAA :help")]);
    leaf.message(&mut b, FAR, directed, MsgKind::Notice, "hi");
    assert_eq!(b.take_link(), vec![format!("{far} O X@{PEER} :hi")]);
}

#[test]
fn channel_messages_reach_p10_members() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.cmd(alice, "JOIN #chan");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.take(alice);
    b.send(alice, "PRIVMSG #chan :hello X");
    assert!(
        b.take_link()
            .contains(&"ABAAA P #chan :hello X".to_string())
    );
    b.peer("AzAAA P #chan :hello alice");
    assert!(has(
        &b.take(alice),
        ":X!cservice@undernet.org PRIVMSG #chan :hello alice"
    ));
    // A channel without a P10 member is not relayed.
    b.cmd(alice, "JOIN #mesh");
    b.take_link();
    b.send(alice, "PRIVMSG #mesh :only us");
    assert!(!has(&b.take_link(), " P #mesh "));
}

/// A mesh user's `INVITE` of a P10 user goes to the peer as ircu2 relays one toward the target's server (`m_invite`,
/// `ircd/m_invite.c:183-185`): `<inviter> I <nick> <#chan> <channel TS>`. An invite of a mesh user, one apply
/// refused and the peer's own `I` are not sent to the peer.
#[test]
fn invites_of_p10_users_reach_the_peer() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    let (bob, _) = b.client(2, "bob");
    b.cmd(alice, "JOIN #inv");
    b.cmd(alice, "MODE #inv +i");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.take(alice);
    let ts = b.server.border.links[&LINK]
        .proto
        .mirror
        .channel("#inv")
        .expect("#inv on the peer")
        .ts;
    b.cmd(alice, "INVITE Clone #inv");
    assert_eq!(b.take_link(), vec![format!("ABAAA I Clone #inv {ts}")]);
    // A mesh user, and a refused invite (bob is not on the channel).
    b.cmd(alice, "INVITE bob #inv");
    b.cmd(bob, "INVITE Clone #inv");
    assert!(!has(&b.take_link(), " I "));
    // The peer's own invite of a mesh user is not echoed back.
    b.take(bob);
    b.peer(&format!("AzAAA I bob #inv {ts}"));
    b.settle();
    assert!(has(&b.take(bob), "INVITE bob :#inv"));
    assert!(!has(&b.take_link(), " I "));
}

/// A hub's client sees the gateway as a mesh server one hop away, and the P10 tree below it: the peer behind the
/// gateway, the servers behind the peer.
#[test]
fn whois_shows_the_p10_server_and_links_lists_it() {
    let mut b = B::new();
    b.set_his(crate::config::HisConfig::off("testnet"));
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take(alice);
    let lines = b.cmd(alice, "LINKS");
    assert_eq!(
        lines,
        [
            format!(":{HUB} 364 alice {S} {HUB} :1 ircu3 mesh server"),
            format!(":{HUB} 364 alice {HUB} {HUB} :0 ircu3 mesh server"),
            format!(":{HUB} 364 alice {PEER} {S} :2 ircu3 test services"),
            format!(":{HUB} 364 alice fake.p10.example {PEER} :3 a fake server"),
            format!(":{HUB} 365 alice * :End of /LINKS list."),
        ]
    );
    // MAP: the gateway is a row without users of its own (its P10 users count on their servers), linked to hub2.
    let lines = b.cmd(alice, "MAP");
    assert_eq!(
        lines,
        [
            format!(":{HUB} 015 alice :           hub2"),
            format!(":{HUB} 015 alice :hub2*  1u   -"),
            format!(":{HUB} 015 alice :hub1   0u   o"),
            format!(":{HUB} 015 alice :{S} (P10)"),
            format!(":{HUB} 015 alice :`-{PEER} 1u"),
            format!(":{HUB} 015 alice :  `-fake.p10.example 1u"),
            format!(":{HUB} 017 alice :End of /MAP"),
        ]
    );
    // A remote WHOIS naming the P10 server goes to it over the link.
    b.take_link();
    b.cmd(alice, &format!("WHOIS {PEER} X"));
    assert_eq!(b.take_link(), ["ABAAA W Az :X"]);
    let lines = b.cmd(alice, "WHOIS X");
    assert!(
        has(&lines, &format!(" 312 alice X {PEER} :ircu3 test services")),
        "{lines:?}"
    );
    let lines = b.cmd(alice, "WHOIS Clone");
    assert!(
        has(&lines, " 312 alice Clone fake.p10.example :a fake server"),
        "{lines:?}"
    );
}

/// A mesh user's key and limit reach the peer in the order the user gave them, as ircu2 relays a `MODE` (key and
/// limit queued in command order by `mode_parse`, `ircd/channel.c`).
#[test]
fn key_and_limit_reach_the_peer_in_command_order() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.cmd(alice, "JOIN #kl");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.cmd(alice, "MODE #kl +kl key 30");
    let lines = b.take_link();
    assert!(has(&lines, " M #kl +kl key 30 "), "{lines:?}");
    b.cmd(alice, "MODE #kl -kl key");
    let lines = b.take_link();
    assert!(has(&lines, " M #kl -kl key "), "{lines:?}");
    b.cmd(alice, "MODE #kl +lk 20 other");
    let lines = b.take_link();
    assert!(has(&lines, " M #kl +lk 20 other "), "{lines:?}");
}

/// LUSERS counts every server LINKS lists, the P10 tree's included, as IRCu counts every server it knows
/// (`UserStats.servers`, `m_lusers.c`).
#[test]
fn lusers_counts_the_p10_servers() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take(alice);
    let lines = b.cmd(alice, "LUSERS");
    assert!(has(&lines, " invisible on 4 servers"), "{lines:?}");
    b.peer("Az SQ fake.p10.example 0 :Unloading server");
    b.settle();
    let lines = b.cmd(alice, "LUSERS");
    assert!(has(&lines, " invisible on 3 servers"), "{lines:?}");
}

#[test]
fn a_squit_of_us_drops_the_p10_side() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.cmd(alice, "JOIN #chan");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take(alice);
    b.peer(&format!("Az SQ {MESH} 0 :Unloading"));
    assert_eq!(b.closed, ["SQUIT by the peer"]);
    assert!(b.server.state().p10.servers.is_empty());
    assert!(!b.server.state().nicks.contains_key("x"));
    let lines = b.take(alice);
    assert!(has(&lines, ":X!cservice@undernet.org QUIT :"), "{lines:?}");
    b.down("closed");
    assert!(b.server.state().p10.servers.is_empty());
}

#[test]
fn a_squit_behind_the_peer_drops_that_server() {
    let mut b = B::new();
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("Az SQ fake.p10.example 0 :Unloading server");
    let state = b.server.state();
    assert!(!state.nicks.contains_key("clone"));
    assert!(state.nicks.contains_key("x"));
}

#[test]
fn losing_the_link_drops_the_p10_side() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    assert!(b.server.state().nicks.contains_key("x"));
    b.take(alice);
    b.down("Ping timeout");
    let state = b.server.state();
    assert!(state.p10.servers.is_empty() && state.p10.users.is_empty());
    assert!(!state.nicks.contains_key("x"));
}

#[test]
fn p10_users_are_not_local_clients() {
    let mut b = B::new();
    b.gnuworld_links();
    b.gnuworld_bursts();
    let x = *b.server.state().nicks.get("x").expect("X");
    assert!(b.server.clients().iter().all(|c| c.session != Some(x)));
    // Sweeps (pings, ghosts, Hydra, resume) leave them alone.
    let now = b.now_ms;
    b.advance(now + 600_000);
    assert!(b.server.state().users.contains_key(&x));
    assert_eq!(b.server.lusers().local_clients, 0);
}

#[test]
fn the_link_state_survives_a_handover() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take(alice);
    b.take_link();
    let state = b.server.p10_link_state(LINK).expect("state");
    assert_eq!(state.format, super::STATE_FORMAT);
    // The successor process: the link's entry is gone until the host adopts it.
    b.server.border.links.remove(&LINK);
    b.input(ServerInput::P10(P10Input::Adopted {
        link: LINK,
        info: info(false),
        state: Some(state.clone()),
    }));
    assert!(b.closed.is_empty(), "{:?}", b.closed);
    // Nothing is reintroduced: the mirror came along.
    assert!(!has(&b.take_link(), " N alice "));
    b.peer("AzAAA P ABAAA :still here");
    assert!(has(&b.take(alice), "PRIVMSG alice :still here"));
    assert_eq!(
        b.server.p10_link_state(LINK).map(|s| s.data),
        Some(state.data)
    );
}

#[test]
fn an_unknown_state_format_closes_the_adopted_link() {
    let mut b = B::new();
    b.input(ServerInput::P10(P10Input::Adopted {
        link: LINK,
        info: info(false),
        state: Some(P10LinkState {
            format: 99,
            data: Vec::new(),
        }),
    }));
    assert_eq!(b.closed.len(), 1);
    assert_eq!(b.server.p10_link_state(LINK), None);
}

#[test]
fn mesh_changes_reach_the_peer() {
    let mut b = B::new();
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    let (alice, _) = b.client(1, "alice");
    assert!(has(&b.take_link(), "AE N alice 1 "));
    b.cmd(alice, "JOIN #chan");
    let lines = b.take_link();
    assert!(
        lines.contains(&"ABAAA J #chan 1767225000".to_string()),
        "{lines:?}"
    );
    b.cmd(alice, "QUIT :bye");
    let lines = b.take_link();
    assert!(
        lines.contains(&"ABAAA Q :Quit: bye".to_string()),
        "{lines:?}"
    );
}

/// A directly connected peer must announce the `6` server flag: one without it is refused, with an operator notice.
#[test]
fn a_peer_without_the_6_flag_is_refused() {
    let mut b = B::new();
    let op = listener(&mut b, crate::snomask::SNO_OLDSNO);
    b.up(false);
    b.peer(&format!("PASS :{PASSWORD}"));
    b.peer(&format!(
        "SERVER {PEER} 1 1767225000 1767225600 J11 Az]]] +s :services"
    ));
    assert_eq!(b.closed, ["IPv6 support (+6) required"]);
    assert!(b.server.state().p10.servers.is_empty());
    assert_eq!(
        notice_texts(&b.take(op)),
        [format!("Link {PEER} cancelled: IPv6 support (+6) required")]
    );
}

/// An IPv6 client reaches a peer in the IPv6 form.
#[test]
fn ipv6_clients_reach_the_peer_in_the_ipv6_form() {
    let mut b = B::new();
    b.up(false);
    b.peer(&format!("PASS :{PASSWORD}"));
    b.peer(&format!(
        "SERVER {PEER} 1 1767225000 1767225600 J11 Az]]] +s6 :ircu3 test services"
    ));
    b.gnuworld_bursts();
    b.take_link();
    let conn = ConnId(1);
    b.hub_input(ServerInput::ClientOpen {
        conn,
        peer: PeerInfo {
            ip: "2001:db8::5".into(),
            ..PeerInfo::default()
        },
    });
    b.send(conn, "NICK alice\r\nUSER alice 0 * :Real alice");
    let lines = b.take_link();
    let nick = lines
        .iter()
        .find(|l| l.starts_with("AE N alice 1 "))
        .unwrap_or_else(|| panic!("{lines:?}"));
    assert!(nick.contains(" CABA24_AAF ABAA"), "{nick}");
}

/// A P10 `L` keeps its reason for mesh clients as ircu2's `joinbuf_join` renders it (`channel.c` 3682-3685): `PART
/// #c :reason`, and the bare `PART #c` for none or an empty one (`m_part.c` 202); `J 0` parts with IRCu's `Left all
/// channels` (`m_join.c` 81).
#[test]
fn mesh_clients_see_p10_part_reasons() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.cmd(alice, "JOIN #chan");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("BAAAA J #chan");
    b.take(alice);
    b.peer("BAAAA L #chan :gone fishing");
    let lines = b.take(alice);
    assert!(
        lines
            .iter()
            .any(|l| l.ends_with(":Clone!clone@fake.p10.example PART #chan :gone fishing")),
        "{lines:?}"
    );
    for part in ["BAAAA L #chan", "BAAAA L #chan :"] {
        b.peer("BAAAA J #chan");
        b.take(alice);
        b.peer(part);
        let lines = b.take(alice);
        assert!(
            lines
                .iter()
                .any(|l| l.ends_with(":Clone!clone@fake.p10.example PART #chan")),
            "{part}: {lines:?}"
        );
    }
    b.peer("BAAAA J #chan");
    b.take(alice);
    b.peer("BAAAA J 0");
    let lines = b.take(alice);
    assert!(
        lines
            .iter()
            .any(|l| l.ends_with(":Clone!clone@fake.p10.example PART #chan :Left all channels")),
        "{lines:?}"
    );
}

/// Client lines without their prefix.
fn unprefixed(lines: &[String]) -> Vec<&str> {
    lines
        .iter()
        .map(|l| l.split_once(' ').map_or(l.as_str(), |(_, rest)| rest))
        .collect()
}

/// A uworld server's `CLEARMODE`, `MODE +m` and `KICK` in one read (one batch, one event) on a `+m` channel: alice
/// sees each in turn, as ircu2 relays them, though the mode ends where it began.
#[test]
fn a_uworld_clearmode_mode_and_kick_in_one_read_are_shown_in_turn() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    let (bob, bob_sid) = b.client(2, "bob");
    b.cmd(alice, "JOIN #chan");
    b.cmd(bob, "JOIN #chan");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("Az M #chan +m");
    b.take(alice);
    let bob_nn = b.numeric(bob_sid);
    b.peer_read(&[
        "Az CM #chan ovpsmikbl",
        "Az M #chan +m",
        &format!("Az K #chan {bob_nn} :go away"),
    ]);
    assert!(b.hub.state().channels["#chan"].modes.moderated);
    let lines = b.take(alice);
    assert_eq!(
        unprefixed(&lines),
        [
            "MODE #chan -mo X",
            "MODE #chan +m",
            "KICK #chan bob :go away"
        ],
        "{lines:?}"
    );
}

/// A uworld server's `MODE #bans -b *!*@*` takes every ban it covers, as an ircu2 server receiving it does
/// (`apply_ban` for every source): the mesh removes both, alice sees them removed, and GNUWorld, which removes only
/// a ban equal to the mask it sent, is told which went. A `+b` an existing ban covers is dropped (and GNUWorld told);
/// one covering bans replaces them, also when the `-b` and `+b` come in one read.
#[test]
fn a_uworld_mode_minus_b_takes_the_bans_it_covers() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.cmd(alice, "JOIN #bans");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.cmd(alice, "MODE #bans +bb *!*@spec.example nick!*@*");
    b.take_link();
    let bans = |b: &B| -> Vec<String> {
        b.hub.state().channels["#bans"]
            .bans
            .values()
            .map(|e| e.mask.clone())
            .collect()
    };
    assert_eq!(bans(&b).len(), 2);
    b.peer("Az M #bans -b *!*@*");
    assert!(bans(&b).is_empty());
    let lines = b.take(alice);
    let line = lines
        .iter()
        .find(|l| l.contains(" MODE #bans -bb "))
        .unwrap_or_else(|| panic!("{lines:?}"));
    assert!(
        line.contains("*!*@spec.example") && line.contains("nick!*@*"),
        "{line}"
    );
    let link = b.take_link();
    let told = link
        .iter()
        .find(|l| l.contains(" M #bans -bb "))
        .unwrap_or_else(|| panic!("{link:?}"));
    assert!(
        told.contains("*!*@spec.example") && told.contains("nick!*@*"),
        "{told}"
    );

    // Covered: dropped, and GNUWorld told; covering: replaces.
    b.cmd(alice, "MODE #bans +b *!*@*.example");
    b.take_link();
    b.peer("Az M #bans +b x!*@a.example");
    assert_eq!(bans(&b), ["*!*@*.example"]);
    assert!(!has(&b.take(alice), " MODE "));
    let link = b.take_link();
    assert!(has(&link, " M #bans -b x!*@a.example"), "{link:?}");
    b.peer_read(&[
        "Az M #bans -b *!*@*.example",
        "Az M #bans +bb y!*@b.example *!*@*.example",
    ]);
    assert_eq!(bans(&b), ["*!*@*.example"]);
    b.take(alice);
    b.take_link();
    b.cmd(alice, "MODE #bans +b z!*@*");
    b.peer("Az M #bans +b *!*@*");
    assert_eq!(bans(&b), ["*!*@*"]);
    let lines = b.take(alice);
    assert!(
        lines.iter().any(|l| l.contains(" MODE #bans -bb+b ")
            && l.contains("*!*@*.example")
            && l.contains("z!*@*")
            && l.ends_with(" *!*@*")),
        "{lines:?}"
    );
}

/// A P10 user's channel messages around a P10 `KICK` of a mesh user in one read: bob, kicked, reads the message sent
/// before the `KICK`, ahead of it, and not the one sent after it; alice, still in the channel, reads all in order.
#[test]
fn p10_messages_around_a_kick_of_a_mesh_user_in_one_read_keep_their_place() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    let (bob, bob_sid) = b.client(2, "bob");
    b.cmd(alice, "JOIN #chan");
    b.cmd(bob, "JOIN #chan");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("BAAAA J #chan");
    b.take(alice);
    b.take(bob);
    let bob_nn = b.numeric(bob_sid);
    b.gateway_read(|b| {
        b.peer_read(&[
            "BAAAA P #chan :before",
            &format!("Az K #chan {bob_nn} :out"),
            "BAAAA P #chan :after",
        ]);
    });
    let lines = b.take(bob);
    assert_eq!(
        unprefixed(&lines),
        ["PRIVMSG #chan :before", "KICK #chan bob :out"],
        "{lines:?}"
    );
    let lines = b.take(alice);
    assert_eq!(
        unprefixed(&lines),
        [
            "PRIVMSG #chan :before",
            "KICK #chan bob :out",
            "PRIVMSG #chan :after"
        ],
        "{lines:?}"
    );
}

/// The same in one read on a channel alice just created, alone: she sees the `+m` before the `KICK` that empties it.
#[test]
fn a_uworld_mode_before_a_kick_that_empties_the_channel_is_shown() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.cmd(alice, "JOIN #new");
    b.take(alice);
    b.peer_read(&[
        "Az CM #new v",
        "Az M #new +m",
        &format!("Az K #new {ALICE_NN} :closed"),
    ]);
    assert!(!b.hub.state().channels.contains_key("#new"));
    let lines = b.take(alice);
    assert_eq!(
        unprefixed(&lines),
        ["MODE #new +m", "KICK #new alice :closed"],
        "{lines:?}"
    );
}

#[test]
fn mesh_clients_see_p10_parts_kicks_quits_and_modes_with_their_actors() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.cmd(alice, "JOIN #chan");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("BAAAA J #chan");
    b.take(alice);
    b.peer("BAAAA L #chan :later");
    let lines = b.take(alice);
    assert!(
        has(&lines, ":Clone!clone@fake.p10.example PART #chan"),
        "{lines:?}"
    );
    assert!(!has(&lines, "KICK"), "{lines:?}");
    b.peer("BAAAA J #chan");
    b.take(alice);
    b.peer("AzAAA K #chan BAAAA :no clones");
    let lines = b.take(alice);
    assert!(
        has(
            &lines,
            ":X!cservice@undernet.org KICK #chan Clone :no clones"
        ),
        "{lines:?}"
    );
    b.peer("AzAAA M #chan +v ABAAA");
    let lines = b.take(alice);
    assert!(
        has(&lines, ":X!cservice@undernet.org MODE #chan +v alice"),
        "{lines:?}"
    );
    // A uworld server's OPMODE and CLEARMODE (services) are the server's.
    b.peer("Az OM #chan +m");
    assert!(has(&b.take(alice), "MODE #chan +m"));
    b.peer("Az CM #chan m");
    assert!(has(&b.take(alice), "MODE #chan -m"));
    b.peer("BAAAA J #chan");
    b.peer("BAAAA Q :gone");
    let lines = b.take(alice);
    assert!(
        has(&lines, ":Clone!clone@fake.p10.example QUIT :gone"),
        "{lines:?}"
    );
    // XQUERY/XREPLY and other routed commands are ignored.
    b.take_link();
    b.peer("Az XQ AB iauth:1 :LOGIN alice secret");
    assert!(b.take_link().is_empty());
    assert!(b.closed.is_empty());
    // The peer's SQUIT of us: X splits.
    b.peer(&format!("Az SQ {MESH} 0 :Unloading"));
    let lines = b.take(alice);
    assert!(
        has(&lines, ":X!cservice@undernet.org QUIT :*.net *.split"),
        "{lines:?}"
    );
}

#[test]
fn a_kill_from_a_p10_operator_closes_the_mesh_client() {
    let mut b = B::new();
    b.set_his(crate::config::HisConfig::off("testnet"));
    let (alice, sa) = b.client(1, "alice");
    let (bob, _) = b.client(2, "bob");
    b.cmd(alice, "JOIN #chan");
    b.cmd(bob, "JOIN #chan");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take(alice);
    b.take(bob);
    let n = b.numeric(sa);
    b.peer(&format!("AzAAA D {n} :{PEER}!X (flooding)"));
    assert!(!b.server.state().users.contains_key(&sa));
    let lines = b.take(alice);
    assert!(
        has(&lines, ":X!cservice@undernet.org KILL alice :")
            && has(&lines, "ERROR :Closing Link: alice by"),
        "{lines:?}"
    );
    let lines = b.take(bob);
    assert!(has(&lines, "QUIT :Killed (X (flooding))"), "{lines:?}");
}

/// A P10 `KICK` of a mesh user: the gateway stands for the user's own server, which acknowledges the kick with the
/// user's `PART` towards the kicker's side (ircu2 `make_zombie`, `channel.c`: `sendcmdto_one(who, CMD_PART, cptr,
/// "%H", chptr)`), so the peer drops the zombie member. Nothing else goes back.
#[test]
fn a_p10_kick_of_a_mesh_user_is_acknowledged_with_a_part() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.cmd(alice, "JOIN #chan");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take(alice);
    b.take_link();
    b.peer("AzAAA K #chan ABAAA :behave");
    assert!(
        has(
            &b.take(alice),
            ":X!cservice@undernet.org KICK #chan alice :behave"
        ),
        "kicked on the mesh"
    );
    assert_eq!(b.take_link(), ["ABAAA L #chan"]);
    let c = &b.server.border.links[&LINK].proto.mirror.channels["#chan"];
    assert!(
        c.members
            .keys()
            .all(|n| n.to_string() != b.alice.clone().expect("alice"))
    );
}

/// A P10 `KILL` of a mesh user: the peer already removed it (ircu2 sets `FLAG_KILLED`, `m_kill.c` 142, so the
/// victim's server sends no `QUIT`). The only line back is the bounce the victim's own server sends towards the
/// kill's direction (`ms_kill`, `m_kill.c` 222-225), which the peer drops as a kill of an unknown user.
#[test]
fn a_p10_kill_of_a_mesh_user_sends_nothing_back() {
    let mut b = B::new();
    let (alice, sa) = b.client(1, "alice");
    b.cmd(alice, "JOIN #chan");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.peer(&format!("AzAAA D {ALICE_NN} :{PEER}!X (flooding)"));
    assert!(!b.server.state().users.contains_key(&sa));
    b.advance(b.now_ms + 2_000);
    assert_eq!(
        b.take_link(),
        [format!(
            "AB D {ALICE_NN} :{PEER}!X (Ghost 5 Numeric Collided)"
        )]
    );
}

/// A mesh operator's KILL of a P10 user reaches the peer as ircu2 relays a remote operator's kill (`m_kill.c` 134,
/// 289): a `D` from the operator's numnick, the path `<operator's server>!<host>!<nick>` and the reason in
/// parentheses, from which the peer quits the victim with `Killed (alice (spam))`. Also after the victim is gone from
/// the mesh state, which is when the border renders it.
#[test]
fn a_mesh_operator_kill_of_a_p10_user_comes_from_the_operator() {
    let mut b = B::new();
    let (alice, sa) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("Az OM ABAAA +o");
    assert!(b.server.state().users[&sa].oper.is_some());
    b.take(alice);
    b.take_link();
    b.cmd(alice, "KILL Clone :spam");
    assert!(
        !b.server.state().users.values().any(|u| u.nick == "Clone"),
        "Clone killed in the mesh"
    );
    assert_eq!(
        b.take_link(),
        [format!("{ALICE_NN} D BAAAA :{HUB}!192.0.2.1!alice (spam)")]
    );
    // A mesh victim: the same `D`, as ircu2 relays a kill of another server's user (which sends no `QUIT` for it).
    let (_, sb) = b.client(2, "bob");
    b.take_link();
    let bob = b.numeric(sb);
    b.cmd(alice, "KILL bob :spam");
    assert!(!b.server.state().users.contains_key(&sb));
    assert_eq!(
        b.take_link(),
        [format!("{ALICE_NN} D {bob} :{HUB}!192.0.2.1!alice (spam)")]
    );
}

/// The P10 diff hints name the source of a kill as ircu2 would relay it: a pseudo-user's act (shown as its
/// `UserKill`) from the pseudo-user, with its server, host and nick as the path; a service member's server-sourced
/// act from that member's P10 server, with the server's name as the path.
#[test]
fn p10_kill_hints_name_the_killer_and_the_path() {
    use ircu3_core::event::ServiceAct;
    use ircu3_p10::diff::{KillHint, Killer};
    let mut b = B::new();
    let (_, sa) = b.client(1, "alice");
    let (_, sb) = b.client(2, "bob");
    // A service member x (id 9) behind hub2.
    let mut config = b.server.state().network.clone().expect("config");
    config.version += 1;
    config.members.push(netconfig::NetMember {
        name: "x".into(),
        id: ServerId(9),
        role: netconfig::NetRole::Service,
        votes: 0,
        address: None,
        ..config.members[0].clone()
    });
    config.links.push(netconfig::NetLink {
        a: "hub2".into(),
        b: "x".into(),
    });
    config.services = vec![ircu3_core::service::ServiceGrant::new(
        "x",
        &[ircu3_core::service::Scope::UserKill],
    )];
    b.propose(1 << 40 | 2, config);
    let state = b.server.state();
    assert!(
        state
            .network
            .as_ref()
            .is_some_and(|n| n.member(ServerId(9)).is_some()),
        "x"
    );
    let event = |origin: ServerId, session: Option<SessionId>, payload: Payload| Event {
        origin: OriginId {
            server: origin,
            incarnation: Incarnation(1),
        },
        seq: 1,
        stamp: Stamp {
            wall_ms: T0,
            counter: 0,
            server: origin,
            incarnation: Incarnation(1),
        },
        session: session.map(|s| (s, ircu3_core::ids::Generation(0))),
        payload,
    };
    // The server's act: from x's P10 server (numeric 1 + 9), named twice as ircu2's relay of a server's kill.
    let act = event(
        ServerId(9),
        None,
        Payload::ServiceAct {
            act: ServiceAct::Kill {
                target: sb,
                reason: "drone".into(),
            },
            by: None,
        },
    );
    // With a source pseudo-user (alice stands in for it): the act as shown, the pseudo-user's `UserKill`.
    let pseudo = event(
        ServerId(9),
        None,
        Payload::ServiceAct {
            act: ServiceAct::Kill {
                target: sa,
                reason: "clone".into(),
            },
            by: Some(sa),
        },
    )
    .presented()
    .into_owned();
    let hints = super::p10_hints(state, &[act, pseudo], None);
    assert_eq!(
        hints.kills.get(&sb),
        Some(&KillHint {
            by: Some(Killer::Server(
                ircu3_p10::base64::ServerNumeric::from_core(ServerNumeric(10)).expect("numeric"),
            )),
            path: Some("x.testnet!x.testnet".into()),
            reason: "drone".into(),
        })
    );
    assert_eq!(
        hints.kills.get(&sa),
        Some(&KillHint {
            by: Some(Killer::User(sa)),
            path: Some(format!("{HUB}!192.0.2.1!alice")),
            reason: "clone".into(),
        })
    );
}

/// ircu2 `do_kill` (`m_kill.c`): a server's KILL goes to `SNO_SERVKILL`, not `SNO_OPERKILL`, as `Received KILL
/// message for <victim> from <server> Path: <link>!<path> <reason>`; the path a P10 server gives is its own name.
#[test]
fn a_kill_from_a_p10_server_is_a_server_kill_notice() {
    let mut b = B::new();
    b.set_his(crate::config::HisConfig::off("testnet"));
    let servkill = listener(&mut b, crate::snomask::SNO_SERVKILL);
    let operkill = ConnId(3);
    b.hub_input(ServerInput::ClientOpen {
        conn: operkill,
        peer: PeerInfo {
            ip: "192.0.2.3".into(),
            ..PeerInfo::default()
        },
    });
    b.send(operkill, "NICK op2\r\nUSER op2 0 * :Real op2");
    let mut modes = b.hub.local_modes(operkill);
    modes.servnotice = true;
    modes.snomask = crate::snomask::SNO_OPERKILL;
    b.hub.set_local_modes(operkill, modes);
    let (_, sa) = b.client(2, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take(servkill);
    b.take(operkill);
    let n = b.numeric(sa);
    b.peer(&format!("Az D {n} :{PEER} (flooding)"));
    assert!(!b.server.state().users.contains_key(&sa));
    let n = notice_texts(&b.take(servkill));
    assert_eq!(
        n,
        [format!(
            "Received KILL message for alice[alice@192.0.2.2] from {PEER} Path: {PEER}!{PEER} (flooding)"
        )]
    );
    assert!(notice_texts(&b.take(operkill)).is_empty());
}

#[test]
fn a_p10_whois_of_a_mesh_user_is_answered() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.cmd(alice, "AWAY :lunch");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.peer("AzAAA W AB :alice");
    let lines = b.take_link();
    assert_eq!(lines[0], "AB 311 AzAAA alice alice 192.0.2.1 * :Real alice");
    // The P10 server alice is on: hub2's (p10-border.md "Presentation to P10").
    assert_eq!(
        lines[1],
        "AB 312 AzAAA alice hub2.testnet :ircu3 mesh server"
    );
    assert_eq!(lines[2], "AB 301 AzAAA alice :lunch");
    assert_eq!(
        lines.last().map(String::as_str),
        Some("AB 318 AzAAA alice :End of /WHOIS list.")
    );
    b.peer("AzAAA W AB :nobody");
    assert_eq!(
        b.take_link(),
        [
            "AB 401 AzAAA nobody :No such nick".to_string(),
            "AB 318 AzAAA nobody :End of /WHOIS list.".to_string()
        ]
    );
}

/// ircu2 `ms_whois` runs `do_whois` for the remote asker: `319` with the channels it may see, `317` (`parc >= 3`) with
/// the idle time hub2, the user's own server, gives, and head-in-sand by the asker's operator status (`312`). A P10
/// user is answered too.
#[test]
fn a_p10_whois_has_channels_idle_and_head_in_sand() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.cmd(alice, "JOIN #chan");
    b.cmd(alice, "JOIN #secret");
    b.cmd(alice, "MODE #secret +s");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    // Clone is no operator: the hidden server name, and only the channels it may see.
    b.peer("BAAAA W AB :alice");
    let lines = b.take_link();
    assert_eq!(lines[0], "AB 311 BAAAA alice alice 192.0.2.1 * :Real alice");
    assert_eq!(lines[1], "AB 319 BAAAA alice :#chan ");
    let his = b.server.config().his.clone();
    assert_eq!(
        lines[2],
        format!("AB 312 BAAAA alice {} :{}", his.servername, his.serverinfo)
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("AB 317 BAAAA alice ")
                && l.ends_with(" :seconds idle, signon time")),
        "{lines:?}"
    );
    assert_eq!(
        lines.last().map(String::as_str),
        Some("AB 318 BAAAA alice :End of /WHOIS list.")
    );
    // A P10 user is found as well, on its P10 server.
    b.peer("BAAAA W AB :X");
    let lines = b.take_link();
    assert!(
        lines[0].starts_with("AB 311 BAAAA X cservice "),
        "{lines:?}"
    );
}

/// Server-addressed commands answered as ircu2's server handlers answer them: `RPING` from a server (`ms_rping`:
/// `RPONG`), `UPING` and `CONNECT` (`481` for a non-operator; the mesh has no UDP ping targets), `PRIVS` (`270` for
/// our users).
#[test]
fn p10_rping_uping_connect_and_privs_are_answered() {
    let mut b = B::new();
    let (_alice, sa) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.peer("Az RI AB AzAAA 1767225600 123456 :hello");
    assert_eq!(
        b.take_link(),
        [format!("AB RO {PEER} AzAAA 1767225600 123456 :hello")]
    );
    b.peer("BAAAA UP somehost 7007 AB 5");
    let lines = b.take_link();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with("AB 481 BAAAA "), "{lines:?}");
    b.peer("AzAAA UP somehost 7007 AB 5");
    assert_eq!(
        b.take_link(),
        ["AB O AzAAA :UPING: Host somehost not listed in ircd.conf".to_string()]
    );
    b.peer("AzAAA UP somehost 7007 AB 0");
    assert_eq!(
        b.take_link(),
        ["AB O AzAAA :UPING : Illegal number of packets: 0".to_string()]
    );
    b.peer("BAAAA CO somehost 4400 :AB");
    let lines = b.take_link();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with("AB 481 BAAAA "), "{lines:?}");
    let n = b.numeric(sa);
    b.peer(&format!("AzAAA PR {n}"));
    let lines = b.take_link();
    assert!(
        lines.len() == 1 && lines[0].starts_with("AB 270 AzAAA alice "),
        "{lines:?}"
    );
}

#[test]
fn net_junction_and_break_are_noticed() {
    let mut b = B::new();
    b.set_his(crate::config::HisConfig::off("testnet"));
    let (oper, _) = b.client(1, "oper");
    // Every local client with SNO_NETWORK (and remote connects) in its mask hears it.
    let mut modes = b.hub.local_modes(oper);
    modes.servnotice = true;
    modes.snomask = crate::snomask::SNO_NETWORK | crate::snomask::SNO_REMOTECONNEXIT;
    b.hub.set_local_modes(oper, modes);
    b.take(oper);
    b.gnuworld_links();
    b.gnuworld_bursts();
    let lines = b.take(oper);
    let junctions: Vec<&String> = lines
        .iter()
        .filter(|l| l.contains("Net junction"))
        .collect();
    assert_eq!(junctions.len(), 2, "{lines:?}");
    assert!(
        junctions[0].ends_with(&format!("Net junction: {S} {PEER}")),
        "{lines:?}"
    );
    assert!(
        junctions[1].ends_with(&format!("Net junction: {PEER} fake.p10.example")),
        "{lines:?}"
    );
    assert!(
        has(&lines, &format!("Completed net.burst from {PEER}.")),
        "{lines:?}"
    );
    // No remote connect for the users of a server's burst (X); the clone came after its server's EB.
    assert!(!has(&lines, "Remote client connecting: X "), "{lines:?}");
    // After the burst, a new P10 user is a remote connect on its P10 server.
    b.peer("Az N W 1 1767225700 w gnuworld.example +i AAAAAA AzAAB :Watcher");
    let lines = b.take(oper);
    assert!(
        has(
            &lines,
            &format!("Remote client connecting: W (w@gnuworld.example) [Watcher] <{PEER}>")
        ),
        "{lines:?}"
    );
    b.down("Ping timeout");
    let lines = b.take(oper);
    assert!(
        has(&lines, &format!("Net break: {S} {PEER} (Ping timeout)")),
        "{lines:?}"
    );
    assert!(!has(&lines, "Remote client exiting"), "{lines:?}");
}

/// The server notices among `lines` (text after `*** Notice -- `).
fn notice_texts(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|l| {
            l.split_once(" NOTICE * :*** Notice -- ")
                .map(|(_, t)| t.to_string())
        })
        .collect()
}

/// A client of hub2 listening to the server notices of `mask`.
fn listener(b: &mut B, mask: u32) -> ConnId {
    let (oper, _) = b.client(1, "oper");
    let mut modes = b.hub.local_modes(oper);
    modes.servnotice = true;
    modes.snomask = mask;
    b.hub.set_local_modes(oper, modes);
    b.take(oper);
    oper
}

/// ircu2 `modebuf_flush_int` (`SNO_HACK4`): a P10 `OPMODE`, a uworld server's `MODE` and a `CLEARMODE` are
/// `HACK(4): <source> MODE <channel> <changes> [<ts>]`, with what they change; a forced deop of a `+k` user is also
/// `Deop of +k user on <channel> by <server>`. A non-uworld server's `MODE` is no `HACK(4)`.
#[test]
fn p10_forced_modes_are_hack4_notices() {
    let mut b = B::new();
    b.set_his(crate::config::HisConfig::off("testnet"));
    let oper = listener(&mut b, crate::snomask::SNO_HACK4);
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take(oper);
    // X (uworld) +k is opped in #chan; Clone joins it.
    b.peer("BAAAA J #chan 1767225000");
    b.peer("AzAAA OM #chan +mv BAAAA");
    let n = notice_texts(&b.take(oper));
    assert_eq!(n, ["HACK(4): X MODE #chan +mv Clone [1767225000]"]);
    b.peer("Az M #chan +i 1767225000");
    let n = notice_texts(&b.take(oper));
    assert_eq!(n, [format!("HACK(4): {PEER} MODE #chan +i [1767225000]")]);
    b.peer("BA M #chan +s 1767225000");
    assert!(notice_texts(&b.take(oper)).is_empty());
    b.peer("Az OM #chan -o AzAAA");
    let n = notice_texts(&b.take(oper));
    assert_eq!(
        n,
        [
            format!("Deop of +k user on #chan by {PEER}"),
            format!("HACK(4): {PEER} MODE #chan -o X [1767225000]")
        ]
    );
    b.peer("AzAAA CM #chan mv");
    let n = notice_texts(&b.take(oper));
    assert_eq!(n, ["HACK(4): X MODE #chan -mv Clone [1767225000]"]);
}

/// ircu2 `ms_end_of_burst_ack` (`SNO_NETWORK`): `<server> acknowledged end of net.burst.` for every `EA`.
#[test]
fn end_of_burst_acks_are_noticed() {
    let mut b = B::new();
    let oper = listener(&mut b, crate::snomask::SNO_NETWORK);
    b.gnuworld_links();
    b.gnuworld_bursts();
    let n = notice_texts(&b.take(oper));
    assert!(
        n.contains(&"fake.p10.example acknowledged end of net.burst.".to_string()),
        "{n:?}"
    );
    assert!(
        n.contains(&format!("{PEER} acknowledged end of net.burst.")),
        "{n:?}"
    );
}

/// ircu2 `ms_nick` (`SNO_OLDSNO`): `Nick collision on <nick> (<from> <ts> <- <link> <ts> (<Same|Different>
/// user@host))` for an introduction, `Nick change collision from <old> to <nick> (<from> <ts> <- <link> <ts>)` for a
/// nick change. `<from>` is the holder's link: the holder itself for one of ours, else the peer.
#[test]
fn nick_collisions_are_noticed() {
    let mut b = B::new();
    let oper = listener(&mut b, crate::snomask::SNO_OLDSNO);
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take(oper);
    // A P10 user introduced with the nick of a P10 user: an older one with another user@host wins.
    b.peer("Az N Clone 2 1767225100 other gnuworld.example +i B]AAAB AzAAC :Clone two");
    let n = notice_texts(&b.take(oper));
    assert!(
        n.contains(&format!(
            "Nick collision on Clone ({PEER} 1767225000 <- {PEER} 1767225100 (Different user@host))"
        )),
        "{n:?}"
    );
    // A P10 user introduced with the nick of one of ours (younger, so it loses).
    b.peer("Az N oper 2 9999999999 x gnuworld.example +i B]AAAB AzAAD :x");
    let n = notice_texts(&b.take(oper));
    assert!(
        n.iter()
            .any(|t| t.starts_with("Nick collision on oper (oper ")
                && t.ends_with(&format!(" <- {PEER} 9999999999 (Different user@host))"))),
        "{n:?}"
    );
    // A nick change of a P10 user onto another P10 user's nick.
    b.peer("Az N W 1 1767225700 w gnuworld.example +i AAAAAA AzAAB :Watcher");
    b.take(oper);
    b.peer("AzAAB N X 1767225800");
    let n = notice_texts(&b.take(oper));
    assert!(
        n.contains(&format!(
            "Nick change collision from W to X ({PEER} 31337 <- {PEER} 1767225800)"
        )),
        "{n:?}"
    );
}

/// ircu2 `exit_client` (`SNO_OLDSNO`): a server squitting a server that is not its own downlink is `Received SQUIT
/// <server> from <killer> :`; a server squitting its own downlink is not.
#[test]
fn received_squits_are_noticed() {
    let mut b = B::new();
    let oper = listener(&mut b, crate::snomask::SNO_OLDSNO);
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("Az S hub.p10.example 2 0 1767225600 P10 BC]]] +h :a hub");
    b.peer("BC S leaf.p10.example 3 0 1767225600 P10 BD]]] + :a leaf");
    b.take(oper);
    b.peer("BC SQ fake.p10.example 0 :gone");
    let n = notice_texts(&b.take(oper));
    assert!(
        n.contains(&"Received SQUIT fake.p10.example from hub.p10.example :".to_string()),
        "{n:?}"
    );
    b.peer("BC SQ leaf.p10.example 0 :gone");
    let n = notice_texts(&b.take(oper));
    assert!(!n.iter().any(|t| t.starts_with("Received SQUIT")), "{n:?}");
}

/// The frames among the bytes the gateway sent leaf1.
fn sent_frames(b: &B) -> Vec<Frame> {
    let mut out = Vec::new();
    for data in &b.mesh {
        let mut d = ircu3_node::frame::FrameDecoder::new();
        d.push(data);
        while let Ok(Some(f)) = d.next_frame() {
            out.push(f);
        }
    }
    out
}

/// The gateway member takes no clients: a connection is closed at once, as on a service member.
#[test]
fn the_gateway_takes_no_clients() {
    let mut b = B::new();
    let conn = ConnId(50);
    let out = b.server.handle(
        t(b.now_ms),
        ServerInput::ClientOpen {
            conn,
            peer: PeerInfo {
                ip: "192.0.2.50".into(),
                ..PeerInfo::default()
            },
        },
    );
    assert!(
        out.iter().any(|o| matches!(o, ServerOutput::ClientSend { data, .. }
            if data.starts_with(b"ERROR :Closing Link: this server is a gateway and takes no clients"))),
        "{out:?}"
    );
    assert!(
        out.iter()
            .any(|o| matches!(o, ServerOutput::ClientClose { conn: c, .. } if *c == conn)),
        "{out:?}"
    );
    assert!(b.server.clients().is_empty());
    assert!(b.hub.takes_clients());
}

/// A notice of the gateway travels the mesh as a `NOTICE` broadcast from no user, its mask in an internal tag; every
/// server shows it to its operators as its own notice. The P10 side is not sent it.
#[test]
fn gateway_notices_reach_every_server_tagged() {
    let mut leaf = Leaf::default();
    let mut b = B::with_leaf(&mut leaf);
    let oper = listener(&mut b, crate::snomask::SNO_OLDSNO);
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.take(oper);
    b.mesh.clear();
    b.peer("Az SE 1800000000");
    let text = format!("SETTIME 1800000000 from {PEER} ignored: this server keeps its own clock");
    assert_eq!(
        b.take(oper),
        [format!(":{HUB} NOTICE * :*** Notice -- {text}")]
    );
    let sent: Vec<Message> = sent_frames(&b)
        .into_iter()
        .filter_map(|f| match f {
            Frame::Message(m) => Some(m),
            _ => None,
        })
        .collect();
    assert_eq!(sent.len(), 1, "{sent:?}");
    let m = &sent[0];
    assert_eq!(
        (m.from, &m.target, m.kind, m.text.as_str()),
        (
            SessionId(0),
            &MsgTarget::Broadcast,
            MsgKind::Notice,
            text.as_str()
        )
    );
    assert_eq!(
        m.tags,
        BTreeMap::from([(
            crate::server::notices::TAG_SNOTICE.to_string(),
            crate::snomask::SNO_OLDSNO.to_string()
        )])
    );
    assert!(b.take_link().is_empty());
    assert_eq!(b.hub.counters().network_notices_dropped, 0);
}

/// Only a gateway member's notice is shown: the same message from another member (leaf1) is dropped and counted on
/// every server.
#[test]
fn gateway_notices_only_from_a_gateway_member() {
    let mut leaf = Leaf::default();
    let mut b = B::with_leaf(&mut leaf);
    let oper = listener(&mut b, crate::snomask::SNO_OLDSNO);
    leaf.msg_seq += 1;
    let m = Message {
        origin: Leaf::ORIGIN,
        msg_seq: leaf.msg_seq,
        stamp: Leaf::stamp(&b, 1000),
        after_seq: leaf.seq,
        from: SessionId(0),
        target: MsgTarget::Broadcast,
        kind: MsgKind::Notice,
        text: "spoofed".into(),
        tags: BTreeMap::from([(
            crate::server::notices::TAG_SNOTICE.to_string(),
            crate::snomask::SNO_OLDSNO.to_string(),
        )]),
    };
    Leaf::frame(&mut b, &Frame::Message(m));
    assert!(b.take(oper).is_empty());
    assert_eq!(b.hub.counters().network_notices_dropped, 1);
    assert_eq!(b.server.counters().network_notices_dropped, 1);
}

/// A P10 user's `WHOIS` of another member's user waits for that member's idle time (`RemoteRequest::WhoisIdle`): an
/// answer adds `317` (and `320` for a WebIRC client) before `318`; a member that does not answer holds the `WHOIS`
/// up to `WHOIS_IDLE_WAIT_MS`, then it goes without them.
#[test]
fn a_p10_whois_waits_for_the_users_server_a_while() {
    const FAR: SessionId = SessionId(77);
    let mut leaf = Leaf::default();
    let mut b = B::with_leaf(&mut leaf);
    leaf.user(&mut b, FAR, "far");
    leaf.live_until(&mut b, 400);
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.mesh.clear();
    b.peer("AzAAA W AB :far");
    assert!(b.take_link().is_empty(), "waits for leaf1");
    let queries: Vec<ircu3_node::frame::QueryFrame> = sent_frames(&b)
        .into_iter()
        .filter_map(|f| match f {
            Frame::Query(q) => Some(q),
            _ => None,
        })
        .collect();
    assert_eq!(queries.len(), 1, "{queries:?}");
    assert_eq!(queries[0].to, Leaf::ORIGIN.server);
    assert_eq!(
        crate::remote::RemoteRequest::decode(&queries[0].payload),
        Some(crate::remote::RemoteRequest::WhoisIdle {
            sessions: vec![FAR]
        })
    );
    let until = b.now_ms + super::WHOIS_IDLE_WAIT_MS - 200;
    leaf.live_until(&mut b, until);
    assert!(b.take_link().is_empty(), "still waiting");
    let until = b.now_ms + 1_500;
    leaf.live_until(&mut b, until);
    let lines = b.take_link();
    assert!(lines[0].starts_with("AB 311 AzAAA far "), "{lines:?}");
    assert!(!has(&lines, " 317 "), "{lines:?}");
    assert_eq!(
        lines.last().map(String::as_str),
        Some("AB 318 AzAAA far :End of /WHOIS list.")
    );
    // leaf1 answers this time: X (an operator) sees the idle time and the WebIRC gateway.
    b.mesh.clear();
    b.peer("AzAAA W AB :far");
    let query = sent_frames(&b)
        .into_iter()
        .find_map(|f| match f {
            Frame::Query(q) => Some(q),
            _ => None,
        })
        .expect("query");
    let reply = crate::remote::WhoisIdleReply {
        users: vec![crate::remote::WhoisIdle {
            session: FAR,
            idle: 42,
            signon: 1_767_225_000,
            webirc: Some(Some("a web gateway".into())),
        }],
    };
    let me = b.server.node().origin();
    Leaf::frame(
        &mut b,
        &Frame::QueryReply(ircu3_node::frame::QueryReplyFrame {
            origin: Leaf::ORIGIN,
            to: me,
            id: query.id,
            ttl: 4,
            payload: reply.encode(),
        }),
    );
    let lines = b.take_link();
    let n = lines.len();
    assert!(n >= 4, "{lines:?}");
    assert_eq!(
        lines[n - 3..],
        [
            "AB 317 AzAAA far 42 1767225000 :seconds idle, signon time".to_string(),
            "AB 320 AzAAA far :is connected via a web gateway".to_string(),
            "AB 318 AzAAA far :End of /WHOIS list.".to_string(),
        ]
    );
}

#[test]
fn lines_wait_while_the_node_cannot_take_batches() {
    let mut b = B::new();
    b.gnuworld_links();
    b.take_link();
    b.server.ready_override = Some(false);
    b.gnuworld_bursts();
    assert!(!b.server.state().nicks.contains_key("x"), "not processed");
    assert!(b.take_link().is_empty());
    b.server.ready_override = None;
    b.advance(b.now_ms + 1_000);
    assert!(b.server.state().nicks.contains_key("x"));
    assert!(b.take_link().contains(&"AB EA".to_string()));
}

#[test]
fn a_config_without_the_border_closes_the_link() {
    let mut b = B::new();
    b.gnuworld_links();
    b.gnuworld_bursts();
    let config = node_cfg()
        .network
        .to_net_config(2, netconfig::public_key(&ADMIN));
    b.propose(1 << 40 | 2, config);
    assert_eq!(b.closed, ["No P10 border configured"]);
    assert!(b.server.state().p10.servers.is_empty());
    b.down("closed");
    assert!(b.server.border.links.is_empty());
}

/// A config naming another gateway member closes the link ("P10 gateway moved"); core drops the P10 side, so the
/// link-down submits nothing more.
#[test]
fn a_config_moving_the_gateway_closes_the_link() {
    let mut b = B::new();
    let oper = listener(&mut b, crate::snomask::SNO_NETWORK);
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take(oper);
    let mut config = b.server.state().network.clone().expect("a signed config");
    config.version = 2;
    config.members.push(netconfig::NetMember {
        id: ServerId(4),
        name: "gw2".into(),
        role: netconfig::NetRole::Gateway,
        votes: 0,
        address: None,
        cert_sha256: vec!["0".repeat(64)],
        key_sha256: Vec::new(),
        client_address: None,
    });
    config.links.push(netconfig::NetLink {
        a: "gw2".into(),
        b: "hub2".into(),
    });
    if let Some(p10) = config.p10.as_mut() {
        p10.gateway = "gw2".into();
    }
    b.propose(1 << 40 | 2, config);
    assert_eq!(b.closed, ["P10 gateway moved"]);
    // hub2's operators are told why.
    let n = notice_texts(&b.take(oper));
    assert!(
        n.contains(&format!("P10 link to {PEER} closed: P10 gateway moved")),
        "{n:?}"
    );
    let state = b.server.state();
    assert!(state.p10.servers.is_empty());
    assert_eq!(
        state
            .p10
            .previous_gateways
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        [ServerId(1)]
    );
    b.down("closed");
    assert!(b.server.border.links.is_empty());
}

/// The border's hub lease lapses when no hub of its side confirms it (hub2 falls silent): it closes its link ("No
/// hub reachable") and squits our numeric on its own side. A new link is refused until a hub confirms it again.
#[test]
fn a_lapsed_hub_lease_closes_the_link_and_squits_our_side() {
    let mut b = B::new();
    b.gnuworld_links();
    b.gnuworld_bursts();
    assert!(!b.server.state().p10.servers.is_empty());
    b.cut = true;
    b.advance(b.now_ms + 1_000);
    assert!(b.closed.is_empty(), "the lease still holds");
    b.advance(b.now_ms + 3_000);
    assert_eq!(b.closed, ["No hub reachable"]);
    assert!(has(&b.take_link(), "(No hub reachable)"));
    b.down("closed");
    assert!(b.server.state().p10.servers.is_empty(), "squit on our side");
    assert!(b.server.state().users.is_empty());
    b.closed.clear();
    b.up(true);
    assert_eq!(b.closed, ["No hub reachable"]);
}

#[test]
fn a_link_is_refused_while_this_server_is_not_the_border() {
    let mut b = B::new();
    let config = node_cfg()
        .network
        .to_net_config(2, netconfig::public_key(&ADMIN));
    b.propose(1 << 40 | 2, config);
    b.up(true);
    assert_eq!(b.closed, ["No P10 border configured"]);
}

#[test]
fn the_link_password_stays_out_of_logs() {
    let shown = format!("{:?}", info(true));
    assert!(!shown.contains(PASSWORD), "{shown}");
    assert!(shown.contains(PEER));
}

// ---- gaps: messages from P10 servers, `$mask` broadcasts ----

/// A P10 server's `PRIVMSG`/`NOTICE` (GNUWorld's `Notice`/`serverNotice` without a client) reaches mesh clients with
/// the server as the source, as ircu2 shows it (`%:#C` of a server is its name); nothing goes back to P10.
#[test]
fn server_messages_reach_mesh_clients_with_the_server_as_source() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.cmd(alice, "JOIN #chan");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.take(alice);
    b.peer("Az O ABAAA :a notice from services");
    let lines = b.take(alice);
    assert!(
        has(
            &lines,
            &format!(":{PEER} NOTICE alice :a notice from services")
        ),
        "{lines:?}"
    );
    b.peer("Az P ABAAA :a private message");
    assert!(has(
        &b.take(alice),
        &format!(":{PEER} PRIVMSG alice :a private message")
    ));
    b.peer("Az O #chan :to the channel");
    assert!(has(
        &b.take(alice),
        &format!(":{PEER} NOTICE #chan :to the channel")
    ));
    // A server behind the peer speaks with its own name.
    b.peer("BA O ABAAA :from the fake server");
    assert!(has(
        &b.take(alice),
        ":fake.p10.example NOTICE alice :from the fake server"
    ));
    assert!(b.take_link().is_empty());
}

/// A P10 server's `WALLOPS` (`ms_wallops`: `sendwallto_group_butone`) reaches the `+w` clients, from the server.
#[test]
fn server_wallops_reach_wallops_clients() {
    let mut b = B::new();
    b.set_his(crate::config::HisConfig::off("testnet"));
    let (alice, _) = b.client(1, "alice");
    let (bob, _) = b.client(2, "bob");
    b.cmd(alice, "MODE alice +w");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.take(alice);
    b.take(bob);
    b.peer("Az WA :services restarting");
    let lines = b.take(alice);
    assert!(
        has(&lines, &format!(":{PEER} WALLOPS :* services restarting")),
        "{lines:?}"
    );
    assert!(b.take(bob).is_empty());
    assert!(b.take_link().is_empty());
}

/// `$mask` (ircu2 `server_relay_masked_message`): from a P10 operator (`ms_privmsg`: `IsOper(sptr)`) or from a uworld
/// or service server, to every mesh client whose server (this server's name, or the mesh's P10 name) or host
/// (`$@mask`) matches; the target shown is the mask as written.
#[test]
fn mask_messages_reach_matching_mesh_clients() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    let (bob, _) = b.client(2, "bob");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.take(alice);
    b.take(bob);
    // X is an operator (`+o` in its `N`).
    b.peer("AzAAA O $*.testnet :global notice");
    for c in [alice, bob] {
        let lines = b.take(c);
        assert!(
            has(
                &lines,
                ":X!cservice@undernet.org NOTICE $*.testnet :global notice"
            ),
            "{lines:?}"
        );
    }
    b.peer(&format!("AzAAA P ${MESH} :the mesh as P10 sees it"));
    assert!(has(&b.take(alice), &format!(" PRIVMSG ${MESH} :the mesh")));
    b.take(bob);
    b.peer("AzAAA O $@192.0.2.1 :only alice");
    assert!(has(&b.take(alice), " NOTICE $@192.0.2.1 :only alice"));
    assert!(b.take(bob).is_empty());
    b.peer("AzAAA O $*.elsewhere :nobody");
    assert!(b.take(alice).is_empty());
    // Not from a P10 user who is no operator.
    b.peer("BAAAA O $*.testnet :clone");
    assert!(b.take(alice).is_empty());
    // From the services server (uworld, `+s`); not from a plain server.
    b.peer("Az O $*.testnet :from services");
    assert!(has(
        &b.take(alice),
        &format!(":{PEER} NOTICE $*.testnet :from services")
    ));
    b.peer("BA O $*.testnet :from fake");
    assert!(b.take(alice).is_empty());
    assert!(b.take_link().is_empty());
}

/// A mesh operator's `$mask` message goes over the link (`P`/`O` from its numnick, the mask as written) when some P10
/// user matches it, by server name or host, as ircu2's `sendcmdto_match_butone` sends it towards a matching client;
/// otherwise the peer is not sent it.
#[test]
fn an_operators_mask_messages_reach_matching_p10_users() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("Az OM ABAAA +o");
    b.take_link();
    b.take(alice);
    b.send(alice, "PRIVMSG $*.p10.example :to the clone's server");
    assert_eq!(
        b.take_link(),
        ["ABAAA P $*.p10.example :to the clone's server"]
    );
    b.send(alice, "NOTICE $@undernet.org :to X's host");
    assert_eq!(b.take_link(), ["ABAAA O $@undernet.org :to X's host"]);
    b.send(alice, "NOTICE $*.nowhere.example :nobody there");
    assert!(b.take_link().is_empty());
    // The mesh's clients that match get it; no P10 user has alice's host.
    b.send(alice, "NOTICE $@192.0.2.1 :alice only");
    assert!(b.take_link().is_empty());
    assert!(has(&b.take(alice), " NOTICE $@192.0.2.1 :alice only"));
}

/// A server source is honoured only on a message of the border's origin: a member cannot pass its message off as a
/// P10 server's.
#[test]
fn server_sources_only_from_the_border() {
    let mut leaf = Leaf::default();
    let mut b = B::with_leaf(&mut leaf);
    let (alice, sa) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.take(alice);
    leaf.msg_seq += 1;
    let m = Message {
        origin: Leaf::ORIGIN,
        msg_seq: leaf.msg_seq,
        stamp: Leaf::stamp(&b, 1000),
        after_seq: leaf.seq,
        from: SessionId(0),
        target: MsgTarget::User(sa),
        kind: MsgKind::Notice,
        text: "spoofed".into(),
        tags: BTreeMap::from([(super::TAG_P10_SERVER.to_string(), PEER.to_string())]),
    };
    Leaf::frame(&mut b, &Frame::Message(m));
    assert!(b.take(alice).is_empty());
}

/// A `$mask` broadcast is honoured only from the border's origin, as a server source is:
/// another member cannot reach every client with a tagged `Broadcast`.
#[test]
fn mask_broadcasts_only_from_the_border() {
    const FAR: SessionId = SessionId(77);
    let mut leaf = Leaf::default();
    let mut b = B::with_leaf(&mut leaf);
    let (alice, _) = b.client(1, "alice");
    leaf.user(&mut b, FAR, "far");
    leaf.live_until(&mut b, 400);
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.take(alice);
    leaf.msg_seq += 1;
    let m = Message {
        origin: Leaf::ORIGIN,
        msg_seq: leaf.msg_seq,
        stamp: Leaf::stamp(&b, 1000),
        after_seq: leaf.seq,
        from: FAR,
        target: MsgTarget::Broadcast,
        kind: MsgKind::Notice,
        text: "spoofed".into(),
        tags: BTreeMap::from([(super::TAG_MASK.to_string(), "$*".to_string())]),
    };
    Leaf::frame(&mut b, &Frame::Message(m));
    assert!(b.take(alice).is_empty());
}

/// The border floods a server's message to the other members with the server named in its internal tag.
#[test]
fn server_messages_travel_the_mesh_tagged() {
    const FAR: SessionId = SessionId(77);
    let mut leaf = Leaf::default();
    let mut b = B::with_leaf(&mut leaf);
    leaf.user(&mut b, FAR, "far");
    leaf.live_until(&mut b, 400);
    b.gnuworld_links();
    b.gnuworld_bursts();
    let far = b.numeric(FAR);
    b.take_link();
    b.mesh.clear();
    b.peer(&format!("Az O {far} :hello far"));
    let sent: Vec<Message> = b
        .mesh
        .iter()
        .filter_map(|data| {
            let mut d = ircu3_node::frame::FrameDecoder::new();
            d.push(data);
            match d.next_frame() {
                Ok(Some(Frame::Message(m))) => Some(m),
                _ => None,
            }
        })
        .collect();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].target, MsgTarget::User(FAR));
    assert_eq!(sent[0].text, "hello far");
    assert_eq!(
        sent[0].tags.get(super::TAG_P10_SERVER).map(String::as_str),
        Some(PEER)
    );
}

// ---- gaps: services' user OPMODE ----

/// Services' `OM <user> +o/-o/+x` of a mesh client (ircu2 `ms_opmode` from a U:lined server): `+o` makes it an
/// operator of the configured P10 class (`make_oper`: `+o` with `+wsg`, `381`), `-o` de-opers it, `+x` hides the
/// host of a client with an account (`396`). The client's server then sends its umode change to every server, the
/// peer included (`send_umode_out`): `<numnick> M <nick> <change>` with the global modes only (`+owg`, not `s`).
#[test]
fn services_opmode_opers_deopers_and_hides_mesh_clients() {
    let mut b = B::new();
    let (alice, sa) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.take(alice);
    b.peer("Az OM ABAAA +o");
    // The grant, then the home server's `+wg` (`make_oper`): the peer ends at `+owg`, as from ircu2's one `M`.
    assert_eq!(b.take_link(), ["ABAAA M alice :+o", "ABAAA M alice :+wg"]);
    let lines = b.take(alice);
    assert!(
        has(&lines, ":alice!alice@192.0.2.1 MODE alice :+owsg"),
        "{lines:?}"
    );
    assert!(
        has(&lines, " 381 alice :You are now an IRC Operator"),
        "{lines:?}"
    );
    assert!(b.server.state().users[&sa].oper.is_some());
    assert!(b.hub.is_oper(alice));
    b.peer("Az OM ABAAA -o");
    // `de_oper` with IRCu's defaults keeps `+wg`.
    assert_eq!(b.take_link(), ["ABAAA M alice :-o"]);
    let lines = b.take(alice);
    assert!(has(&lines, " MODE alice :-o"), "{lines:?}");
    assert!(b.server.state().users[&sa].oper.is_none());
    assert!(!b.hub.is_oper(alice));
    // `+x` needs an account.
    b.peer("Az OM ABAAA +x");
    assert!(!b.server.state().users[&sa].umodes.hidden_host);
    assert!(b.take_link().is_empty());
    b.peer("Az AC ABAAA alice 42 0");
    b.take(alice);
    b.peer("Az OM ABAAA +x");
    assert_eq!(b.take_link(), ["ABAAA M alice :+x"]);
    let lines = b.take(alice);
    assert!(b.server.state().users[&sa].umodes.hidden_host);
    assert!(has(&lines, " 396 alice "), "{lines:?}");
    assert!(has(&lines, " MODE alice :+x"), "{lines:?}");
    // From a server that is not uworld: nothing.
    b.peer("BA OM ABAAA +o");
    assert!(b.server.state().users[&sa].oper.is_none());
}

// ---- gaps: remote queries both ways ----

/// A client's query aimed at a P10 server (or a P10 user's server, `WHOIS X X`) goes over the link from its numnick
/// in ircu2's `hunt_server_cmd` form; the numerics the peer answers come back to the client, from the P10 server
/// (`HIS_REWRITE` off here), once the query's last numeric arrived.
#[test]
fn queries_to_a_p10_server_go_over_the_link() {
    let mut b = B::new();
    b.set_his(crate::config::HisConfig::off("testnet"));
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    // An operator (ADMIN of another server is `mo_admin`'s).
    b.peer("Az OM ABAAA +o");
    b.take_link();
    b.take(alice);
    b.send(alice, "WHOIS X X");
    assert_eq!(b.take_link(), ["ABAAA W Az :X"]);
    b.peer("Az 311 ABAAA X cservice undernet.org * :For help type: /msg X help");
    b.peer("Az 330 ABAAA X X :is logged in as");
    assert!(b.take(alice).is_empty(), "waits for the 318");
    b.peer("Az 318 ABAAA X :End of /WHOIS list.");
    let lines = b.take(alice);
    assert_eq!(
        lines,
        [
            format!(":{PEER} 311 alice X cservice undernet.org * :For help type: /msg X help"),
            format!(":{PEER} 330 alice X X :is logged in as"),
            format!(":{PEER} 318 alice X :End of /WHOIS list."),
        ]
    );
    for (cmd, want) in [
        (format!("WHOIS {PEER} X"), "ABAAA W Az :X"),
        (format!("VERSION {PEER}"), "ABAAA V :Az"),
        (format!("TIME {PEER}"), "ABAAA TI :Az"),
        (format!("ADMIN {PEER}"), "ABAAA AD :Az"),
        (format!("MOTD {PEER}"), "ABAAA MO :Az"),
        (format!("LUSERS * {PEER}"), "ABAAA LU * :Az"),
        (format!("STATS u {PEER}"), "ABAAA R u :Az"),
        ("VERSION X".to_string(), "ABAAA V :Az"),
    ] {
        b.send(alice, &cmd);
        assert_eq!(b.take_link(), [want], "{cmd}");
    }
    // The answers in order, each query ending with its own last numeric.
    b.peer("Az 318 ABAAA X :End of /WHOIS list.");
    b.peer("Az 351 ABAAA :gnuworld GNUworld Services Core");
    let lines = b.take(alice);
    assert!(has(&lines, &format!(":{PEER} 318 alice X ")), "{lines:?}");
    assert!(
        has(&lines, &format!(":{PEER} 351 alice :gnuworld GNUworld")),
        "{lines:?}"
    );
    // Queries nobody answers (GNUWorld ignores AD, ...) end silently; a late numeric is no answer any more and
    // reaches the client as one sent unasked (ircu2 `do_numeric`).
    b.advance(b.now_ms + 20_000);
    b.take(alice);
    b.peer("Az 256 ABAAA :Administrative info");
    assert_eq!(
        b.take(alice),
        [format!(":{PEER} 256 alice :Administrative info")]
    );
}

/// A target with `*` is a server mask (ircu2's `hunt_server_cmd` and `find_match_server`): a mask no mesh server
/// matches names the first P10 server it matches, the peer or a server behind it, for every query that takes a
/// `<server>` target; the query goes to that server's numeric. A mask matching nothing is `402`.
#[test]
fn server_masks_reach_p10_servers() {
    let mut b = B::new();
    b.set_his(crate::config::HisConfig::off("testnet"));
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("Az OM ABAAA +o");
    b.take_link();
    b.take(alice);
    for (cmd, want) in [
        ("STATS u serv*", "ABAAA R u :Az"),
        ("STATS c fake.p10.*", "ABAAA R c :BA"),
        ("WHOIS *.p10.example X", "ABAAA W BA :X"),
        ("VERSION services.*", "ABAAA V :Az"),
        ("TIME *.p10.*", "ABAAA TI :BA"),
        ("ADMIN serv*", "ABAAA AD :Az"),
        ("MOTD serv*", "ABAAA MO :Az"),
        ("LUSERS * serv*", "ABAAA LU * :Az"),
        ("INFO serv*", "ABAAA F :Az"),
    ] {
        b.send(alice, cmd);
        assert_eq!(b.take_link(), [want], "{cmd}");
    }
    b.advance(b.now_ms + 20_000);
    b.take(alice);
    let lines = b.cmd(alice, "STATS u nowhere.*");
    assert!(has(&lines, " 402 alice nowhere.* "), "{lines:?}");
    assert!(b.take_link().is_empty());
}

/// A client of another member asking a P10 server: its server sends the query to the border, which
/// asks the peer and answers with the collected numerics.
#[test]
fn queries_from_another_member_are_relayed_by_the_border() {
    const FAR: SessionId = SessionId(77);
    let mut leaf = Leaf::default();
    let mut b = B::with_leaf(&mut leaf);
    leaf.user(&mut b, FAR, "far");
    leaf.live_until(&mut b, 400);
    b.gnuworld_links();
    b.gnuworld_bursts();
    let far = b.numeric(FAR);
    b.take_link();
    let request = crate::remote::RemoteRequest::P10 {
        session: FAR,
        nick: "far".into(),
        server: PEER.into(),
        query: crate::remote::P10Query::Whois { list: "X".into() },
    };
    let query = ircu3_node::frame::QueryFrame {
        origin: Leaf::ORIGIN,
        id: RequestId(0x55),
        to: ServerId(1),
        ttl: 4,
        payload: request.encode(),
    };
    b.mesh.clear();
    Leaf::frame(&mut b, &Frame::Query(query));
    assert_eq!(b.take_link(), [format!("{far} W Az :X")]);
    b.peer(&format!("Az 311 {far} X cservice undernet.org * :X"));
    b.peer(&format!("Az 318 {far} X :End of /WHOIS list."));
    let replies: Vec<_> = b
        .mesh
        .iter()
        .filter_map(|data| {
            let mut d = ircu3_node::frame::FrameDecoder::new();
            d.push(data);
            match d.next_frame() {
                Ok(Some(Frame::QueryReply(r))) => Some(r),
                _ => None,
            }
        })
        .collect();
    assert_eq!(replies.len(), 1, "{replies:?}");
    assert_eq!(replies[0].id, RequestId(0x55));
    let reply = crate::remote::RemoteReply::decode(&replies[0].payload).expect("reply");
    assert_eq!(
        reply.lines,
        [
            format!(":{PEER} 311 far X cservice undernet.org * :X"),
            format!(":{PEER} 318 far X :End of /WHOIS list."),
        ]
    );
}

/// A P10 user's query aimed at the mesh server (`V`, `TI`, `AD`, `MO`, `LU`, `R`, `TR`) is answered as the mesh
/// server answers another server's user (`HIS_REMOTE`: `481` for a non-operator where ircu2 has `MustBeOper`), in P10
/// form `<YY> <nnn> <numnick> …`.
#[test]
fn p10_queries_of_the_mesh_server_are_answered() {
    let mut b = B::new();
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    // X is an operator.
    for (query, want) in [
        ("AzAAA V :AB", "AB 351 AzAAA "),
        ("AzAAA TI :AB", "AB 391 AzAAA "),
        ("AzAAA AD :AB", "AB 256 AzAAA "),
        ("AzAAA MO :AB", "AB 42"),
        ("AzAAA LU * :AB", "AB 251 AzAAA "),
        ("AzAAA R u :AB", "AB 219 AzAAA u "),
        ("AzAAA TR AB :AB", "AB 262 AzAAA "),
    ] {
        b.peer(query);
        let lines = b.take_link();
        assert!(
            lines.iter().any(|l| l.starts_with(want)),
            "{query}: {lines:?}"
        );
        assert!(
            lines.iter().all(|l| l.starts_with("AB ") && l.len() <= 510),
            "{query}: {lines:?}"
        );
    }
    // Clone is no operator: `HIS_REMOTE` makes VERSION operator-only for another server's user.
    b.peer("BAAAA V :AB");
    let lines = b.take_link();
    assert!(
        lines.iter().any(|l| l.starts_with("AB 481 BAAAA ")),
        "{lines:?}"
    );
}

// ---- gaps: protocol violations ----

/// Malformed lines are protocol violations (ircu2's `protocol_violation` text, to operators as a `HACK2` notice, a
/// few per window); lines from an unknown prefix or the wrong direction are only counted, as ircu2 counts them in
/// `STATS t`, and many of them leave the link up.
#[test]
fn protocol_violations_are_noticed() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("Az OM ABAAA +o");
    b.take_link();
    b.take(alice);
    // A source the tree's copy does not know, as after a QUIT that crossed the line: counted, not noticed.
    b.peer("AzQQQ P #chan :from nobody");
    // Our own numnick as a source is the wrong direction: counted, not noticed.
    b.peer("ABAAA P #chan :not from here");
    let lines = b.take(alice);
    assert!(!has(&lines, "Protocol Violation"), "{lines:?}");
    let totals = b.server.local_stats().totals;
    assert_eq!((totals.unknown_prefixes, totals.wrong_direction), (1, 1));
    // More than the violation limit of them does not close the link.
    for _ in 0..=super::MAX_VIOLATIONS {
        b.peer("AzQQQ P #chan :from nobody");
    }
    assert!(b.closed.is_empty(), "{:?}", b.closed);
    // A line that does not parse.
    b.peer("Az B");
    assert!(has(&b.take(alice), "Protocol Violation"));
    assert!(b.closed.is_empty(), "{:?}", b.closed);
}

/// Past [`MAX_VIOLATIONS`](super::MAX_VIOLATIONS) violations within a window the link closes (`ERROR`), and operators
/// are told; the P10 side goes with it.
#[test]
fn too_many_protocol_violations_close_the_link() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("Az OM ABAAA +o");
    b.take_link();
    b.take(alice);
    for _ in 0..super::MAX_VIOLATIONS {
        b.peer("Az B");
    }
    assert!(b.closed.is_empty(), "{:?}", b.closed);
    // Violations age out: a new window starts afresh.
    b.advance(b.now_ms + super::VIOLATION_WINDOW_MS + 1);
    for _ in 0..super::MAX_VIOLATIONS {
        b.peer("Az B");
    }
    assert!(b.closed.is_empty(), "{:?}", b.closed);
    b.peer("Az B");
    assert_eq!(b.closed, ["Too many protocol violations"]);
    let link = b.take_link();
    assert!(
        has(
            &link,
            &format!("ERROR :Closing Link: {PEER} by {MESH} (Too many protocol violations)")
        ),
        "{link:?}"
    );
    let lines = b.take(alice);
    assert!(has(&lines, "Too many protocol violations"), "{lines:?}");
    // At most a few notices per window, not one per line.
    let notices = lines
        .iter()
        .filter(|l| l.contains("Protocol Violation from"))
        .count();
    assert!(
        u32::try_from(notices).expect("small") <= 2 * super::VIOLATION_NOTICES,
        "{notices}"
    );
    b.down("Too many protocol violations");
    assert!(b.server.state().p10.servers.is_empty());
}

// ---- gaps: outbound coalescing ----

/// GNUWorld introducing clones `from..from + n` (one `N` line, so one input, each).
fn burst_clones(b: &mut B, from: usize, n: usize) {
    for i in from..from + n {
        let numeric = ircu3_p10::base64::ClientNumeric::from_core(
            ircu3_core::p10::ServerNumeric(51),
            ircu3_core::p10::ClientNumeric(u32::try_from(i + 1).expect("small")),
        )
        .expect("numeric");
        b.peer(&format!(
            "Az N clone{i} 1 1767225000 c clones.example +i AAAAAA {numeric} :clone"
        ));
    }
}

/// While the state is small a diff is cheap: every input's change goes out at once.
#[test]
fn small_states_diff_at_once() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    for c in ["#a", "#b", "#c"] {
        b.cmd(alice, &format!("JOIN {c}"));
        assert!(has(&b.take_link(), &format!(" C {c} ")), "{c}");
    }
}

/// With a large state, live changes still go out one by one, each at once (a stepping pass projects only what the
/// change touched). Changes sent as a net change (here a server linking behind the peer) wait for the coalescing
/// window after the previous one and go out together at its end (an early sweep), not one whole projection per
/// input; one after a quiet spell goes out at once, and live changes behind a waiting net change wait with it.
#[test]
fn large_states_coalesce_net_passes_only() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    burst_clones(&mut b, 0, 400);
    b.settle();
    assert!(b.server.state().users.len() > 400);
    let window = b.server.p10_coalesce_window_ns();
    assert!(window >= 4 * MS, "{window}");
    // Past the window (the burst's last diff may have waited for one).
    b.advance(b.now_ms + window / MS + 1);
    b.advance(b.now_ms + window / MS + 1);
    b.take_link();
    let (diffs, stepped) = (b.server.border.diffs, b.server.border.stepped);
    b.cmd(alice, "JOIN #first");
    assert!(has(&b.take_link(), " C #first "));
    // Right after it, 8 changes (8 inputs) go out one by one, without waiting and without a whole diff.
    for i in 0..8 {
        b.cmd(alice, &format!("JOIN #live{i}"));
        assert!(has(&b.take_link(), &format!(" C #live{i} ")), "{i}");
    }
    assert_eq!(b.server.border.diffs, diffs);
    assert_eq!(b.server.border.stepped - stepped, 9);
    // A server linking behind the peer is a net change: after a quiet spell it is diffed at once.
    b.peer("Az S one.p10.example 2 0 1767225600 J11 BB]]] + :one");
    assert_eq!(b.server.border.diffs - diffs, 1);
    // A second one within the window waits for its end, and so does a live change behind it.
    b.peer("Az S two.p10.example 2 0 1767225600 J11 BC]]] + :two");
    b.cmd(alice, "JOIN #held");
    assert!(!has(&b.take_link(), "#held"));
    assert_eq!(b.server.border.diffs - diffs, 1);
    b.advance(b.now_ms + window / MS + 1);
    assert!(has(&b.take_link(), " C #held "));
    assert_eq!(b.server.border.diffs - diffs, 2);
    // The early wake-up ran no regular sweep and armed it again.
    let armed = b.timers[&(Side::Gateway, ServerTimer::Sweep)];
    assert!(armed == b.server.border.sweep_at && armed > (b.now_ms + window / MS) * MS);
    // A wait that ends after the regular sweep: the sweep runs first, then the wake-up still comes.
    let sweep = b.timers[&(Side::Gateway, ServerTimer::Sweep)] / MS;
    b.advance(sweep - 2);
    b.peer("Az S three.p10.example 2 0 1767225600 J11 BD]]] + :three");
    b.peer("Az S four.p10.example 2 0 1767225600 J11 BE]]] + :four");
    b.cmd(alice, "PART #first");
    assert!(!has(&b.take_link(), " L #first"));
    b.advance(sweep + window / MS + 1);
    assert!(has(&b.take_link(), " L #first"));
}

/// A mesh message with no state change goes to the peer without a projection.
#[test]
fn messages_alone_need_no_diff() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    let before = b.server.border.diffs;
    b.send(alice, "PRIVMSG X :hi");
    assert!(has(&b.take_link(), "ABAAA P AzAAA :hi"));
    assert_eq!(b.server.border.diffs, before);
}

/// The measurement behind the coalescing (`cargo test --release -p ircu3-irc --lib mesh_churn_cost -- --ignored
/// --nocapture`): with 5000 P10 users linked, 300 mesh changes one millisecond apart (30 clients joining 10 channels
/// each), with and without coalescing.
#[test]
#[ignore = "a measurement, not a check"]
// A wall-clock measurement: the clock is the point.
#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
fn mesh_churn_cost_with_and_without_coalescing() {
    for coalesce in [false, true] {
        let mut b = B::new();
        let clients: Vec<ConnId> = (0..30)
            .map(|i| b.client(10 + i, &format!("user{i}")).0)
            .collect();
        b.gnuworld_links();
        b.gnuworld_bursts();
        burst_clones(&mut b, 0, 5_000);
        b.settle();
        b.advance(b.now_ms + 1_000);
        b.server.border.no_coalescing = !coalesce;
        let before = b.server.border.diffs;
        let start = std::time::Instant::now();
        for round in 0..10 {
            for (i, c) in clients.iter().enumerate() {
                b.send(*c, &format!("JOIN #c{i}x{round}"));
                b.advance(b.now_ms + 1);
            }
        }
        b.advance(b.now_ms + 1_000);
        let elapsed = start.elapsed();
        println!(
            "coalescing {coalesce}: 300 changes in {elapsed:?}, {} diffs (window {} ms)",
            b.server.border.diffs - before,
            b.server.p10_coalesce_window_ns() / MS
        );
    }
}

/// A registered link whose peer's server the mesh no longer holds (all batches applied) is relinked, not diffed:
/// the diff would kill every P10 user (sim, a heal's `Merge` that lost the P10 side).
#[test]
fn a_mesh_that_lost_the_p10_side_resyncs_the_link() {
    use ircu3_p10::parse::parse_unregistered;
    let mut mirror = ircu3_p10::mirror::Mirror::new(
        ircu3_p10::base64::ServerNumeric::new(1).expect("numeric"),
        MESH,
    );
    let mut p10 = ircu3_core::p10::P10State::default();
    assert_eq!(
        super::resync_reason(&mirror, &p10),
        None,
        "nothing linked yet"
    );
    let server = parse_unregistered(
        format!("SERVER {PEER} 1 947901540 947958150 J10 AF]]] +s6 :services").as_bytes(),
    )
    .expect("server");
    mirror.apply(&server, 947_958_150);
    assert_eq!(
        super::resync_reason(&mirror, &p10),
        Some("P10 side lost in the mesh")
    );
    p10.servers.insert(
        ServerNumeric(5),
        ircu3_core::p10::ForeignServer {
            name: PEER.into(),
            uplink: ServerNumeric(1),
            hops: 1,
            start_ts: 947_901_540,
            link_ts: 947_958_150,
            protocol: 10,
            bursting: true,
            flags: ircu3_core::p10::ServerFlags::default(),
            description: "services".into(),
        },
    );
    assert_eq!(super::resync_reason(&mirror, &p10), None);
}

// ---- Hardening ----

/// The signed config again (version `version`) with the P10 table allowing any server name.
fn open_masks(b: &mut B, version: u64) {
    let mut config = b.server.state().network.clone().expect("config");
    config.version = version;
    if let Some(p10) = config.p10.as_mut() {
        p10.servers.clear();
    }
    b.propose(1 << 40 | version, config);
    assert!(
        b.server
            .state()
            .network
            .as_ref()
            .is_some_and(|n| n.version == version)
    );
}

/// A peer may not take a mesh server's name: neither a member's client-visible name (`hub1.testnet`, here also this
/// server's own name) nor a member's config name, at the handshake or behind the peer. A server behind the peer is
/// refused with ircu2's `SQUIT` toward the link and counted as a protocol violation.
#[test]
fn p10_servers_cannot_take_mesh_server_names() {
    for name in ["HUB1.testnet", "hub1"] {
        let mut b = B::new();
        open_masks(&mut b, 2);
        b.input(ServerInput::P10(P10Input::LinkUp {
            link: LINK,
            info: P10LinkInfo {
                name: name.into(),
                ..info(false)
            },
        }));
        b.peer(&format!("PASS :{PASSWORD}"));
        b.peer(&format!(
            "SERVER {name} 1 1767225000 1767225600 J10 Az]]] +s6 :impostor"
        ));
        assert_eq!(b.closed, ["Server exists"], "{name}");
        assert!(b.server.state().p10.servers.is_empty());
    }
    let mut b = B::new();
    open_masks(&mut b, 2);
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("Az OM ABAAA +o");
    b.take_link();
    b.take(alice);
    b.peer("Az S hub1.TESTNET 2 0 1767225600 J10 BB]]] + :impostor");
    let lines = b.take_link();
    assert!(has(&lines, "AB SQ hub1.TESTNET 1767225600 :"), "{lines:?}");
    b.settle();
    assert!(
        !b.server
            .state()
            .p10
            .servers
            .values()
            .any(|s| s.name.eq_ignore_ascii_case("hub1.testnet"))
    );
    assert!(has(&b.take(alice), "Protocol Violation from"));
    assert!(b.closed.is_empty(), "{:?}", b.closed);
    // A user introduced behind the refused server is unknown: a violation, not a user.
    b.peer("BB N Ghost 2 1767225000 g h +i AAAAAA BBAAA :ghost");
    b.settle();
    assert!(!b.server.state().nicks.contains_key("ghost"));
}

/// A server behind the peer whose name the configured `servers` masks do not match is squit with ircu2's hub-mask
/// reason and noticed, not counted as a violation; its users never reach the mesh, so no diff kills them one by one.
#[test]
fn a_p10_server_outside_the_masks_is_squit_not_its_users_killed() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("Az OM ABAAA +o");
    b.take_link();
    b.take(alice);
    b.peer("Az S pylink.evilnet.org 2 0 1767225600 J10 BB]]] + :relay");
    let lines = b.take_link();
    assert!(
        has(
            &lines,
            &format!(
                "AB SQ pylink.evilnet.org 1767225600 :{PEER} is not allowed to hub for pylink.evilnet.org"
            )
        ),
        "{lines:?}"
    );
    b.peer("BB N evillink 2 1767225000 relay pylink.evilnet.org +i AAAAAA BBAAA :relay");
    b.settle();
    let notices = b.take(alice);
    assert!(
        has(&notices, "P10 server pylink.evilnet.org refused: "),
        "{notices:?}"
    );
    assert!(!has(&notices, "Protocol Violation"), "{notices:?}");
    assert!(b.closed.is_empty(), "{:?}", b.closed);
    let state = b.server.state();
    assert!(
        !state
            .p10
            .servers
            .values()
            .any(|s| s.name == "pylink.evilnet.org")
    );
    assert!(!state.nicks.contains_key("evillink"));
    let lines = b.take_link();
    assert!(!lines.iter().any(|l| l.contains(" D BBAAA")), "{lines:?}");
}

/// A P10 server with a longer `USERLEN` or `HOSTLEN` introduces users ircu2 stores cut to its limits
/// (`s_user.c` 557-561): they join the mesh with the cut fields, with no kill and no violation.
#[test]
fn long_p10_idents_and_hosts_are_cut_as_ircu2_stores_them() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("Az OM ABAAA +o");
    b.take_link();
    b.take(alice);
    let host = format!("{}.relay.example", "h".repeat(60));
    b.peer(&format!(
        "Az N relayed 2 1767225000 averylongident {host} +i AAAAAA AzAAB :{}",
        "r".repeat(60)
    ));
    b.settle();
    let state = b.server.state();
    let s = *state.nicks.get("relayed").expect("the user is on the mesh");
    let u = &state.users[&s];
    assert_eq!(u.ident, "averylongi");
    assert_eq!(u.host.len(), 63);
    assert_eq!(u.realname.len(), 50);
    let lines = b.take_link();
    assert!(!lines.iter().any(|l| l.contains(" D AzAAB")), "{lines:?}");
    assert!(!has(&b.take(alice), "Protocol Violation"));
}

/// A nick the mesh cannot hold is killed toward the peer at once with ircu2's reason and noticed (`ms_nick`,
/// `m_nick.c` 305-345), whether introduced or taken by a nick change; it is no protocol violation.
#[test]
fn a_p10_nick_the_mesh_cannot_hold_is_killed_as_ircu2_does() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("Az OM ABAAA +o");
    b.take_link();
    b.take(alice);
    b.peer("Az N waytoolongnickname 2 1767225000 u h.example +i AAAAAA AzAAB :x");
    let lines = b.take_link();
    assert!(
        has(
            &lines,
            &format!(
                "AB D AzAAB :{} (waytoolongnickname <- waytoolongnickn[{PEER}])",
                "mesh.testnet"
            )
        ),
        "{lines:?}"
    );
    b.peer("Az N bob 2 1767225000 u h.example +i AAAAAA AzAAC :x");
    b.settle();
    assert!(b.server.state().nicks.contains_key("bob"));
    b.peer("AzAAC N bob/relay 1767225100");
    b.settle();
    let lines = b.take_link();
    assert!(has(&lines, "AB D AzAAC :"), "{lines:?}");
    assert!(!b.server.state().nicks.contains_key("bob"));
    let notices = b.take(alice);
    assert!(
        has(&notices, "Bad Nick: waytoolongnickname From: "),
        "{notices:?}"
    );
    assert!(
        has(&notices, "Bad Nick: bob/relay From: bob "),
        "{notices:?}"
    );
    assert!(!has(&notices, "Protocol Violation"), "{notices:?}");
    assert!(b.closed.is_empty(), "{:?}", b.closed);
}

/// `hunt_server` resolves this server first, then the mesh's servers, and only then the P10 side. This server's name
/// is its member's client-visible name, which core knows (`NetConfig::names_member`): a P10 server carrying it is
/// refused, and a query naming it is answered here.
#[test]
fn queries_naming_this_server_are_answered_here_before_p10() {
    let mut b = B::new();
    b.set_his(crate::config::HisConfig::off("testnet"));
    open_masks(&mut b, 2);
    let (alice, _) = b.client(1, "alice");
    b.input(ServerInput::Node(Input::Inject {
        request: RequestId(1 << 41),
        op: ircu3_node::io::InjectOp::P10Ops {
            ops: vec![ircu3_core::p10::P10Op::Server {
                numeric: ServerNumeric(5),
                name: "HUB1.testnet".into(),
                uplink: ServerNumeric(1),
                hops: 1,
                start_ts: 1_767_225_000,
                link_ts: 1_767_225_600,
                protocol: 10,
                bursting: false,
                flags: ircu3_core::p10::ServerFlags::default(),
                description: "impostor".into(),
            }],
        },
    }));
    assert!(b.server.p10_server_named("hub1.testnet").is_none());
    let lines = b.cmd(alice, "VERSION hub1.testnet");
    assert!(has(&lines, ":hub1.testnet 351 alice "), "{lines:?}");
}

/// ircu2's `do_numeric` (`s_numeric.c` 88-89) adds 100 to a numeric below 100 before it reaches a client, so a P10
/// server cannot send a client `001`-`099` (`005` ISUPPORT, …); SASL's 9xx numerics are the mesh's own and are
/// dropped. A numeric no query of the user waits for goes to the member the user is connected to, which gives it to
/// the client as ircu2 does (`RemoteRequest::P10Numeric`).
#[test]
fn p10_numerics_below_100_are_shifted_and_sasl_numerics_dropped() {
    let mut b = B::new();
    b.set_his(crate::config::HisConfig::off("testnet"));
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.take(alice);
    b.peer("Az 005 ABAAA CHANTYPES=& :are supported by this server");
    b.peer("Az 001 ABAAA :Welcome to the fake network");
    b.peer("Az 903 ABAAA :SASL authentication successful");
    assert_eq!(
        b.take(alice),
        [
            format!(":{PEER} 105 alice CHANTYPES=& :are supported by this server"),
            format!(":{PEER} 101 alice :Welcome to the fake network"),
        ]
    );
    b.send(alice, &format!("VERSION {PEER}"));
    b.take_link();
    b.peer("Az 002 ABAAA :Your host is fake");
    b.peer("Az 908 ABAAA PLAIN :are available SASL mechanisms");
    b.peer("Az 351 ABAAA :gnuworld");
    let lines = b.take(alice);
    assert_eq!(
        lines,
        [
            format!(":{PEER} 102 alice :Your host is fake"),
            format!(":{PEER} 351 alice gnuworld"),
        ]
    );
    // The query is over: the next numeric is forwarded again.
    b.peer("Az 401 ABAAA nobody :No such nick");
    assert_eq!(
        b.take(alice),
        [format!(":{PEER} 401 alice nobody :No such nick")]
    );
}

/// An unsolicited numeric under `HIS_REWRITE` comes from the user's own server, as ircu2's `do_numeric` sends it to a
/// local client that is not an operator; a Hydra session's standby does not get it, its primary does.
#[test]
fn p10_numerics_forwarded_unasked_follow_his_rewrite_and_reach_only_the_primary() {
    use super::super::hydra::{HydraConn, HydraRole};
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.take(alice);
    b.peer("Az 401 ABAAA nobody :No such nick");
    assert_eq!(
        b.take(alice),
        [format!(":{HUB} 401 alice nobody :No such nick")]
    );
    // The roles are set on the connection alone (no session in the state), so the delivery is called directly,
    // before a flush would reconcile them.
    let sid = b.hub.session_of(alice).expect("alice");
    let attach = ircu3_core::ids::AttachId {
        origin: HUB_ORIGIN,
        n: 1,
    };
    let sent = |b: &mut B, role: HydraRole| {
        b.hub
            .conns
            .get_mut(&alice)
            .expect("alice")
            .set_hydra(Some(HydraConn::new(role)));
        b.hub.out.clear();
        b.hub
            .p10_numeric_deliver(sid, PEER, 401, "nobody :No such nick");
        let lines: Vec<String> = std::mem::take(&mut b.hub.out)
            .into_iter()
            .filter_map(|o| match o {
                ServerOutput::ClientSend { conn, data, .. } if conn == alice => {
                    Some(String::from_utf8_lossy(&data).trim_end().to_string())
                }
                _ => None,
            })
            .collect();
        b.hub.conns.get_mut(&alice).expect("alice").set_hydra(None);
        lines
    };
    assert!(sent(&mut b, HydraRole::Standby(attach)).is_empty());
    assert!(sent(&mut b, HydraRole::Pending).is_empty());
    assert_eq!(
        sent(&mut b, HydraRole::Primary(attach)),
        [format!(":{HUB} 401 alice nobody :No such nick")]
    );
}

/// Only the P10 gateway may forward a P10 server's numeric: the same request from another member reaches nobody.
#[test]
fn a_p10_numeric_from_another_member_is_dropped() {
    let mut leaf = Leaf::default();
    let mut b = B::with_leaf(&mut leaf);
    leaf.live_until(&mut b, 400);
    let (alice, sid) = b.client(1, "alice");
    b.take(alice);
    let payload = crate::remote::RemoteRequest::P10Numeric {
        session: sid,
        server: PEER.into(),
        code: 401,
        text: "nobody :No such nick".into(),
    }
    .encode();
    Leaf::frame(
        &mut b,
        &Frame::Query(ircu3_node::frame::QueryFrame {
            origin: Leaf::ORIGIN,
            id: RequestId(1 << 62),
            to: HUB_ORIGIN.server,
            ttl: 4,
            payload,
        }),
    );
    let until = b.now_ms + 200;
    leaf.live_until(&mut b, until);
    assert!(b.take(alice).is_empty());
}

/// A P10 user's ident and host must be usable in a client line (no blank, `!`, `@`, control characters; longer
/// ones are cut to ircu2's USERLEN 10 and HOSTLEN 63 first): otherwise the `NICK` is a protocol violation, the user is killed toward the peer and
/// the mesh never holds it. NUL and CR in free text never reach the mesh.
#[test]
fn p10_users_with_unusable_ident_or_host_are_refused() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("Az OM ABAAA +o");
    b.take_link();
    b.take(alice);
    for (numeric, nick, ident, host) in [
        ("AzAAB", "bang", "a!b", "h.example"),
        ("AzAAC", "at", "ab", "h@example"),
        ("AzAAE", "ctl", "a\u{1}b", "h.example"),
    ] {
        b.peer(&format!(
            "Az N {nick} 2 1767225000 {ident} {host} +i AAAAAA {numeric} :bad"
        ));
        b.settle();
        assert!(!b.server.state().nicks.contains_key(nick), "{nick}");
        let link = b.take_link();
        assert!(
            link.iter()
                .any(|l| l.starts_with(&format!("AB D {numeric} "))),
            "{nick}: {link:?}"
        );
        assert!(has(&b.take(alice), "Protocol Violation from"), "{nick}");
    }
    // NUL and CR inside a line are blanks: a realname and an away message carry no control characters.
    b.peer("Az N Good 2 1767225000 good h.example +i AAAAAA AzAAG :real\0name\rx");
    b.peer("AzAAG A :away\0\rmsg");
    b.settle();
    let state = b.server.state();
    let sid = state.nicks["good"];
    let u = &state.users[&sid];
    assert_eq!(u.realname, "real name x");
    assert_eq!(u.away.as_deref(), Some("away  msg"));
}

/// A query answer is kept below the mesh's query payload limit: lines past it are dropped and the answer ends with a
/// truncation notice, so a big answer is cut instead of lost.
#[test]
fn big_query_answers_are_truncated_not_lost() {
    let mut b = B::new();
    b.set_his(crate::config::HisConfig::off("testnet"));
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.take(alice);
    b.send(alice, &format!("MOTD {PEER}"));
    b.take_link();
    let text = "x".repeat(400);
    for _ in 0..400 {
        b.peer(&format!("Az 372 ABAAA :- {text}"));
    }
    b.peer("Az 376 ABAAA :End of /MOTD command.");
    let lines = b.take(alice);
    let bytes: usize = lines.iter().map(|l| l.len() + 3).sum();
    assert!(lines.len() > 100, "{}", lines.len());
    assert!(
        bytes < ircu3_node::io::MAX_QUERY_PAYLOAD_BYTES,
        "{bytes} bytes"
    );
    let last = lines.last().expect("lines");
    assert!(
        last.contains("NOTICE alice :") && last.contains("truncated"),
        "{last}"
    );
}

/// A link that does not finish its handshake within the deadline is closed, and junk before the peer's `SERVER` is
/// counted as protocol violations.
#[test]
fn the_handshake_has_a_deadline_and_junk_counts() {
    let mut b = B::new();
    b.up(false);
    b.peer("NOTICE AUTH :hello");
    b.peer("\u{1}junk");
    assert_eq!(b.server.border.links[&LINK].violations, 2);
    assert!(b.closed.is_empty());
    let start = b.now_ms;
    b.advance(start + super::HANDSHAKE_TIMEOUT_MS - 1_000);
    assert!(b.closed.is_empty());
    b.advance(start + super::HANDSHAKE_TIMEOUT_MS + 2_000);
    assert_eq!(b.closed, ["Registration Timeout"]);
    // A registered link has no such deadline.
    let mut b = B::new();
    b.gnuworld_links();
    let start = b.now_ms;
    b.advance(start + 2 * super::HANDSHAKE_TIMEOUT_MS);
    assert!(b.closed.is_empty(), "{:?}", b.closed);
}

/// The answer to a remote query reaches the client only as numerics and notices addressed to it, from the server it
/// asked: other commands are dropped, the target becomes the asker's nick and the prefix the answering server's name
/// (a member could make another server's client see any line).
#[test]
fn remote_query_answers_are_restricted_to_numerics_and_notices() {
    let mut leaf = Leaf::default();
    let mut b = B::with_leaf(&mut leaf);
    b.set_his(crate::config::HisConfig::off("testnet"));
    let (alice, _) = b.client(1, "alice");
    // An operator: TIME of another server is operator-only under HIS_REMOTE, but HIS is off here.
    b.mesh.clear();
    b.send(alice, "TIME leaf1.testnet");
    let query = b
        .mesh
        .iter()
        .find_map(|data| {
            let mut d = ircu3_node::frame::FrameDecoder::new();
            d.push(data);
            match d.next_frame() {
                Ok(Some(Frame::Query(q))) => Some(q),
                _ => None,
            }
        })
        .expect("query sent");
    assert_eq!(query.to, ServerId(2));
    let reply = crate::remote::RemoteReply {
        lines: vec![
            ":evil.example 391 bob leaf1.testnet :Thursday".into(),
            ":leaf1.testnet PRIVMSG alice :click here".into(),
            ":leaf1.testnet NOTICE bob :*** a notice".into(),
            ":leaf1.testnet KILL alice :gone".into(),
            ":leaf1.testnet 001 alice :Welcome".into(),
        ],
    };
    let me = b.hub.node().origin();
    Leaf::frame(
        &mut b,
        &Frame::QueryReply(ircu3_node::frame::QueryReplyFrame {
            origin: Leaf::ORIGIN,
            to: me,
            id: query.id,
            ttl: 4,
            payload: reply.encode(),
        }),
    );
    assert_eq!(
        b.take(alice),
        [
            ":leaf1.testnet 391 alice leaf1.testnet Thursday",
            ":leaf1.testnet NOTICE alice :*** a notice",
            ":leaf1.testnet 101 alice Welcome",
        ]
    );
}

/// An operator's `PING <origin> <server>` and `NAMES <channel> <server>` aimed at a P10 server go over the link as
/// ircu2's `mo_ping` (`<numnick> G <origin> :<server>`) and `hunt_server_cmd` (`<numnick> E <channel> :<YY>`) forms;
/// the server's `PONG` (`ms_ping`: `<YY> Z <origin> :<numnick>`) reaches the client as `ms_pong` sends it, and the
/// `NAMES` numerics up to `366`.
#[test]
fn ping_and_names_to_a_p10_server_go_over_the_link() {
    let mut b = B::new();
    b.set_his(crate::config::HisConfig::off("testnet"));
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("Az OM ABAAA +o");
    b.take_link();
    b.take(alice);
    b.send(alice, &format!("PING tok {PEER}"));
    assert_eq!(b.take_link(), [format!("ABAAA G tok :{PEER}")]);
    assert!(b.take(alice).is_empty(), "waits for the PONG");
    b.peer("Az Z tok :ABAAA");
    assert_eq!(b.take(alice), [format!(":{PEER} PONG {PEER} tok")]);
    // The link's own PONG is not an answer.
    b.peer("Az Z Az :AB");
    assert!(b.take(alice).is_empty());
    b.send(alice, &format!("NAMES #c {PEER}"));
    assert_eq!(b.take_link(), ["ABAAA E #c :Az"]);
    b.peer("Az 366 ABAAA #c :End of /NAMES list.");
    assert_eq!(
        b.take(alice),
        [format!(":{PEER} 366 alice #c :End of /NAMES list.")]
    );
}

/// `STATS l` of the gateway (a remote query from a hub's client) lists the P10 link with the lines it carried both ways.
#[test]
fn stats_l_lists_the_p10_link() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("Az OM ABAAA +o");
    b.take_link();
    b.take(alice);
    b.send(alice, &format!("STATS l {S}"));
    let lines = b.take(alice);
    let line = lines
        .iter()
        .find(|l| l.contains(&format!(" 211 alice {PEER} 0 ")))
        .unwrap_or_else(|| panic!("{lines:?}"));
    let words: Vec<u64> = line
        .split(' ')
        .skip(5)
        .take(4)
        .filter_map(|w| w.parse().ok())
        .collect();
    assert_eq!(words.len(), 4, "{line}");
    assert!(words[0] > 0 && words[2] > 0, "lines both ways: {line}");
}

mod p10_checks;
mod sasl;
mod sline;
mod xquery;

/// A P10 operator's `SQUIT` of one of the mesh's servers takes it and its users off the P10 side, but the mesh did not
/// split: the border introduces the server again at once, as a netjoin ending in its `EB` and `EA` (ircu2 forwards a
/// `SQUIT` of a server it cannot drop the same way back as a new link), its memberships in its own `BURST`.
#[test]
fn a_squit_of_a_mesh_server_from_p10_is_undone() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.cmd(alice, "JOIN #chan");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.take_link();
    b.peer("Az SQ hub2.testnet 0 :testing");
    b.advance(b.now_ms + 1_000);
    let lines = b.take_link();
    assert!(
        lines
            .first()
            .is_some_and(|l| l.starts_with("AB S hub2.testnet 2 0 ") && l.contains(" J10 AE]]] ")),
        "{lines:?}"
    );
    assert!(has(&lines, "AE N alice 1 "), "{lines:?}");
    // Alice's membership comes back in her server's own burst, before its EB (as ircu2 relays a linking server's).
    assert!(has(&lines, "AE B #chan "), "{lines:?}");
    assert!(
        !has(&lines, " J #chan") && !has(&lines, " C #chan"),
        "{lines:?}"
    );
    assert_eq!(lines[lines.len() - 2..], ["AE EB", "AE EA"], "{lines:?}");
    // The mesh kept alice all along.
    assert!(b.server.state().nicks.contains_key("alice"));
}

// ---- The P10 compatibility gate: `[p10] network_features` ----

/// A registered TLS client `nick` of hub2 from 192.0.2.`id` (umode `+z`); its welcome is consumed.
fn tls_client(b: &mut B, id: u64, nick: &str) -> SessionId {
    let conn = ConnId(id);
    b.hub_input(ServerInput::ClientOpen {
        conn,
        peer: PeerInfo {
            ip: format!("192.0.2.{id}"),
            tls: true,
            ..PeerInfo::default()
        },
    });
    b.send(
        conn,
        &format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}"),
    );
    let lines = b.take(conn);
    assert!(lines.iter().any(|l| l.contains(" 001 ")), "{lines:?}");
    b.hub.session_of(conn).expect("registered")
}

/// The umode string of `nick`'s `N` line on the link and the word after it.
fn after_umodes(lines: &[String], nick: &str) -> (String, String) {
    let line = lines
        .iter()
        .find(|l| l.contains(&format!(" N {nick} 1 ")))
        .unwrap_or_else(|| panic!("no N for {nick}: {lines:?}"));
    let words: Vec<&str> = line.split(' ').collect();
    let at = words
        .iter()
        .position(|w| w.starts_with('+'))
        .unwrap_or_else(|| panic!("no umodes: {line}"));
    (words[at].to_string(), words[at + 1].to_string())
}

/// The P10 compatibility gate (ircu2's `FEATURE NETWORK_FEATURES`) of the applied config: off by default, a TLS
/// user's `+z` goes without the fingerprint argument; a newly signed config turning it on changes what is sent from
/// then on (a user introduced afterwards gets `_`), and the peer is not sent again what it has. No line carries an
/// IRCv3 tag prefix or is a `TM`.
#[test]
fn the_network_features_gate_follows_the_applied_config() {
    let mut b = B::new();
    tls_client(&mut b, 1, "alice");
    b.gnuworld_links();
    let burst = b.take_link();
    let (modes, next) = after_umodes(&burst, "alice");
    assert!(modes.contains('z'), "{burst:?}");
    assert_ne!(next, "_", "no fingerprint while off: {burst:?}");
    b.gnuworld_bursts();
    b.take_link();

    let mut config = b.server.state().network.clone().expect("config");
    config.version = 2;
    if let Some(p10) = config.p10.as_mut() {
        p10.network_features = true;
    }
    b.propose(1 << 40 | 2, config);
    assert_eq!(
        b.server.state().network.as_ref().map(|n| n.version),
        Some(2)
    );
    tls_client(&mut b, 2, "bob");
    b.advance(b.now_ms + 1_000);
    let lines = b.take_link();
    let (modes, next) = after_umodes(&lines, "bob");
    assert!(modes.contains('z'), "{lines:?}");
    assert_eq!(next, "_", "the fingerprint argument once on: {lines:?}");
    assert!(!lines.iter().any(|l| l.contains(" N alice ")), "{lines:?}");
    for l in burst.iter().chain(&lines) {
        assert!(!l.starts_with('@'), "{l}");
        assert_ne!(l.split(' ').nth(1), Some("TM"), "{l}");
    }
}

/// Inbound extensions are accepted with the gate off: a tagged line, a `+z` fingerprint and a `TM`, which is never
/// relayed back to P10.
#[test]
fn inbound_p10_extensions_are_accepted_with_the_gate_off() {
    let mut b = B::new();
    let (alice, _) = b.client(1, "alice");
    b.cmd(alice, "JOIN #chan");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("Az N Carol 1 1767225000 carol tls.example +iz 0123abcd AAAAAA AzAAB :Carol");
    b.peer("@time=2026-01-01T00:00:00.000Z AzAAB J #chan 1767225000");
    b.settle();
    let st = b.server.state();
    let carol = *st.nicks.get("carol").expect("Carol in the mesh");
    assert!(st.users.get(&carol).is_some_and(|u| u.umodes.tls));
    assert!(
        st.channels
            .get("#chan")
            .is_some_and(|c| c.members.contains_key(&carol)),
        "the tagged JOIN applied"
    );
    b.take_link();
    b.peer("@+typing=active AzAAB TM #chan");
    b.settle();
    assert!(b.take_link().is_empty(), "nothing relayed back");
    assert!(b.closed.is_empty(), "{:?}", b.closed);
}
